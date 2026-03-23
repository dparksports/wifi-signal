from scapy.all import sniff, Dot11Beacon, Dot11, RadioTap
import time
import threading
import os
import csv
import sys
import subprocess
from datetime import datetime
from collections import deque

IFACE = "wlx00c0ca846942"
TARGET_MAC = "26:4c:ab:ae:fb:25".lower()
SESSION_TIME = datetime.now().strftime("%Y%m%d_%H%M%S")
CSV_TARGET = f"single_{SESSION_TIME}.csv"
CSV_NEARBY = f"peer_{SESSION_TIME}.csv"

known_aps = {}  # BSSID -> {ssid, signal, first_seen, last_seen, beacon_count}
packet_counts = {}
total_packets = [0]  # Heartbeat counter to prove the card is alive (list for mutability)

last_dbm = None
last_dbm_time = None

# Per-device activity tracker (MAC -> stats)
# Replaces the old recent_events deque with deduplicated per-device rows
active_devices = {}  # MAC -> {name, signal, prev_signal, last_seen, first_seen, event_count, last_event, spike_time, spike_delta}
SPIKE_THRESHOLD = 8  # dBm jump that counts as a "spike"
MAX_HEADER_APS = 999  # Show ALL APs in live header
MAX_RECENT_DEVICES = 999  # Show ALL recent devices

def update_device(mac, name, signal, event_type):
    """Update or create a device entry in active_devices."""
    now = datetime.now()
    if mac in active_devices:
        dev = active_devices[mac]
        prev_signal = dev['signal']
        dev['signal'] = signal
        dev['last_seen'] = now
        dev['event_count'] += 1
        dev['last_event'] = event_type
        if name and name != mac:
            dev['name'] = name
        # Detect signal spike
        if signal is not None and prev_signal is not None:
            delta = abs(signal - prev_signal)
            if delta >= SPIKE_THRESHOLD:
                dev['spike_time'] = now
                dev['spike_delta'] = f"{prev_signal}->{signal}"
    else:
        active_devices[mac] = {
            'name': name or mac,
            'signal': signal,
            'first_seen': now,
            'last_seen': now,
            'event_count': 1,
            'last_event': event_type,
            'spike_time': None,
            'spike_delta': None,
        }

# Initialize target CSV
with open(CSV_TARGET, mode='w', newline='') as f:
    writer = csv.writer(f)
    writer.writerow(["Timestamp", "Target_MAC", "Direction", "Other_Device", "Event_Type", "Signal_dBm"])

# Initialize nearby WiFi CSV
with open(CSV_NEARBY, mode='w', newline='') as f:
    writer = csv.writer(f)
    writer.writerow(["Timestamp", "Src_MAC", "Dst_MAC", "SSID_or_Name", "Frame_Type", "Event_Type", "Signal_dBm"])

def log_target(direction, other, event_type, signal):
    with open(CSV_TARGET, mode='a', newline='') as f:
        writer = csv.writer(f)
        writer.writerow([datetime.now().isoformat(), TARGET_MAC, direction, other, event_type, signal])

def log_nearby(src_mac, dst_mac, name, frame_type, event_type, signal):
    with open(CSV_NEARBY, mode='a', newline='') as f:
        writer = csv.writer(f)
        writer.writerow([datetime.now().isoformat(), src_mac, dst_mac, name, frame_type, event_type, signal])


def ensure_monitor_mode(iface):
    """Checks if the interface is in monitor mode, and forces it if not."""
    try:
        # Run 'iw dev <iface> info' to get the current mode
        result = subprocess.run(["iw", "dev", iface, "info"], capture_output=True, text=True, check=True)
        
        if "type monitor" not in result.stdout:
            print(f"[SYSTEM] Interface {iface} is NOT in monitor mode. Forcing it now...")
            # We don't need 'sudo' here if the Python script is already being run with sudo
            subprocess.run(["ip", "link", "set", iface, "down"], check=True)
            subprocess.run(["iw", "dev", iface, "set", "type", "monitor"], check=True)
            subprocess.run(["ip", "link", "set", iface, "up"], check=True)
            print(f"[SYSTEM] Successfully forced {iface} into monitor mode!")
        else:
            print(f"[SYSTEM] Verified {iface} is already in monitor mode.")
    except Exception as e:
        print(f"[ERROR] Could not automatically set monitor mode: {e}")
        print("        You may need to run 'sudo airmon-ng check kill' to stop interfering processes.")


def channel_hopper():
    channels = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]
    while True:
        for ch in channels:
            os.system(f"iw dev {IFACE} set channel {ch} > /dev/null 2>&1")
            time.sleep(0.5)


def redraw_dashboard():
    """Clear screen and redraw: AP summary header on top, recent events below."""
    now = datetime.now()
    target_status = f'{last_dbm} dBm' if last_dbm is not None else 'NOT SEEN'
    
    # Build the screen buffer
    lines = []
    lines.append(f"\033[2J\033[H")  # Clear screen + cursor to top
    lines.append(f"{'='*95}")
    lines.append(f" LIVE DASHBOARD | Pkts: {total_packets[0]} | APs: {len(known_aps)} | Target ({TARGET_MAC}): {target_status}")
    lines.append(f" Single CSV: {CSV_TARGET}  |  Peer CSV: {CSV_NEARBY}")
    lines.append(f"{'='*95}")
    lines.append(f"  {'#':>3}  {'SSID':<18} {'BSSID':<18} {'dBm':>4} {'Ago':>5} {'AvgInt':>7} {'Bkns':>5} {'Events':>6} {'Last Event':<12} {'Spike':<18}")
    lines.append(f"  {'-'*3}  {'-'*18} {'-'*18} {'-'*4} {'-'*5} {'-'*7} {'-'*5} {'-'*6} {'-'*12} {'-'*18}")
    
    if known_aps:
        sorted_aps = sorted(known_aps.items(), key=lambda x: x[1]['signal'] if x[1]['signal'] is not None else -999, reverse=True)
        for i, (bssid, info) in enumerate(sorted_aps[:MAX_HEADER_APS], 1):
            sig_str = f"{info['signal']}" if info['signal'] is not None else "N/A"
            ago = (now - info['last_seen']).total_seconds()
            ago_str = f"{ago:.0f}s"
            total_time = (info['last_seen'] - info['first_seen']).total_seconds()
            if info['beacon_count'] > 1:
                avg_str = f"{total_time / (info['beacon_count'] - 1):.1f}s"
            else:
                avg_str = "N/A"
            # Cross-reference with active_devices for event/spike info
            dev = active_devices.get(bssid, {})
            evt_count = dev.get('event_count', 0)
            last_evt = dev.get('last_event', '')[:12]
            if dev.get('spike_time'):
                spike_ago = (now - dev['spike_time']).total_seconds()
                spike_str = f"{dev['spike_delta']} ({spike_ago:.0f}s)"
            else:
                spike_str = ""
            lines.append(f"  {i:>3}. {info['ssid'][:18]:<18} {bssid:<18} {sig_str:>4} {ago_str:>5} {avg_str:>7} {info['beacon_count']:>5} {evt_count:>6} {last_evt:<12} {spike_str:<18}")
        if len(sorted_aps) > MAX_HEADER_APS:
            lines.append(f"       ... and {len(sorted_aps) - MAX_HEADER_APS} more APs")
    
    lines.append(f"{'='*95}")
    lines.append(f" ACTIVE DEVICES (non-beacon traffic)")
    lines.append(f"{'='*95}")
    lines.append(f"  {'MAC':<18} {'Name':<18} {'dBm':>4} {'Last':>5} {'AvgInt':>7} {'Events':>6} {'Last Event':<12} {'Spike':<15}")
    lines.append(f"  {'-'*18} {'-'*18} {'-'*4} {'-'*5} {'-'*7} {'-'*6} {'-'*12} {'-'*15}")
    
    if active_devices:
        # Sort by most recently seen
        sorted_devs = sorted(active_devices.items(), key=lambda x: x[1]['last_seen'], reverse=True)
        for mac, dev in sorted_devs[:MAX_RECENT_DEVICES]:
            sig_str = f"{dev['signal']}" if dev['signal'] is not None else "N/A"
            ago = (now - dev['last_seen']).total_seconds()
            ago_str = f"{ago:.0f}s"
            total_time = (dev['last_seen'] - dev['first_seen']).total_seconds()
            if dev['event_count'] > 1:
                avg_int = f"{total_time / (dev['event_count'] - 1):.1f}s"
            else:
                avg_int = "N/A"
            # Spike info
            if dev['spike_time']:
                spike_ago = (now - dev['spike_time']).total_seconds()
                spike_str = f"{dev['spike_delta']} ({spike_ago:.0f}s ago)"
            else:
                spike_str = ""
            name_display = dev['name'][:18] if dev['name'] != mac else ""
            lines.append(f"  {mac:<18} {name_display:<18} {sig_str:>4} {ago_str:>5} {avg_int:>7} {dev['event_count']:>6} {dev['last_event']:<12} {spike_str:<15}")
        if len(sorted_devs) > MAX_RECENT_DEVICES:
            lines.append(f"       ... and {len(sorted_devs) - MAX_RECENT_DEVICES} more devices")
    else:
        lines.append("  (no non-beacon traffic yet)")
    
    sys.stdout.write("\n".join(lines) + "\n")
    sys.stdout.flush()

def extract_signal(pkt):
    """Try multiple RadioTap fields to extract signal strength (dBm).
    Different drivers populate different fields, so we try them all."""
    if not pkt.haslayer(RadioTap):
        return None
    rt = pkt[RadioTap]
    # Try the standard field
    for field in ['dbm_antsignal', 'dBm_AntSignal', 'antsignal']:
        val = getattr(rt, field, None)
        if val is not None:
            # Some drivers return a list; take the first element
            if isinstance(val, (list, tuple)):
                return int(val[0]) if val else None
            return int(val)
    # Last resort: try parsing the notdecoded bytes (some old drivers)
    try:
        if hasattr(rt, 'notdecoded') and rt.notdecoded:
            # Signal is typically the first byte, signed
            import struct
            sig = struct.unpack('b', bytes([rt.notdecoded[0]]))[0]
            if -100 < sig < 0:  # Sanity check
                return sig
    except Exception:
        pass
    return None

def packet_handler(pkt):
    global packet_counts, known_aps, last_dbm, last_dbm_time

    if not pkt.haslayer(Dot11): return

    total_packets[0] += 1
    # Redraw dashboard every 200 packets
    if total_packets[0] % 200 == 0:
        redraw_dashboard()

    # --- 1. Map Beacons in background (display + log on changes) ---
    if pkt.haslayer(Dot11Beacon):
        bssid = str(pkt.addr3).lower() if pkt.addr3 else ""
        ssid = pkt.info.decode("utf-8", errors="ignore") or "<Hidden>"
        ap_signal = extract_signal(pkt)
        if bssid:
            now = datetime.now()
            time_str = now.strftime('%H:%M:%S')
            if bssid in known_aps:
                prev_signal = known_aps[bssid]['signal']
                known_aps[bssid]['signal'] = ap_signal
                known_aps[bssid]['last_seen'] = now
                known_aps[bssid]['beacon_count'] += 1
                # Only display + log when signal actually changes
                if prev_signal != ap_signal:
                    log_nearby(bssid, "broadcast", ssid, "BEACON", "SIGNAL_CHANGE", ap_signal)
            else:
                known_aps[bssid] = {
                    'ssid': ssid,
                    'signal': ap_signal,
                    'first_seen': now,
                    'last_seen': now,
                    'beacon_count': 1,
                }
                log_nearby(bssid, "broadcast", ssid, "BEACON", "NEW", ap_signal)
        return  # Beacons are handled, skip to next packet

    # --- 2. Extract frame info for ALL non-beacon packets ---
    src_mac = str(pkt.addr2).lower() if pkt.addr2 else "unknown"
    dst_mac = str(pkt.addr1).lower() if pkt.addr1 else "unknown"
    bssid = str(pkt.addr3).lower() if pkt.addr3 else ""
    signal = extract_signal(pkt)

    def resolve_mac(mac):
        if mac in known_aps:
            return f"{known_aps[mac]['ssid'][:20]:<20} (AP)"
        if mac == "ff:ff:ff:ff:ff:ff":
            return f"{'BROADCAST':<20}     "
        return f"{mac:<20}     "

    # Determine frame type and event
    frame_type = "UNKNOWN"
    event_type = "UNKNOWN"
    log_this = False  # Only log interesting events to avoid flooding

    if pkt.type == 2:  # Data frames
        packet_counts[src_mac] = packet_counts.get(src_mac, 0) + 1
        if pkt.subtype == 12:
            frame_type = "DATA"
            event_type = "QOS_NULL"
            log_this = True
        else:
            frame_type = "DATA"
            event_type = f"DATA_SUB{pkt.subtype}"
            # Log data bursts every 100 packets to avoid flooding
            if packet_counts[src_mac] % 100 == 0:
                event_type = "DATA_BURST"
                log_this = True
    elif pkt.type == 0:  # Management
        frame_type = "MGMT"
        event_type = {0: "ASSOC_REQ", 1: "ASSOC_RESP", 2: "REASSOC_REQ", 3: "REASSOC_RESP",
                      4: "PROBE_REQ", 5: "PROBE_RESP", 10: "DISASSOC", 11: "AUTH",
                      12: "DEAUTH"}.get(pkt.subtype, f"MGMT_SUB{pkt.subtype}")
        log_this = True
    elif pkt.type == 1:  # Control
        frame_type = "CTRL"
        event_type = {11: "RTS", 12: "CTS", 13: "ACK"}.get(pkt.subtype, f"CTRL_SUB{pkt.subtype}")
        # Only log RTS/CTS, skip ACKs (way too frequent)
        log_this = pkt.subtype in [11, 12]

    # Resolve name via BSSID
    name = known_aps[bssid]['ssid'] if bssid in known_aps else bssid

    # --- 3. Log to nearby CSV + update device tracker ---
    if log_this:
        log_nearby(src_mac, dst_mac, name, frame_type, event_type, signal)
        update_device(src_mac, name, signal, event_type)

    # --- 4. If target is involved, also log to target CSV ---
    macs = [src_mac, dst_mac, bssid]
    if TARGET_MAC not in macs:
        return

    # Track target signal changes
    if signal is not None:
        now = datetime.now()
        if last_dbm is not None and signal != last_dbm:
            pass  # Signal change tracked in update_device now
        last_dbm = signal
        last_dbm_time = now

    # Direction for target display
    if src_mac == TARGET_MAC:
        direction = "-->"
        other_device = resolve_mac(dst_mac)
    elif dst_mac == TARGET_MAC:
        direction = "<--"
        other_device = resolve_mac(src_mac)
    else:
        direction = "<->"
        other_device = resolve_mac(bssid)

    # Log target event
    time_str = datetime.now().strftime("%H:%M:%S")
    dbm_str = str(signal) if signal is not None else "N/A"
    bucket = f"-{(abs(signal) // 10) * 10}s" if signal else "N/A"
    update_device(TARGET_MAC, f"TARGET", signal, event_type)
    log_target(direction, other_device.strip(), event_type, signal)

def print_ap_summary():
    """Print a compact summary of all discovered APs, sorted by signal strength."""
    now = datetime.now()
    print(f"\n\n{'='*95}")
    print(f" SESSION SUMMARY ({len(known_aps)} APs discovered)")
    print(f"{'='*95}")
    print(f"  {'#':>3}  {'SSID':<22}  {'dBm':>4}  {'Last Seen':<10}  {'Ago':>6}  {'Avg Interval':>13}  {'Beacons':>7}")
    print(f"  {'-'*3}  {'-'*22}  {'-'*4}  {'-'*10}  {'-'*6}  {'-'*13}  {'-'*7}")
    if known_aps:
        sorted_aps = sorted(known_aps.items(), key=lambda x: x[1]['signal'] if x[1]['signal'] is not None else -999, reverse=True)
        for i, (bssid, info) in enumerate(sorted_aps, 1):
            sig_str = f"{info['signal']}" if info['signal'] is not None else "N/A"
            last_ts = info['last_seen'].strftime('%H:%M:%S')
            ago = (now - info['last_seen']).total_seconds()
            ago_str = f"{ago:.0f}s"
            # Average interval between beacons
            total_time = (info['last_seen'] - info['first_seen']).total_seconds()
            if info['beacon_count'] > 1:
                avg_interval = total_time / (info['beacon_count'] - 1)
                avg_str = f"{avg_interval:.1f}s"
            else:
                avg_str = "N/A"
            print(f"  {i:>3}. {info['ssid'][:22]:<22}  {sig_str:>4}  {last_ts:<10}  {ago_str:>6}  {avg_str:>13}  {info['beacon_count']:>7}")
    print(f"{'='*95}")
    print(f" Total packets sniffed: {total_packets[0]}")
    print(f" Target CSV:  {CSV_TARGET}")
    print(f" Nearby CSV:  {CSV_NEARBY}")
    print(f"{'='*95}\n")

if __name__ == "__main__":
    ensure_monitor_mode(IFACE)

    print(f"Starting channel hopper on {IFACE}...")
    hopper_thread = threading.Thread(target=channel_hopper, daemon=True)
    hopper_thread.start()

    # Initial draw
    redraw_dashboard()
    
    try:
        sniff(iface=IFACE, prn=packet_handler, store=0)
    except KeyboardInterrupt:
        redraw_dashboard()
        print("\nStopped.")
    except PermissionError:
        print("Permission denied! Please run the script with 'sudo'.")
