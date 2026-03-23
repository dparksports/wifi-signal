from scapy.all import sniff, Dot11Beacon, Dot11, RadioTap
import time
import threading
import os
import csv
import sys
import subprocess
from datetime import datetime

IFACE = "wlx00c0ca846942"
TARGET_MAC = "26:4c:ab:ae:fb:25".lower()
SESSION_TIME = datetime.now().strftime("%Y%m%d_%H%M%S")
CSV_FILENAME = f"target_events_{SESSION_TIME}.csv"

known_aps = {}  # BSSID -> {ssid, signal, first_seen, last_seen, beacon_count}
packet_counts = {}
total_packets = [0]  # Heartbeat counter to prove the card is alive (list for mutability)

last_dbm = None
last_dbm_time = None

if not os.path.exists(CSV_FILENAME):
    with open(CSV_FILENAME, mode='w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(["Timestamp", "Target_MAC", "Direction", "Other_Device", "Event_Type", "Signal_dBm"])

def log_to_csv(direction, other, event_type, signal):
    with open(CSV_FILENAME, mode='a', newline='') as f:
        writer = csv.writer(f)
        writer.writerow([datetime.now().isoformat(), TARGET_MAC, direction, other, event_type, signal])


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


def print_status():
    """Overwrite a single status line in-place so the screen stays clean."""
    target_status = 'YES' if last_dbm is not None else 'NO'
    if known_aps:
        strongest = max(known_aps.values(), key=lambda x: x['signal'] if x['signal'] is not None else -999)
        ap_info = f"Best AP: {strongest['ssid'][:12]} ({strongest['signal']}dBm)"
    else:
        ap_info = "No APs yet"
    sys.stdout.write(f"\r  [STATUS] Pkts: {total_packets[0]:>6} | APs: {len(known_aps):>3} | {ap_info} | Target: {target_status}   ")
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
    # Update the compact status line every 100 packets
    if total_packets[0] % 100 == 0:
        print_status()

    # --- 1. Quietly map Beacons in background (with signal + timing) ---
    if pkt.haslayer(Dot11Beacon):
        bssid = str(pkt.addr3).lower() if pkt.addr3 else ""
        ssid = pkt.info.decode("utf-8", errors="ignore") or "<Hidden>"
        ap_signal = extract_signal(pkt)
        if bssid:
            now = datetime.now()
            if bssid in known_aps:
                known_aps[bssid]['signal'] = ap_signal
                known_aps[bssid]['last_seen'] = now
                known_aps[bssid]['beacon_count'] += 1
            else:
                known_aps[bssid] = {
                    'ssid': ssid,
                    'signal': ap_signal,
                    'first_seen': now,
                    'last_seen': now,
                    'beacon_count': 1,
                }

    # --- 2. Filter for Target ---
    macs = [
        str(pkt.addr1).lower() if pkt.addr1 else "",
        str(pkt.addr2).lower() if pkt.addr2 else "",
        str(pkt.addr3).lower() if pkt.addr3 else "",
    ]

    if TARGET_MAC not in macs:
        return

    # Extract Signal
    signal = extract_signal(pkt)

    # --- 3. Track Signal Changes ---
    if signal is not None:
        now = datetime.now()
        if last_dbm is None:
            print(f"\n>>> [INIT] Target first seen at {signal} dBm (Time: {now.strftime('%H:%M:%S')})\n")
        elif signal != last_dbm:
            seconds_ago = (now - last_dbm_time).total_seconds()
            print(f"\n>>> [SIGNAL CHANGE] {last_dbm} dBm -> {signal} dBm | "
                  f"Last update was {seconds_ago:.1f}s ago | "
                  f"Current Time: {now.strftime('%H:%M:%S')}\n")
        last_dbm = signal
        last_dbm_time = now

    def resolve_mac(mac):
        if mac in known_aps:
            return f"{known_aps[mac]['ssid'][:20]:<20} (AP)"
        if mac == "ff:ff:ff:ff:ff:ff":
            return f"{'BROADCAST':<20}     "
        return f"{mac:<20}     "

    # Determine direction
    if str(pkt.addr2).lower() == TARGET_MAC:
        direction = "-->"
        other_device = resolve_mac(str(pkt.addr1).lower())
    elif str(pkt.addr1).lower() == TARGET_MAC:
        direction = "<--"
        other_device = resolve_mac(str(pkt.addr2).lower())
    else:
        direction = "<->"
        other_device = resolve_mac(str(pkt.addr3).lower())

    event_type = "UNKNOWN"

    if pkt.haslayer(Dot11Beacon):
        event_type = "BEACON"
    elif pkt.type == 2:
        src_mac = str(pkt.addr2).lower() if pkt.addr2 else "unknown"
        packet_counts[src_mac] = packet_counts.get(src_mac, 0) + 1
        
        if pkt.subtype == 12:
            event_type = "QOS_NULL"
        else:
            event_type = "DATA"

        if event_type == "DATA" and packet_counts[src_mac] % 100 != 0:
            log_to_csv(direction, other_device.strip(), event_type, signal)
            return
            
    elif pkt.type in [0, 1]:  
        event_type = {0: "MGMT", 1: "CTRL"}[pkt.type]

    # --- 4. Print Tabular Output ---
    time_str = datetime.now().strftime("%H:%M:%S")
    dbm_str = str(signal) if signal is not None else "N/A"
    
    bucket = f"-{(abs(signal) // 10) * 10}s" if signal else "N/A"

    print(f"{time_str} | {direction:<3} | {other_device} | {event_type:<8} | {dbm_str:>3} dBm  [Bucket: {bucket}]")

    log_to_csv(direction, other_device.strip(), event_type, signal)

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
    print(f" CSV log: {CSV_FILENAME}")
    print(f"{'='*95}\n")

if __name__ == "__main__":
    ensure_monitor_mode(IFACE)

    print(f"\nStarting channel hopper on {IFACE}...")
    hopper_thread = threading.Thread(target=channel_hopper, daemon=True)
    hopper_thread.start()

    print(f"Listening on '{IFACE}' for Target: {TARGET_MAC}")
    print(f"APs are mapped silently. Press Ctrl+C anytime to see full AP summary.")
    print(f"{'TIME':<8} | {'DIR':<3} | {'OTHER DEVICE':<25} | {'EVENT':<8} | {'SIGNAL'}")
    print("-" * 75)
    
    try:
        sniff(iface=IFACE, prn=packet_handler, store=0)
    except KeyboardInterrupt:
        print_ap_summary()
    except PermissionError:
        print("Permission denied! Please run the script with 'sudo'.")
