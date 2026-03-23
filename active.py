#!/usr/bin/env python3
"""ACTIVE DEVICES DASHBOARD — Non-beacon WiFi traffic with signal history and spike detection."""
from scapy.all import sniff, Dot11Beacon, Dot11
from wifi_common import (IFACE, TARGET_MAC, extract_signal, ensure_monitor_mode,
                         start_hopper, SPIKE_THRESHOLD, mac_oui)
import sys
import os
import csv
import math
import threading
import termios
import tty
import signal
from datetime import datetime
from collections import defaultdict, deque

OUI_COLORS = [
    "\033[91m",  # Red
    "\033[92m",  # Green
    "\033[93m",  # Yellow
    "\033[94m",  # Blue
    "\033[95m",  # Magenta
    "\033[96m",  # Cyan
]

def get_oui_color(oui):
    if not oui:
        return ""
    idx = sum(ord(c) for c in oui) % len(OUI_COLORS)
    return OUI_COLORS[idx]

SESSION_TIME = datetime.now().strftime("%Y%m%d_%H%M%S")
CSV_PEER = f"peer_{SESSION_TIME}.csv"
CSV_SINGLE = f"single_{SESSION_TIME}.csv"

CLOSE_APPROACH_THRESHOLD = -50  # dBm — anything stronger is "close"
SIGNAL_HISTORY_SIZE = 20        # Rolling buffer of signal readings per device
PERIODIC_TOLERANCE = 0.35       # std/mean ratio below this = periodic

sort_mode = 'spikes'  # default: 'spikes', 'events', 'max', 'min'

def keyboard_listener():
    global sort_mode
    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)
    try:
        tty.setraw(sys.stdin.fileno())
        while True:
            ch = sys.stdin.read(1).lower()
            if ch == 's':
                sort_mode = 'spikes'
                redraw()
            elif ch == 'e':
                sort_mode = 'events'
                redraw()
            elif ch == 'm':
                sort_mode = 'max'
                redraw()
            elif ch == 'i':
                sort_mode = 'min'
                redraw()
            elif ch == '\x03':  # Ctrl+C
                os.kill(os.getpid(), signal.SIGINT)
                break
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)

# State
known_aps = {}       # BSSID -> ssid (for name resolution)
active_devices = {}  # MAC -> device dict
packet_counts = {}
total_packets = [0]
last_dbm = [None]

# Init CSVs
with open(CSV_PEER, mode='w', newline='') as f:
    csv.writer(f).writerow(["Timestamp", "Src_MAC", "Dst_MAC", "Name", "Frame_Type",
                            "Event_Type", "Signal_dBm"])
with open(CSV_SINGLE, mode='w', newline='') as f:
    csv.writer(f).writerow(["Timestamp", "Target_MAC", "Direction", "Other_Device",
                            "Event_Type", "Signal_dBm"])


def log_peer(src, dst, name, frame_type, event_type, signal):
    with open(CSV_PEER, mode='a', newline='') as f:
        csv.writer(f).writerow([datetime.now().isoformat(), src, dst, name,
                                frame_type, event_type, signal])


def log_single(direction, other, event_type, signal):
    with open(CSV_SINGLE, mode='a', newline='') as f:
        csv.writer(f).writerow([datetime.now().isoformat(), TARGET_MAC, direction,
                                other, event_type, signal])


def update_device(mac, name, signal, event_type):
    """Update or create a device entry with full signal history and spike tracking."""
    now = datetime.now()

    if mac not in active_devices:
        active_devices[mac] = {
            'name': name or mac,
            'signal': signal,
            'first_seen': now,
            'last_seen': now,
            'event_count': 1,
            'last_event': event_type,
            # Signal history
            'signal_history': deque(maxlen=SIGNAL_HISTORY_SIZE),
            'signal_min': signal,
            'signal_max': signal,
            # Spike tracking
            'spike_times': [],        # Timestamps of all spikes
            'spike_count': 0,
            'last_spike_signal': None,
            'last_spike_time': None,
            # Close approach tracking
            'close_approaches': [],   # Timestamps of close approaches (> -50 dBm)
            'close_count': 0,
            'last_close_time': None,
        }
        if signal is not None:
            active_devices[mac]['signal_history'].append((now, signal))
        return

    dev = active_devices[mac]
    prev = dev['signal']
    dev['signal'] = signal
    dev['last_seen'] = now
    dev['event_count'] += 1
    dev['last_event'] = event_type
    if name and name != mac:
        dev['name'] = name

    if signal is not None:
        dev['signal_history'].append((now, signal))

        # Update min/max
        if dev['signal_min'] is None or signal < dev['signal_min']:
            dev['signal_min'] = signal
        if dev['signal_max'] is None or signal > dev['signal_max']:
            dev['signal_max'] = signal

        # Spike detection
        if prev is not None and abs(signal - prev) >= SPIKE_THRESHOLD:
            dev['spike_count'] += 1
            dev['spike_times'].append(now)
            dev['last_spike_signal'] = signal
            dev['last_spike_time'] = now
            # Log spike to CSV
            log_peer(mac, "SPIKE", dev['name'], "SPIKE",
                     f"SPIKE_{prev}->{signal}", signal)

        # Close approach detection
        if signal > CLOSE_APPROACH_THRESHOLD:
            # Only log if this is a new approach (not within 2s of last)
            if (dev['last_close_time'] is None or
                    (now - dev['last_close_time']).total_seconds() > 2):
                dev['close_count'] += 1
                dev['close_approaches'].append(now)
                dev['last_close_time'] = now
                log_peer(mac, "CLOSE", dev['name'], "CLOSE_APPROACH",
                         f"CLOSE_{signal}dBm", signal)


def get_trend(dev):
    """Calculate signal trend from recent history: ↑ ↓ or →"""
    hist = dev['signal_history']
    if len(hist) < 3:
        return "→"
    # Compare average of last 3 vs previous 3
    recent = [s for _, s in list(hist)[-3:]]
    older = [s for _, s in list(hist)[-6:-3]] if len(hist) >= 6 else [s for _, s in list(hist)[:3]]
    avg_recent = sum(recent) / len(recent)
    avg_older = sum(older) / len(older)
    diff = avg_recent - avg_older
    if diff > 3:
        return "↑"  # Getting stronger (closer)
    elif diff < -3:
        return "↓"  # Getting weaker (farther)
    return "→"


def get_spike_pattern(dev):
    """Analyze spike timing for periodicity."""
    times = dev['spike_times']
    if len(times) < 3:
        return None  # Need at least 3 spikes to detect pattern

    # Calculate intervals between consecutive spikes
    intervals = []
    for i in range(1, len(times)):
        intervals.append((times[i] - times[i - 1]).total_seconds())

    avg = sum(intervals) / len(intervals)
    if avg == 0:
        return None

    # Standard deviation
    variance = sum((x - avg) ** 2 for x in intervals) / len(intervals)
    std = math.sqrt(variance)

    ratio = std / avg if avg > 0 else 999

    if ratio < PERIODIC_TOLERANCE:
        return f"~{avg:.0f}s PERIODIC"
    else:
        return f"~{avg:.0f}s irregular"


def redraw():
    now = datetime.now()
    target_status = f'{last_dbm[0]} dBm' if last_dbm[0] is not None else 'NOT SEEN'

    lines = []
    lines.append("\033[2J\033[H")
    lines.append(f"{'='*120}")
    lines.append(f" ACTIVE DEVICES | Pkts: {total_packets[0]} | Devices: {len(active_devices)} | Target ({TARGET_MAC}): {target_status} | {now.strftime('%H:%M:%S')}")
    lines.append(f" SORT: [{sort_mode.upper()}] (Press 's'=Spikes, 'e'=Events, 'm'=Max, 'i'=Min)  |  Single CSV: {CSV_SINGLE}")
    lines.append(f"{'='*120}")

    hdr = (f"   {'MAC':<18} {'Name':<16} {'dBm':>4} {'Trd':>3} "
           f"{'[Min..Max]':>12} {'Ago':>5} {'AvgInt':>7} {'Evts':>5} "
           f"{'Spikes':>6} {'Pattern':<16} {'Close':>5} {'Last Event':<12}")
    lines.append(hdr)
    lines.append(f"   {'-'*125}")

    if active_devices:
        try:
            term_height = os.get_terminal_size().lines
        except OSError:
            term_height = 40  # Fallback
        lines_avail = max(10, term_height - 15)  # Leave room for header/footer
        lines_used = 0

        # Group by OUI, sort groups by most recent activity
        oui_groups = defaultdict(list)
        for mac, dev in active_devices.items():
            oui_groups[mac_oui(mac)].append((mac, dev))

        sorted_groups = sorted(oui_groups.items(),
                               key=lambda g: max(d['last_seen'] for _, d in g[1]),
                               reverse=True)

        for oui, members in sorted_groups:
            if lines_used >= lines_avail:
                break
            
            if sort_mode == 'spikes':
                members.sort(key=lambda x: (x[1]['spike_count'], x[1]['last_seen']), reverse=True)
            elif sort_mode == 'events':
                members.sort(key=lambda x: (x[1]['event_count'], x[1]['last_seen']), reverse=True)
            elif sort_mode == 'max':
                members.sort(key=lambda x: (x[1]['signal_max'] if x[1]['signal_max'] is not None else -999, x[1]['last_seen']), reverse=True)
            elif sort_mode == 'min':
                members.sort(key=lambda x: (x[1]['signal_min'] if x[1]['signal_min'] is not None else 999, x[1]['last_seen']), reverse=False)

            for mac, dev in members:
                if lines_used >= lines_avail:
                    break
                sig = dev['signal']
                sig_str = f"{sig}" if sig is not None else "N/A"
                trend = get_trend(dev)

                # Min..Max range
                mn, mx = dev['signal_min'], dev['signal_max']
                if mn is not None and mx is not None:
                    range_str = f"[{mn}..{mx}]"
                else:
                    range_str = ""

                ago = (now - dev['last_seen']).total_seconds()
                ago_str = f"{ago:.0f}s"

                total_time = (dev['last_seen'] - dev['first_seen']).total_seconds()
                if dev['event_count'] > 1:
                    avg_int = f"{total_time / (dev['event_count'] - 1):.1f}s"
                else:
                    avg_int = "N/A"

                # Spike pattern
                pattern = get_spike_pattern(dev) or ""
                spike_count = dev['spike_count']

                # Close approaches
                close_count = dev['close_count']

                # Highlight target and close-approach devices
                if mac == TARGET_MAC:
                    prefix = ">>>"
                elif close_count > 0:
                    prefix = " ! "
                else:
                    prefix = "   "

                mac_padded = f"{mac:<18}"
                if len(mac) >= 8 and mac != "BROADCAST":
                    c = get_oui_color(oui)
                    mac_colored = f"{c}{mac_padded[:8]}\033[0m{mac_padded[8:]}"
                else:
                    mac_colored = mac_padded

                lines.append(
                    f"{prefix}{mac_colored} {dev['name'][:16]:<16} {sig_str:>4} "
                    f"{trend:>3} {range_str:>12} {ago_str:>5} {avg_int:>7} "
                    f"{dev['event_count']:>5} {spike_count:>6} {pattern:<16} "
                    f"{close_count:>5} {dev['last_event']:<12}"
                )
                lines_used += 1
            if lines_used < lines_avail:
                lines.append("")
                lines_used += 1

        # Close approach alert section
        close_devices = [(m, d) for m, d in active_devices.items() if d['close_count'] > 0]
        if close_devices:
            lines.append(f"{'='*120}")
            lines.append(f" ⚠  CLOSE APPROACH LOG (signal > {CLOSE_APPROACH_THRESHOLD} dBm)")
            lines.append(f"{'='*120}")
            close_devices.sort(key=lambda x: x[1]['close_count'], reverse=True)
            for mac, dev in close_devices:
                last_close = dev['last_close_time'].strftime('%H:%M:%S') if dev['last_close_time'] else "N/A"
                pattern = get_spike_pattern(dev) or "no pattern"
                lines.append(
                    f"  ! {mac:<18} {dev['name'][:16]:<16} "
                    f"Approaches: {dev['close_count']:>3}  "
                    f"Last: {last_close}  "
                    f"Peak: {dev['signal_max']} dBm  "
                    f"Spikes: {dev['spike_count']} ({pattern})"
                )
    else:
        lines.append("  (no non-beacon traffic yet)")

    lines.append(f"{'='*120}")
    sys.stdout.write("\n".join(lines) + "\n")
    sys.stdout.flush()


def export_summary_csv():
    """Export the full computed dashboard state to a summary CSV for offline review."""
    now = datetime.now()
    filename = f"summary_{SESSION_TIME}.csv"
    with open(filename, mode='w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(["MAC", "OUI", "Name", "Current_dBm", "Trend",
                         "Min_dBm", "Max_dBm", "First_Seen", "Last_Seen",
                         "Ago_Seconds", "Event_Count", "Avg_Interval_s",
                         "Last_Event", "Spike_Count", "Spike_Pattern",
                         "Close_Approaches", "Last_Close_Time", "Signal_History"])
        for mac, dev in sorted(active_devices.items(), key=lambda x: x[1]['last_seen'], reverse=True):
            trend = get_trend(dev)
            pattern = get_spike_pattern(dev) or ""
            ago = (now - dev['last_seen']).total_seconds()
            total_time = (dev['last_seen'] - dev['first_seen']).total_seconds()
            avg_int = total_time / (dev['event_count'] - 1) if dev['event_count'] > 1 else None
            # Signal history as compact string: "ts1:sig1|ts2:sig2|..."
            hist_str = "|".join(f"{t.strftime('%H:%M:%S')}:{s}" for t, s in dev['signal_history'])
            last_close = dev['last_close_time'].strftime('%H:%M:%S') if dev['last_close_time'] else ""

            writer.writerow([
                mac, mac_oui(mac), dev['name'], dev['signal'], trend,
                dev['signal_min'], dev['signal_max'],
                dev['first_seen'].strftime('%H:%M:%S'),
                dev['last_seen'].strftime('%H:%M:%S'),
                f"{ago:.0f}",
                dev['event_count'],
                f"{avg_int:.1f}" if avg_int else "",
                dev['last_event'],
                dev['spike_count'], pattern,
                dev['close_count'], last_close,
                hist_str,
            ])
    print(f"\n  Summary exported to: {filename}")
    return filename


def resolve_name(mac):
    if mac in known_aps:
        return known_aps[mac]
    if mac == "ff:ff:ff:ff:ff:ff":
        return "BROADCAST"
    return mac


def packet_handler(pkt):
    if not pkt.haslayer(Dot11):
        return

    total_packets[0] += 1
    if total_packets[0] % 200 == 0:
        redraw()

    # Quietly map beacons for name resolution, but also process them
    if pkt.haslayer(Dot11Beacon):
        bssid = str(pkt.addr3).lower() if pkt.addr3 else ""
        ssid = pkt.info.decode("utf-8", errors="ignore") or "<Hidden>"
        if bssid:
            known_aps[bssid] = ssid
        # We no longer return here. Downstream MGMT will catch subtype 8.

    # Frame processing
    src_mac = str(pkt.addr2).lower() if pkt.addr2 else "unknown"
    dst_mac = str(pkt.addr1).lower() if pkt.addr1 else "unknown"
    bssid = str(pkt.addr3).lower() if pkt.addr3 else ""
    signal = extract_signal(pkt)

    frame_type = "UNKNOWN"
    event_type = "UNKNOWN"
    log_this = False

    if pkt.type == 2:  # Data
        packet_counts[src_mac] = packet_counts.get(src_mac, 0) + 1
        if pkt.subtype == 12:
            frame_type, event_type, log_this = "DATA", "QOS_NULL", True
        else:
            frame_type = "DATA"
            event_type = f"DATA_SUB{pkt.subtype}"
            if packet_counts[src_mac] % 100 == 0:
                event_type, log_this = "DATA_BURST", True
    elif pkt.type == 0:  # Management
        frame_type = "MGMT"
        event_type = {0: "ASSOC_REQ", 1: "ASSOC_RESP", 2: "REASSOC_REQ", 3: "REASSOC_RESP",
                      4: "PROBE_REQ", 5: "PROBE_RESP", 8: "BEACON", 10: "DISASSOC", 11: "AUTH",
                      12: "DEAUTH"}.get(pkt.subtype, f"MGMT_SUB{pkt.subtype}")
        # Only log to CSV periodically for beacons to save disk, or just log all?
        # Let's log them all to stay truthful to the prompt
        log_this = True
    elif pkt.type == 1:  # Control
        frame_type = "CTRL"
        event_type = {11: "RTS", 12: "CTS", 13: "ACK"}.get(pkt.subtype, f"CTRL_SUB{pkt.subtype}")
        log_this = pkt.subtype in [11, 12]

    name = resolve_name(bssid or src_mac)

    if log_this:
        log_peer(src_mac, dst_mac, name, frame_type, event_type, signal)
        update_device(src_mac, name, signal, event_type)

    # Target-specific logging
    if TARGET_MAC in [src_mac, dst_mac, bssid]:
        if signal is not None:
            last_dbm[0] = signal
        if src_mac == TARGET_MAC:
            direction, other = "-->", resolve_name(dst_mac)
        elif dst_mac == TARGET_MAC:
            direction, other = "<--", resolve_name(src_mac)
        else:
            direction, other = "<->", resolve_name(bssid)
        update_device(TARGET_MAC, "TARGET", signal, event_type)
        log_single(direction, other, event_type, signal)


if __name__ == "__main__":
    ensure_monitor_mode(IFACE)
    print(f"Starting active device monitor on {IFACE}...")
    start_hopper(IFACE)
    
    # Start keyboard listener thread for live sorting
    kb_thread = threading.Thread(target=keyboard_listener, daemon=True)
    kb_thread.start()
    
    redraw()

    try:
        sniff(iface=IFACE, prn=packet_handler, store=0)
    except KeyboardInterrupt:
        redraw()
        export_summary_csv()
        print("Stopped.")
    except PermissionError:
        print("Permission denied! Run with 'sudo'.")
