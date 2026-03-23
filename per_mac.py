#!/usr/bin/env python3
"""PER-MAC CSV LOGGER — Writes one CSV per MAC address with computed metrics + compact dashboard."""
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

# ── Config ──────────────────────────────────────────────────────────────────
SESSION_TIME = datetime.now().strftime("%Y%m%d_%H%M%S")
MAC_LOG_DIR = f"mac_logs_{SESSION_TIME}"

CLOSE_APPROACH_THRESHOLD = -50
SIGNAL_HISTORY_SIZE = 20
PERIODIC_TOLERANCE = 0.35
SPIKE_THRESHOLD_LOCAL = SPIKE_THRESHOLD  # from wifi_common (8 dBm)

sort_mode = 'spikes'

# ── OUI Colors ──────────────────────────────────────────────────────────────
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

def get_dbm_color(sig):
    if sig is None:
        return ""
    # Treat dBm as absolute proximity: 
    # under 40 (>-40) is RED (very close alert)
    # 40 to 60 is ORANGE/YELLOW (warning)
    # above 60 (<-60) is GREEN (safe/far)
    if sig > -40:
        return "\033[91m" # Red
    if sig >= -60:
        return "\033[93m" # Yellow (closest to Orange in base ANSI)
    return "\033[92m"     # Green

# ── State ───────────────────────────────────────────────────────────────────
known_aps = {}
active_devices = {}
packet_counts = {}
total_packets = [0]
last_dbm = [None]
mac_csv_initialized = set()  # Track which MAC CSVs have headers written


def safe_mac_filename(mac):
    """Convert MAC address to a safe filename: 3c:84:6a:66:94:49 -> 3c-84-6a-66-94-49.csv"""
    return mac.replace(":", "-") + ".csv"


def ensure_mac_csv(mac):
    """Create the per-MAC CSV with header if it doesn't exist yet."""
    if mac in mac_csv_initialized:
        return
    os.makedirs(MAC_LOG_DIR, exist_ok=True)
    filepath = os.path.join(MAC_LOG_DIR, safe_mac_filename(mac))
    with open(filepath, mode='w', newline='') as f:
        csv.writer(f).writerow([
            "Records", "Timestamp", "dBm", "Min", "Max",
            "Trend", "Avo", "AvgInt", "Events", "Spikes",
            "Pattern", "Close", "Last_Event", "Receiver"
        ])
    mac_csv_initialized.add(mac)


def append_mac_csv(mac, dev, signal, event_type, dst_mac=None):
    """Append a row to the per-MAC CSV with all computed metrics."""
    ensure_mac_csv(mac)
    now = datetime.now()

    trend = get_trend(dev)
    pattern = get_spike_pattern(dev) or ""

    # Compute average signal (avo) from history
    hist_signals = [s for _, s in dev['signal_history']]
    avo = f"{sum(hist_signals) / len(hist_signals):.0f}" if hist_signals else ""

    # Average interval
    total_time = (dev['last_seen'] - dev['first_seen']).total_seconds()
    if dev['event_count'] > 1:
        avg_int = f"{total_time / (dev['event_count'] - 1):.1f}"
    else:
        avg_int = ""

    filepath = os.path.join(MAC_LOG_DIR, safe_mac_filename(mac))
    with open(filepath, mode='a', newline='') as f:
        csv.writer(f).writerow([
            dev['event_count'],
            now.isoformat(),
            signal if signal is not None else "",
            dev['signal_min'] if dev['signal_min'] is not None else "",
            dev['signal_max'] if dev['signal_max'] is not None else "",
            trend,
            avo,
            avg_int,
            dev['event_count'],
            dev['spike_count'],
            pattern,
            dev['close_count'],
            dev['last_event'],
            dst_mac if dst_mac else ""
        ])


# ── Keyboard listener ──────────────────────────────────────────────────────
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
            elif ch == 'o':
                sort_mode = 'oui'
                redraw()
            elif ch == '\x03':  # Ctrl+C
                os.kill(os.getpid(), signal.SIGINT)
                break
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)


# ── Device tracking ────────────────────────────────────────────────────────
def update_device(mac, name, sig, event_type, dst_mac=None):
    """Update or create a device entry with full signal history and spike tracking."""
    now = datetime.now()

    if mac not in active_devices:
        active_devices[mac] = {
            'name': name or mac,
            'signal': sig,
            'first_seen': now,
            'last_seen': now,
            'event_count': 1,
            'last_event': event_type,
            'signal_history': deque(maxlen=SIGNAL_HISTORY_SIZE),
            'signal_min': sig,
            'signal_max': sig,
            'spike_times': [],
            'spike_count': 0,
            'last_spike_signal': None,
            'last_spike_time': None,
            'close_approaches': [],
            'close_count': 0,
            'last_close_time': None,
            'last_dst': dst_mac,
        }
        if sig is not None:
            active_devices[mac]['signal_history'].append((now, sig))
        # Write first row to per-MAC CSV
        append_mac_csv(mac, active_devices[mac], sig, event_type, dst_mac)
        return

    dev = active_devices[mac]
    prev = dev['signal']
    dev['signal'] = sig
    dev['last_seen'] = now
    dev['event_count'] += 1
    dev['last_event'] = event_type
    dev['last_dst'] = dst_mac
    if name and name != mac:
        dev['name'] = name

    if sig is not None:
        dev['signal_history'].append((now, sig))

        if dev['signal_min'] is None or sig < dev['signal_min']:
            dev['signal_min'] = sig
        if dev['signal_max'] is None or sig > dev['signal_max']:
            dev['signal_max'] = sig

        # Spike detection
        if prev is not None and abs(sig - prev) >= SPIKE_THRESHOLD_LOCAL:
            dev['spike_count'] += 1
            dev['spike_times'].append(now)
            dev['last_spike_signal'] = sig
            dev['last_spike_time'] = now

        # Close approach
        if sig > CLOSE_APPROACH_THRESHOLD:
            if (dev['last_close_time'] is None or
                    (now - dev['last_close_time']).total_seconds() > 2):
                dev['close_count'] += 1
                dev['close_approaches'].append(now)
                dev['last_close_time'] = now

    # Append row to per-MAC CSV
    append_mac_csv(mac, dev, sig, event_type)


# ── Analytics ──────────────────────────────────────────────────────────────
def get_trend(dev):
    hist = dev['signal_history']
    if len(hist) < 3:
        return "→"
    recent = [s for _, s in list(hist)[-3:]]
    older = [s for _, s in list(hist)[-6:-3]] if len(hist) >= 6 else [s for _, s in list(hist)[:3]]
    avg_recent = sum(recent) / len(recent)
    avg_older = sum(older) / len(older)
    diff = avg_recent - avg_older
    if diff > 3:
        return "↑"
    elif diff < -3:
        return "↓"
    return "→"


def get_spike_pattern(dev):
    times = dev['spike_times']
    if len(times) < 3:
        return None
    intervals = []
    for i in range(1, len(times)):
        intervals.append((times[i] - times[i - 1]).total_seconds())
    avg = sum(intervals) / len(intervals)
    if avg == 0:
        return None
    variance = sum((x - avg) ** 2 for x in intervals) / len(intervals)
    std = math.sqrt(variance)
    ratio = std / avg if avg > 0 else 999
    if ratio < PERIODIC_TOLERANCE:
        return f"~{avg:.0f}s PERIODIC"
    else:
        return f"~{avg:.0f}s irregular"


# ── Dashboard ──────────────────────────────────────────────────────────────
def redraw():
    now = datetime.now()
    target_status = f'{last_dbm[0]} dBm' if last_dbm[0] is not None else 'NOT SEEN'

    lines = []
    lines.append("\033[2J\033[H")
    lines.append(
        f" Pkts:{total_packets[0]}  Devs:{len(active_devices)}  "
        f"Target:{target_status}  {now.strftime('%H:%M:%S')}  "
        f"Sort:[{sort_mode.upper()}] s/e/m/i/o  Logs:{MAC_LOG_DIR}/"
    )

    hdr = (f" {'MAC':<18}{'Name':<14}{'dBm':>5}{'Trd':>4}"
           f"{'Min':>5}{'Max':>5}{'Avo':>5}{'AvgInt':>8}"
           f"{'Evts':>6}{'Spk':>5}{'Pattern':<17}"
           f"{'Last Event':<14}")
    lines.append(hdr)

    if active_devices:
        oui_groups = defaultdict(list)
        for mac, dev in active_devices.items():
            # Group by 2nd and 3rd bytes (mac[3:8]) to catch virtual BSSIDs (e.g. 42:37:86 and 46:37:86)
            key = mac[3:8] if len(mac) >= 8 and mac != "BROADCAST" else mac
            oui_groups[key].append((mac, dev))

        if sort_mode == 'oui':
            sorted_groups = sorted(oui_groups.items(), key=lambda g: g[0])
        else:
            sorted_groups = sorted(oui_groups.items(),
                                   key=lambda g: max(d['last_seen'] for _, d in g[1]),
                                   reverse=True)

        devs = []
        for oui, members in sorted_groups:
            if sort_mode == 'spikes':
                members.sort(key=lambda x: (x[1]['spike_count'], x[1]['last_seen']), reverse=True)
            elif sort_mode == 'events':
                members.sort(key=lambda x: (x[1]['event_count'], x[1]['last_seen']), reverse=True)
            elif sort_mode == 'max':
                members.sort(key=lambda x: (x[1]['signal_max'] if x[1]['signal_max'] is not None else -999, x[1]['last_seen']), reverse=True)
            elif sort_mode == 'min':
                members.sort(key=lambda x: (x[1]['signal_min'] if x[1]['signal_min'] is not None else 999, x[1]['last_seen']), reverse=False)
            elif sort_mode == 'oui':
                members.sort(key=lambda x: x[1]['last_seen'], reverse=True)
            
            devs.extend(members)

        for i, (mac, dev) in enumerate(devs):
            sig = dev['signal']
            sig_str = f"{sig}" if sig is not None else "N/A"
            c_sig = get_dbm_color(sig)
            sig_colored = f"{c_sig}{sig_str:>5}\033[0m" if c_sig else f"{sig_str:>5}"
            trend = get_trend(dev)

            mn = dev['signal_min']
            mx = dev['signal_max']
            mn_str = f"{mn}" if mn is not None else ""
            mx_str = f"{mx}" if mx is not None else ""

            hist_signals = [s for _, s in dev['signal_history']]
            avo_str = f"{sum(hist_signals) / len(hist_signals):.0f}" if hist_signals else ""

            total_time = (dev['last_seen'] - dev['first_seen']).total_seconds()
            if dev['event_count'] > 1:
                avg_int = f"{total_time / (dev['event_count'] - 1):.1f}s"
            else:
                avg_int = ""

            pattern = get_spike_pattern(dev) or ""
            spike_count = dev['spike_count']
            dst = dev.get('last_dst') or ""

            # Use the same grouping key (mac[3:8]) to generate the color so the block matches visually
            color_key = mac[3:8] if len(mac) >= 8 and mac != "BROADCAST" else mac
            if len(mac) >= 8 and mac != "BROADCAST":
                c = get_oui_color(color_key)
                # ANSI codes add 9 invisible chars, but we pre-pad the visible base to 18
                base_mac = f"{mac:<18}"
                mac_colored = f"{c}{base_mac[:8]}\033[0m{base_mac[8:]}"
            else:
                mac_colored = f"{mac:<18}"

            lines.append(
                f" {mac_colored}{dev['name'][:14]:<14}{sig_colored}{trend:>4}"
                f"{mn_str:>5}{mx_str:>5}{avo_str:>5}{avg_int:>8}"
                f"{dev['event_count']:>6}{spike_count:>5} {pattern:<16}"
                f"{dev['last_event']:<14} {dst:<18}"
            )
    else:
        lines.append("  (no traffic yet)")

    sys.stdout.write("\r\n".join(lines) + "\r\n")
    sys.stdout.flush()


# ── Name resolution ────────────────────────────────────────────────────────
def resolve_name(mac):
    if mac in known_aps:
        return known_aps[mac]
    if mac == "ff:ff:ff:ff:ff:ff":
        return "BROADCAST"
    return mac


# ── Packet handler ─────────────────────────────────────────────────────────
def packet_handler(pkt):
    if not pkt.haslayer(Dot11):
        return

    total_packets[0] += 1
    if total_packets[0] % 200 == 0:
        redraw()

    # Map beacons for name resolution
    if pkt.haslayer(Dot11Beacon):
        bssid = str(pkt.addr3).lower() if pkt.addr3 else ""
        ssid = pkt.info.decode("utf-8", errors="ignore") or "<Hidden>"
        if bssid:
            known_aps[bssid] = ssid

    # Frame processing
    src_mac = str(pkt.addr2).lower() if pkt.addr2 else "unknown"
    dst_mac = str(pkt.addr1).lower() if pkt.addr1 else "unknown"
    bssid = str(pkt.addr3).lower() if pkt.addr3 else ""
    sig = extract_signal(pkt)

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
        log_this = True
    elif pkt.type == 1:  # Control
        frame_type = "CTRL"
        event_type = {11: "RTS", 12: "CTS", 13: "ACK"}.get(pkt.subtype, f"CTRL_SUB{pkt.subtype}")
        log_this = pkt.subtype in [11, 12]

    name = resolve_name(bssid or src_mac)

    if log_this:
        update_device(src_mac, name, sig, event_type)

    # Target-specific tracking
    if TARGET_MAC in [src_mac, dst_mac, bssid]:
        if sig is not None:
            last_dbm[0] = sig
        if src_mac == TARGET_MAC:
            pass  # already handled above
        else:
            update_device(TARGET_MAC, "TARGET", sig, event_type)


# ── Main ───────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    ensure_monitor_mode(IFACE)
    os.makedirs(MAC_LOG_DIR, exist_ok=True)
    print(f"Starting per-MAC logger on {IFACE}...")
    print(f"Per-MAC CSVs → {MAC_LOG_DIR}/")
    start_hopper(IFACE)

    kb_thread = threading.Thread(target=keyboard_listener, daemon=True)
    kb_thread.start()

    redraw()

    try:
        sniff(iface=IFACE, prn=packet_handler, store=0)
    except KeyboardInterrupt:
        redraw()
        print(f"\n  Per-MAC CSVs saved in: {MAC_LOG_DIR}/")
        print(f"  Total MAC files: {len(mac_csv_initialized)}")
        print("Stopped.")
    except PermissionError:
        print("Permission denied! Run with 'sudo'.")
