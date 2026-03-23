#!/usr/bin/env python3
"""PER-MAC CSV LOGGER — Writes one CSV per MAC address with computed metrics + compact dashboard."""
from scapy.all import sniff, Dot11Beacon, Dot11
from wifi_common import (IFACE, TARGET_MAC, extract_signal, ensure_monitor_mode,
                         start_hopper, SPIKE_THRESHOLD, mac_oui, oui_lookup)
import sys
import os
import csv
import math
import threading
import termios
import tty
import signal
import zlib
import re
from datetime import datetime
from collections import defaultdict, deque

# ── Config ──────────────────────────────────────────────────────────────────
SESSION_TIME = datetime.now().strftime("%Y%m%d_%H%M%S")
MAC_LOG_DIR = f"mac_logs_{SESSION_TIME}"

CLOSE_APPROACH_THRESHOLD = -50
SIGNAL_HISTORY_SIZE = 20
PERIODIC_TOLERANCE = 0.35
SPIKE_THRESHOLD_LOCAL = SPIKE_THRESHOLD  # from wifi_common (8 dBm)

# ── Colors ──────────────────────────────────────────────────────────────
_CODES = [
    91, 92, 93, 94, 95, 96,        # Standard brights
    196, 202, 208, 214, 220, 226,  # Reds => Yellows
    118, 154, 46, 82,              # Greens
    51, 45, 39, 33,                # Cyans => Blues
    201, 198, 161, 135             # Magentas => Purples
]
GROUP_COLORS = [f"\033[{c}m" if c < 100 else f"\033[38;5;{c}m" for c in _CODES]

def get_group_color(key):
    if not key:
        return ""
    idx = zlib.crc32(key.encode('utf-8')) % len(GROUP_COLORS)
    return GROUP_COLORS[idx]

def get_group_key(mac, name):
    """Extract a common prefix to group related APs (e.g. 'Network' and 'Network_EXT')."""
    if not name or name == mac or name in ("BROADCAST", "TARGET", "unknown", "<Hidden>"):
        return mac[3:8] if len(mac) >= 8 and mac != "BROADCAST" else mac
    base_name = re.sub(r'([-_]EXT|[-_]guest|[-_]5G|[-_]2\.4G|[_]5G2| 5G)$', '', name, flags=re.IGNORECASE)
    return base_name.lower()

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
mobile_devices = {}  # destination MACs not in known_aps
packet_counts = {}
total_packets = [0]
last_dbm = [None]
mac_csv_initialized = set()  # Track which MAC CSVs have headers written


def safe_mac_filename(mac):
    """Convert MAC address to a safe filename: 3c:84:6a:66:94:49 -> 3c-84-6a-66-94-49.csv"""
    return mac.replace(":", "-") + ".csv"
def chown_to_user(filepath):
    """If running as sudo, change ownership to the original user."""
    sudo_uid = os.environ.get('SUDO_UID')
    sudo_gid = os.environ.get('SUDO_GID')
    if sudo_uid and sudo_gid:
        try:
            os.chown(filepath, int(sudo_uid), int(sudo_gid))
        except Exception:
            pass


def ensure_mac_csv(mac):
    """Create the per-MAC CSV with header if it doesn't exist yet."""
    if mac in mac_csv_initialized:
        return
    os.makedirs(MAC_LOG_DIR, exist_ok=True)
    chown_to_user(MAC_LOG_DIR)
    
    filepath = os.path.join(MAC_LOG_DIR, safe_mac_filename(mac))
    with open(filepath, mode='w', newline='') as f:
        csv.writer(f).writerow([
            "Records", "Timestamp", "dBm", "Min", "Max",
            "Trend", "Avo", "AvgInt", "Events", "Spikes",
            "Pattern", "Close", "Last_Event", "Source", "Destination", "Motion"
        ])
    chown_to_user(filepath)
    mac_csv_initialized.add(mac)


def append_mac_csv(mac, dev, signal, event_type, src_mac=None, dst_mac=None):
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

    motion_label, _ = get_motion_status(dev)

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
            src_mac if src_mac else "",
            dst_mac if dst_mac else "",
            motion_label
        ])


# ── Keyboard listener ──────────────────────────────────────────────────────
def keyboard_listener():
    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)
    try:
        tty.setraw(sys.stdin.fileno())
        while True:
            ch = sys.stdin.read(1).lower()
            if ch == '\x03':  # Ctrl+C
                os.kill(os.getpid(), signal.SIGINT)
                break
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)


# ── Device tracking ────────────────────────────────────────────────────────
def update_device(mac, name, sig, event_type, src_mac=None, dst_mac=None):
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
            'last_src': src_mac,
            'last_dst': dst_mac,
        }
        if sig is not None:
            active_devices[mac]['signal_history'].append((now, sig))
        # Write first row to per-MAC CSV
        append_mac_csv(mac, active_devices[mac], sig, event_type, src_mac, dst_mac)
        return

    dev = active_devices[mac]
    prev = dev['signal']
    dev['signal'] = sig
    dev['last_seen'] = now
    dev['event_count'] += 1
    dev['last_event'] = event_type
    dev['last_src'] = src_mac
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
    append_mac_csv(mac, dev, sig, event_type, src_mac, dst_mac)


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


def get_motion_status(dev):
    """Classify device motion from signal variance and spike patterns.
    Returns (label, ansi_color) tuple."""
    hist = dev['signal_history']
    signals = [s for _, s in hist]
    
    if len(signals) < 4:
        return ("", "")
    
    # Compute standard deviation of recent signal readings
    mean = sum(signals) / len(signals)
    variance = sum((s - mean) ** 2 for s in signals) / len(signals)
    std = math.sqrt(variance)
    
    # Compute signal range
    sig_range = max(signals) - min(signals)
    
    # Check for periodic spike pattern
    pattern = get_spike_pattern(dev)
    is_periodic = pattern and "PERIODIC" in pattern
    
    # Classification thresholds:
    # MOVING: high std dev (>5) or wide range (>15) — indicates physical movement
    # PERIODIC: spike pattern detected — regular approach/departure cycle
    # STATIC: low variance — stationary device
    if std > 5 or sig_range > 15:
        return ("MOVING", "\033[91m")   # Red
    elif is_periodic:
        return ("PERIODIC", "\033[93m") # Yellow
    else:
        return ("STATIC", "\033[92m")   # Green


# ── Dashboard ──────────────────────────────────────────────────────────────
def redraw():
    now = datetime.now()
    target_status = f'{last_dbm[0]} dBm' if last_dbm[0] is not None else 'NOT SEEN'

    lines = []
    lines.append("\033[2J\033[H")
    lines.append(
        f" Pkts:{total_packets[0]}  Devs:{len(active_devices)}  "
        f"Target:{target_status}  {now.strftime('%H:%M:%S')}  "
        f"Logs:{MAC_LOG_DIR}/"
    )

    hdr = (f" {'MAC':<18}{'Name':<14}{'Vendor':<10}{'dBm':>5}{'Trd':>4}"
           f"{'Min':>5}{'Max':>5}{'Avg':>5}{'Int(s)':>8}"
           f"{'Evts':>6}{'Spik':>5} {'Pattern':<16}{'Motion':<10}"
           f"{'LastEvent':<14} {'Source':<18}{'Destination':<18}")
    lines.append(hdr)

    if active_devices:
        dash_groups = defaultdict(list)
        for mac, dev in active_devices.items():
            if mac == "BROADCAST":
                dash_groups["BROADCAST"].append((mac, dev))
            else:
                key = get_group_key(mac, dev['name'])
                dash_groups[key].append((mac, dev))

        # Always sort groups alphabetically by their group key
        sorted_groups = sorted(dash_groups.items(), key=lambda g: g[0])

        for group_idx, (group_key, members) in enumerate(sorted_groups):
            # Sort internally by Name (ascending), then fallback to last_seen descending
            members.sort(key=lambda x: (x[1]['name'].lower(), -x[1]['last_seen'].timestamp()))
            
            for mac, dev in members:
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
                motion_label, motion_color = get_motion_status(dev)
                motion_str = f"{motion_color}{motion_label:<10}\033[0m" if motion_color else f"{motion_label:<10}"
                src = dev.get('last_src') or ""
                if src == "ff:ff:ff:ff:ff:ff": src = "ff"
                dst = dev.get('last_dst') or ""
                if dst == "ff:ff:ff:ff:ff:ff": dst = "ff"

                # OUI vendor lookup
                vendor = oui_lookup(mac) or ""

                # Use the group key to generate the block color
                if len(mac) >= 8 and mac != "BROADCAST":
                    c = get_group_color(group_key)
                    # ANSI codes add invisible chars, so we construct the padding carefully
                    base_mac = f"{mac:<18}"
                    mac_colored = f"{c}{base_mac[:8]}\033[0m{base_mac[8:]}"
                else:
                    mac_colored = f"{mac:<18}"

                lines.append(
                    f" {mac_colored}{dev['name'][:14]:<14}{vendor:<10}{sig_colored}{trend:>4}"
                    f"{mn_str:>5}{mx_str:>5}{avo_str:>5}{avg_int:>8}"
                    f"{dev['event_count']:>6}{spike_count:>5} {pattern:<16}{motion_str}"
                    f"{dev['last_event']:<14} {src:<18}{dst:<18}"
                )
            
            # Add an empty row between groups
            if group_idx < len(sorted_groups) - 1:
                lines.append("")
    else:
        lines.append("  (no traffic yet)")

    # ── Mobile Devices section ──────────────────────────────────────────────
    # Filter out any dst MACs that have since been resolved as APs
    mobile_macs = {m: d for m, d in mobile_devices.items() if m not in known_aps}
    if mobile_macs:
        lines.append("")
        lines.append(f" \033[1m── Mobile Devices ({len(mobile_macs)}) ──\033[0m")
        lines.append(f" {'MAC':<18}{'Pkts':>6}  {'Last Src':<18}{'Last Event':<14}{'Age':>8}")
        top_mobiles = sorted(mobile_macs.items(), key=lambda x: x[1]['last_seen'], reverse=True)[:10]
        for mac, info in top_mobiles:
            age = (now - info['last_seen']).total_seconds()
            if age < 60:
                age_str = f"{age:.0f}s"
            else:
                age_str = f"{age/60:.1f}m"
            lines.append(
                f" {mac:<18}{info['count']:>6}  {info['last_src']:<18}{info['last_event']:<14}{age_str:>8}"
            )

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
        update_device(src_mac, name, sig, event_type, src_mac, dst_mac)
        # Track destination MAC as a mobile device if it's not a known AP
        if dst_mac and dst_mac not in ("unknown", "ff:ff:ff:ff:ff:ff") and dst_mac not in known_aps:
            now = datetime.now()
            if dst_mac not in mobile_devices:
                mobile_devices[dst_mac] = {'first_seen': now, 'last_seen': now, 'count': 1, 'last_src': src_mac, 'last_event': event_type}
            else:
                mobile_devices[dst_mac]['last_seen'] = now
                mobile_devices[dst_mac]['count'] += 1
                mobile_devices[dst_mac]['last_src'] = src_mac
                mobile_devices[dst_mac]['last_event'] = event_type

    # Target-specific tracking
    if TARGET_MAC in [src_mac, dst_mac, bssid]:
        if sig is not None:
            last_dbm[0] = sig
        if src_mac == TARGET_MAC:
            pass  # already handled above
        else:
            update_device(TARGET_MAC, "TARGET", sig, event_type, src_mac, dst_mac)


# ── Main ───────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    ensure_monitor_mode(IFACE)
    os.makedirs(MAC_LOG_DIR, exist_ok=True)
    chown_to_user(MAC_LOG_DIR)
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
