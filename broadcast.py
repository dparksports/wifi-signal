#!/usr/bin/env python3
"""BROADCAST DASHBOARD — Passive beacon/AP monitoring with live display."""
from scapy.all import sniff, Dot11Beacon, Dot11
from wifi_common import (IFACE, extract_signal, ensure_monitor_mode, start_hopper, SPIKE_THRESHOLD)
import sys
import csv
from datetime import datetime

SESSION_TIME = datetime.now().strftime("%Y%m%d_%H%M%S")
CSV_FILE = f"peer_{SESSION_TIME}.csv"

known_aps = {}  # BSSID -> {ssid, signal, first_seen, last_seen, beacon_count, spike_time, spike_delta}
total_packets = [0]

# Initialize CSV
with open(CSV_FILE, mode='w', newline='') as f:
    writer = csv.writer(f)
    writer.writerow(["Timestamp", "BSSID", "SSID", "Event_Type", "Signal_dBm", "Prev_Signal_dBm"])


def log_csv(bssid, ssid, event_type, signal, prev_signal=None):
    with open(CSV_FILE, mode='a', newline='') as f:
        writer = csv.writer(f)
        writer.writerow([datetime.now().isoformat(), bssid, ssid, event_type, signal, prev_signal])


def redraw():
    now = datetime.now()
    lines = []
    lines.append("\033[2J\033[H")
    lines.append(f"{'='*100}")
    lines.append(f" BROADCAST DASHBOARD | Pkts: {total_packets[0]} | APs: {len(known_aps)} | {now.strftime('%H:%M:%S')}")
    lines.append(f" CSV: {CSV_FILE}")
    lines.append(f"{'='*100}")
    lines.append(f"  {'#':>3}  {'SSID':<20} {'BSSID':<18} {'dBm':>4} {'Ago':>5} {'AvgInt':>7} {'Beacons':>7} {'Spike':<20}")
    lines.append(f"  {'-'*3}  {'-'*20} {'-'*18} {'-'*4} {'-'*5} {'-'*7} {'-'*7} {'-'*20}")

    if known_aps:
        sorted_aps = sorted(known_aps.items(),
                            key=lambda x: x[1]['signal'] if x[1]['signal'] is not None else -999,
                            reverse=True)
        for i, (bssid, info) in enumerate(sorted_aps, 1):
            sig_str = f"{info['signal']}" if info['signal'] is not None else "N/A"
            ago = (now - info['last_seen']).total_seconds()
            ago_str = f"{ago:.0f}s"
            total_time = (info['last_seen'] - info['first_seen']).total_seconds()
            if info['beacon_count'] > 1:
                avg_str = f"{total_time / (info['beacon_count'] - 1):.1f}s"
            else:
                avg_str = "N/A"
            if info.get('spike_time'):
                spike_ago = (now - info['spike_time']).total_seconds()
                spike_str = f"{info['spike_delta']} ({spike_ago:.0f}s ago)"
            else:
                spike_str = ""
            lines.append(f"  {i:>3}. {info['ssid'][:20]:<20} {bssid:<18} {sig_str:>4} {ago_str:>5} {avg_str:>7} {info['beacon_count']:>7} {spike_str:<20}")

    lines.append(f"{'='*100}")
    sys.stdout.write("\n".join(lines) + "\n")
    sys.stdout.flush()


def packet_handler(pkt):
    if not pkt.haslayer(Dot11):
        return

    total_packets[0] += 1
    if total_packets[0] % 200 == 0:
        redraw()

    if not pkt.haslayer(Dot11Beacon):
        return

    bssid = str(pkt.addr3).lower() if pkt.addr3 else ""
    ssid = pkt.info.decode("utf-8", errors="ignore") or "<Hidden>"
    ap_signal = extract_signal(pkt)

    if not bssid:
        return

    now = datetime.now()

    if bssid in known_aps:
        prev_signal = known_aps[bssid]['signal']
        known_aps[bssid]['signal'] = ap_signal
        known_aps[bssid]['last_seen'] = now
        known_aps[bssid]['beacon_count'] += 1
        # Detect spike
        if ap_signal is not None and prev_signal is not None:
            if abs(ap_signal - prev_signal) >= SPIKE_THRESHOLD:
                known_aps[bssid]['spike_time'] = now
                known_aps[bssid]['spike_delta'] = f"{prev_signal}->{ap_signal}"
        if prev_signal != ap_signal:
            log_csv(bssid, ssid, "SIGNAL_CHANGE", ap_signal, prev_signal)
    else:
        known_aps[bssid] = {
            'ssid': ssid,
            'signal': ap_signal,
            'first_seen': now,
            'last_seen': now,
            'beacon_count': 1,
            'spike_time': None,
            'spike_delta': None,
        }
        log_csv(bssid, ssid, "NEW", ap_signal)


if __name__ == "__main__":
    ensure_monitor_mode(IFACE)
    print(f"Starting broadcast monitor on {IFACE}...")
    start_hopper(IFACE)
    redraw()

    try:
        sniff(iface=IFACE, prn=packet_handler, store=0)
    except KeyboardInterrupt:
        redraw()
        print("\nStopped.")
    except PermissionError:
        print("Permission denied! Run with 'sudo'.")
