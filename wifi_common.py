"""Shared WiFi monitoring utilities for broadcast.py and active.py"""
from scapy.all import Dot11, RadioTap
import os
import sys
import subprocess
import time
import threading

IFACE = "wlx00c0ca846942"
TARGET_MAC = "26:4c:ab:ae:fb:25".lower()
SPIKE_THRESHOLD = 8  # dBm jump that counts as a "spike"


def mac_oui(mac):
    """Return the OUI prefix (first 3 octets) for grouping similar MACs."""
    return mac[:8]  # e.g. '26:4c:ab'


def extract_signal(pkt):
    """Try multiple RadioTap fields to extract signal strength (dBm)."""
    if not pkt.haslayer(RadioTap):
        return None
    rt = pkt[RadioTap]
    for field in ['dbm_antsignal', 'dBm_AntSignal', 'antsignal']:
        val = getattr(rt, field, None)
        if val is not None:
            if isinstance(val, (list, tuple)):
                return int(val[0]) if val else None
            return int(val)
    try:
        if hasattr(rt, 'notdecoded') and rt.notdecoded:
            import struct
            sig = struct.unpack('b', bytes([rt.notdecoded[0]]))[0]
            if -100 < sig < 0:
                return sig
    except Exception:
        pass
    return None


def ensure_monitor_mode(iface):
    """Check and force monitor mode if needed."""
    try:
        result = subprocess.run(["iw", "dev", iface, "info"], capture_output=True, text=True, check=True)
        if "type monitor" not in result.stdout:
            print(f"[SYSTEM] Interface {iface} is NOT in monitor mode. Forcing...")
            subprocess.run(["ip", "link", "set", iface, "down"], check=True)
            subprocess.run(["iw", "dev", iface, "set", "type", "monitor"], check=True)
            subprocess.run(["ip", "link", "set", iface, "up"], check=True)
            print(f"[SYSTEM] Forced {iface} into monitor mode!")
        else:
            print(f"[SYSTEM] {iface} already in monitor mode.")
    except Exception as e:
        print(f"[ERROR] Could not set monitor mode: {e}")
        print("        Try: sudo airmon-ng check kill")


def channel_hopper(iface):
    """Hop through 2.4GHz channels in a loop."""
    channels = list(range(1, 14))
    while True:
        for ch in channels:
            os.system(f"iw dev {iface} set channel {ch} > /dev/null 2>&1")
            time.sleep(0.5)


def start_hopper(iface):
    """Start channel hopper in a daemon thread."""
    t = threading.Thread(target=channel_hopper, args=(iface,), daemon=True)
    t.start()
    return t
