"""Shared WiFi monitoring utilities for broadcast.py and active.py"""
from scapy.all import Dot11, RadioTap
import os
import sys
import subprocess
import time
import threading

IFACE = "wlx00c0ca846942"
TARGET_MAC = "26:4c:ab:4e:fb:25".lower()
SPIKE_THRESHOLD = 8  # dBm jump that counts as a "spike"


def mac_oui(mac):
    """Return the OUI prefix (first 3 octets) for grouping similar MACs."""
    return mac[:8]  # e.g. '26:4c:ab'


# ── OUI Manufacturer Database ─────────────────────────────────────────────
OUI_DB = {
    # Apple
    "00:cd:fe": "Apple", "3c:e0:72": "Apple", "a4:83:e7": "Apple",
    "ac:bc:32": "Apple", "f0:b4:79": "Apple", "14:7d:da": "Apple",
    "6c:94:f8": "Apple", "d0:03:4b": "Apple", "78:7b:8a": "Apple",
    "a8:51:ab": "Apple", "28:cf:e9": "Apple", "dc:a9:04": "Apple",
    "f4:5c:89": "Apple", "70:56:81": "Apple", "bc:52:b7": "Apple",
    "c8:69:cd": "Apple", "98:01:a7": "Apple", "7c:d1:c3": "Apple",
    # Samsung
    "00:26:37": "Samsung", "5c:3c:27": "Samsung", "40:4e:36": "Samsung",
    "78:47:1d": "Samsung", "a8:7c:01": "Samsung", "cc:07:ab": "Samsung",
    "f4:42:8f": "Samsung", "10:2b:41": "Samsung", "94:01:c2": "Samsung",
    "e4:7d:bd": "Samsung", "bc:72:b1": "Samsung", "c0:bd:d1": "Samsung",
    # Google / Nest
    "f4:f5:d8": "Google", "54:60:09": "Google", "a4:77:33": "Google",
    "94:eb:2c": "Google", "18:d6:c7": "Google",
    # Intel
    "00:1e:64": "Intel", "3c:97:0e": "Intel", "68:05:ca": "Intel",
    "8c:8d:28": "Intel", "b4:96:91": "Intel", "a0:c5:89": "Intel",
    "48:51:b7": "Intel", "34:13:e8": "Intel", "80:86:f2": "Intel",
    # Qualcomm / Atheros
    "00:03:7f": "Atheros", "00:13:74": "Atheros", "1c:b7:2c": "Atheros",
    # Broadcom
    "00:10:18": "Broadcom", "00:90:4c": "Broadcom", "d8:fe:e3": "Broadcom",
    # Cisco / Linksys
    "00:1a:a1": "Cisco", "00:25:45": "Cisco", "58:6d:8f": "Cisco",
    "c8:9e:43": "Netgear", "00:26:f2": "Netgear", "a4:2b:b0": "Netgear",
    "b0:b9:8a": "Netgear", "9c:3d:cf": "Netgear", "20:e5:2a": "Netgear",
    # TP-Link
    "50:c7:bf": "TP-Link", "60:e3:27": "TP-Link", "f4:f2:6d": "TP-Link",
    "30:b5:c2": "TP-Link", "54:af:97": "TP-Link", "14:eb:b6": "TP-Link",
    # Amazon / Ring / Echo
    "74:c2:46": "Amazon", "f0:f0:a4": "Amazon", "44:65:0d": "Amazon",
    "a0:02:dc": "Amazon", "fc:65:de": "Amazon", "38:f7:3d": "Amazon",
    # Microsoft / Xbox
    "00:50:f2": "Microsoft", "7c:1e:52": "Microsoft", "28:18:78": "Microsoft",
    # Huawei / Honor
    "00:e0:fc": "Huawei", "48:46:fb": "Huawei", "88:28:b3": "Huawei",
    "cc:a2:23": "Huawei", "70:8c:b6": "Huawei",
    # Xiaomi
    "28:6c:07": "Xiaomi", "64:09:80": "Xiaomi", "58:44:98": "Xiaomi",
    "78:02:f8": "Xiaomi", "50:64:2b": "Xiaomi",
    # Sony / PlayStation
    "00:04:1f": "Sony", "00:19:c5": "Sony", "a8:e3:ee": "Sony",
    "70:9e:29": "Sony", "fc:f1:52": "Sony",
    # LG
    "00:1c:62": "LG", "10:68:3f": "LG", "cc:fa:00": "LG",
    "40:b0:fa": "LG", "a8:23:fe": "LG",
    # Nintendo
    "00:26:08": "Nintendo", "00:09:bf": "Nintendo", "34:af:2c": "Nintendo",
    "58:b0:d4": "Nintendo", "7c:bb:8a": "Nintendo", "e8:4e:ce": "Nintendo",
    # Roku
    "d8:31:34": "Roku", "c8:3a:6b": "Roku", "b0:a7:37": "Roku",
    # Sonos
    "00:0e:58": "Sonos", "b8:e9:37": "Sonos", "48:a6:b8": "Sonos",
    # Ring
    "4c:e1:73": "Ring", "54:e0:19": "Ring",
    # Wyze
    "2c:aa:8e": "Wyze", "d0:3f:27": "Wyze",
    # Espressif (ESP32/ESP8266 IoT)
    "24:6f:28": "Espressif", "30:ae:a4": "Espressif", "ac:67:b2": "Espressif",
    "84:cc:a8": "Espressif",
    # Raspberry Pi
    "b8:27:eb": "RPi", "dc:a6:32": "RPi", "e4:5f:01": "RPi",
    # Aruba / HP
    "00:0b:86": "Aruba", "24:de:c6": "Aruba", "d8:c7:c8": "Aruba",
    # Ubiquiti
    "80:2a:a8": "Ubiquiti", "f0:9f:c2": "Ubiquiti", "68:72:51": "Ubiquiti",
    "24:a4:3c": "Ubiquiti",
    # Dell
    "00:14:22": "Dell", "f4:8e:38": "Dell", "18:db:f2": "Dell",
    # Lenovo
    "00:06:1b": "Lenovo", "28:d2:44": "Lenovo", "e8:6a:64": "Lenovo",
    # HP
    "00:1a:4b": "HP", "3c:d9:2b": "HP", "94:57:a5": "HP",
    # Motorola
    "00:04:56": "Motorola", "68:c4:4d": "Motorola", "40:88:05": "Motorola",
    # OnePlus
    "94:65:2d": "OnePlus", "c0:ee:fb": "OnePlus",
    # Tesla
    "4c:fc:aa": "Tesla", "00:eb:2d": "Tesla",
    # Nest / Google Home
    "18:b4:30": "Nest", "64:16:66": "Nest",
    # Bose
    "04:52:c7": "Bose", "08:df:1f": "Bose",
    # JBL / Harman
    "00:0a:f5": "Harman", "70:99:1c": "JBL",
    # Eero (mesh)
    "f8:bb:bf": "Eero",
    # Honeywell
    "00:d0:2d": "Honeywell",
    # Vizio
    "00:19:9d": "Vizio",
    # Logitech
    "00:04:20": "Logitech",
}


def is_randomized_mac(mac):
    """Check if a MAC address uses a locally administered (randomized) address.
    Bit 1 of the first octet is set in locally administered addresses."""
    try:
        first_byte = int(mac[:2], 16)
        return bool(first_byte & 0x02)
    except (ValueError, IndexError):
        return False


def oui_lookup(mac):
    """Look up the manufacturer from the OUI prefix.
    Returns 'Random' for randomized MACs, company name for known OUIs,
    or None if unknown."""
    if not mac or len(mac) < 8:
        return None
    if is_randomized_mac(mac):
        return "Random"
    prefix = mac[:8].lower()
    return OUI_DB.get(prefix, None)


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
