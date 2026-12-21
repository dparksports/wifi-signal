# sensingv4 — WiFi Signal Monitor

Real-time WiFi traffic monitoring dashboard with per-device signal tracking, SSID-based grouping, and mobile device detection.

## Features

- **Live Dashboard** — Color-coded terminal UI refreshed every 200 packets
- **SSID Grouping** — Devices auto-grouped by network name (merges `_EXT`, `-5G` variants)
- **dBm Proximity Alerts** — Signal strength color-coded: 🟢 far (<-60), 🟡 medium (-60 to -40), 🔴 close (>-40)
- **Spike Detection** — Tracks sudden signal jumps with periodic pattern analysis
- **Per-MAC CSV Logging** — Individual CSV file per device with full signal history
- **Mobile Devices Section** — Tracks destination MACs not in the AP list (phones, laptops, IoT)
- **Source & Destination** — Both ends of every packet logged and displayed

## Requirements

```
pip install scapy          # or: pip install -r requirements.txt
```

A monitor-mode capable WiFi adapter is required. The scripts flip the interface
into monitor mode themselves via `ip`/`iw` (iproute2, standard on Ubuntu/Debian);
`aircrack-ng` is optional, only suggested for `airmon-ng check kill` if other
processes interfere.

## Usage

```bash
sudo python3 per_mac.py
```

The script automatically:
1. Enables monitor mode on the configured interface
2. Starts channel hopping across 2.4 GHz channels
3. Creates a `mac_logs_<timestamp>/` directory with per-device CSV files
4. Displays a live dashboard grouped by SSID

Press `Ctrl+C` to stop and print a session summary.

## Configuration

Edit the constants at the top of `wifi_common.py`:

| Variable | Default | Description |
|----------|---------|-------------|
| `IFACE` | *(the author's USB adapter — edit it)* | WiFi adapter interface name |
| `TARGET_MAC` | *(the author's watched device — edit it)* | Specific MAC to highlight |
| `SPIKE_THRESHOLD` | `8` | dBm jump to count as a spike |

The committed `IFACE`/`TARGET_MAC` values are the author's own adapter and
target, kept out of this README on purpose — set them to yours before running.

## Dashboard Columns

| Column | Description |
|--------|-------------|
| MAC | Device MAC address (first 8 chars colored by SSID group) |
| Name | Resolved SSID or AP name |
| Vendor | OUI-based manufacturer lookup |
| dBm | Current signal strength (color-coded by proximity) |
| Trd | Signal trend arrow (↑ rising, ↓ falling, → stable) |
| Min/Max | Signal range seen |
| Avg | Rolling average of last 20 readings |
| Int(s) | Average interval between packets |
| Evts | Total event count |
| Spik | Spike count |
| Pattern | Detected periodic spike pattern |
| Motion | Motion inference from signal dynamics |
| LastEvent | Packet type (BEACON, PROBE_REQ, etc.) |
| Source | Transmitter MAC |
| Destination | Receiver MAC (`ff` = broadcast) |

## Files

| File | Purpose |
|------|---------|
| `per_mac.py` | Main dashboard + per-device CSV logger |
| `active.py` | Simpler active device scanner |
| `broadcast.py` | Passive beacon/AP monitoring dashboard |
| `wifi_monitor.py` | Continuous 2.4 GHz channel-hopping event sniffer |
| `qos_null_monitor.py` | Targeted QoS Null frame listener |
| `detector.py` / `slow-detector.py` | High-rate and low-rate sensing-stream detectors |
| `activity_detector.py` | CSI activity-detection **template** (needs CSI firmware such as Nexmon or the ESP32 CSI tool — inert on a stock adapter) |
| `esp-hunter.py` / `esp-plot.py` | RF-proximity device hunter and its log plotter |
| `scan_wifi.py` | Active SSID scan via `pywifi` (the only script needing it) |
| `event.py` / `analyze_events.py` | Event logger and CSV session summariser |
| `wifi_common.py` | Shared config, OUI lookup, signal extraction |

## Validation status

These are informal experiments, not a validated detector: the repository
commits no capture or run output demonstrating detection against a real
Wi-Fi sensing transmitter, so treat the dashboard's readings and the
detectors' alerts as investigation aids, not ground truth.

---

Copyright © 2026 Dan Park.
Released under the [Apache License 2.0](LICENSE).
Made with ❤️ in California.
