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
sudo apt install aircrack-ng
pip install scapy
```

A monitor-mode capable WiFi adapter is required.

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
| `IFACE` | `wlx00c0ca846942` | WiFi adapter interface name |
| `TARGET_MAC` | `26:4c:ab:4e:fb:25` | Specific MAC to highlight |
| `SPIKE_THRESHOLD` | `8` | dBm jump to count as a spike |

## Dashboard Columns

| Column | Description |
|--------|-------------|
| MAC | Device MAC address (first 8 chars colored by SSID group) |
| Name | Resolved SSID or AP name |
| dBm | Current signal strength (color-coded by proximity) |
| Trd | Signal trend arrow (↑ rising, ↓ falling, → stable) |
| Min/Max | Signal range seen |
| Avg | Rolling average of last 20 readings |
| Int(s) | Average interval between packets |
| Evts | Total event count |
| Spik | Spike count |
| Pattern | Detected periodic spike pattern |
| LastEvent | Packet type (BEACON, PROBE_REQ, etc.) |
| Source | Transmitter MAC |
| Destination | Receiver MAC (`ff` = broadcast) |

## Files

| File | Purpose |
|------|---------|
| `per_mac.py` | Main dashboard + per-device CSV logger |
| `active.py` | Simpler active device scanner |
| `wifi_common.py` | Shared config, OUI lookup, signal extraction |

---

Copyright © 2026 Dan Park.
Released under the [Apache License 2.0](LICENSE).
Made with ❤️ in California.
