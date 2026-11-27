# WiFi Monitor

A lightweight monitor for the devices on your home or office network. It finds every endpoint on your Wi-Fi/LAN, keeps a history of them, and alerts you when a device it has never seen before joins.

- **Zero install:** one Python file, standard library only (Python 3.8+). Works on Windows, macOS and Linux.
- **Finds "quiet" devices:** many phones ignore ping. It also triggers and reads the OS ARP table, so those devices still show up.
- **Live dashboard** at `http://127.0.0.1:8765`: online/offline status, IP, MAC, vendor, hostname and latency, plus a 24-hour latency chart per device.
- **New device detection:** unknown devices are flagged *unreviewed*. You get in-browser alerts and, optionally, push notifications through ntfy, Slack or Discord.
- **Device identification:** looks up the MAC vendor using the IEEE registry (downloaded once), detects private/randomized MACs, and runs an on-demand check of common open ports (for example, 554 suggests a camera and 9100 a printer).
- **Activity log:** records new devices, online/offline changes and IP changes.
- Data is stored locally in `wifimon.db` (SQLite). Nothing leaves your machine except the optional vendor download and webhook.

## Run it

```bash
python3 wifimon.py            # Windows: py wifimon.py
```

Then open http://127.0.0.1:8765. The network is auto-detected. Run it on a computer that is connected to the network you want to watch, and leave it running.

### Options

| Option | Purpose |
|---|---|
| `--cidr 192.168.1.0/24` | Scan a specific network instead of auto-detecting |
| `--interval 30` | Seconds between scans (default 60, min 10) |
| `--webhook URL` | Notify on new devices, e.g. `https://ntfy.sh/your-secret-topic` (install the ntfy app on your phone and subscribe), or a Slack/Discord webhook URL |
| `--host 0.0.0.0 --token SECRET` | View the dashboard from your phone at `http://<pc-ip>:8765/?token=SECRET` |
| `--once` | Do one scan, print a table, exit |
| `--no-vendor-download` | Skip the one-time IEEE vendor list download |
| `--update-vendors` | Refresh the vendor list |

## Suggested workflow

1. Let it run one scan, then go through the **Unreviewed** filter.
2. Use **Rename** to name each device ("Mum's iPhone", "Living room TV") and choose **Mark as known**.
3. From then on, anything that shows up as *unreviewed* is new. Investigate it, or change your Wi-Fi password if you don't recognise it.

## Notes and limits

- A device counts as **offline** after it misses 2 scans in a row, so sleeping phones don't flap between states.
- Phones and laptops often use **randomized MAC addresses**. The same phone can appear as a new device if it rotates its address. On iPhone/Android you can turn off "Private Wi-Fi address" for your home network to make it stable.
- Only devices on the same subnet are visible. Devices on a separate guest network or VLAN won't appear.
- Some routers have **AP/client isolation** turned on, which hides other Wi-Fi clients from you.
- No admin/root rights are needed.
- Only scan networks you own or are authorised to monitor.

## Run it in the background

- **Linux/macOS:** `nohup python3 wifimon.py --webhook https://ntfy.sh/your-topic &`, or add it as a systemd/launchd service.
- **Windows:** Task Scheduler → *At log on* → `pythonw.exe C:\path\to\wifimon.py`.
- **Raspberry Pi:** a good always-on host. Same command, start it from a `systemd` unit.
