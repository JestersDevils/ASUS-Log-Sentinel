# ASUS Log Sentinel

A self-hosted monitor for **ASUS router logs** (stock ASUSWRT and Asuswrt-Merlin). It collects the router's system log and highlights anything that looks like a problem, each with a plain-English explanation and **what to do about it**:

- **Security:** SSH and web-UI brute force (critical when the source is on the internet), logins from the internet, port scans, SYN floods, VPN auth failures, AiProtection blocks, UPnP port openings, new devices on the network
- **Internet:** WAN disconnects, PPPoE failures, DHCP lease loss, DNS problems
- **Network / Wi-Fi:** connection-table exhaustion, DHCP pool exhaustion, link flapping, clients that keep disconnecting
- **Stability:** reboots, out-of-memory, crashes, watchdog restarts, overheating, USB/JFFS errors

It gets the logs by **syslog** (the router pushes them in real time), an **SSH pull**, a **web-login pull** (works the way the ASUS Router app does), or a **file upload**. Optional webhook alerts go to ntfy, Discord or Slack.

![Dashboard](docs/issues-dark.png)

## Pick your edition

| Edition | Runs on | Install | Folder |
|---|---|---|---|
| **Docker / UGREEN NAS** | UGREEN UGOS Pro (DXP models), any Docker host | Import the image in UGOS Docker, or `docker compose up -d` | [`docker/`](docker/) |
| **Raspberry Pi** | Raspberry Pi OS 64-bit (Bookworm/Trixie), Pi 5/4 | `sudo apt install ./asus-log-sentinel_1.0.1_arm64.deb` | [`raspberry-pi/`](raspberry-pi/) |

Ready-made downloads (the UGOS image `.tar` and the Pi `.deb`) are attached to the [latest release](../../releases/latest).

The web dashboard is on port **8765** in the UGREEN and Pi installs.

## Credits

The router web-login method and log-format knowledge come from the Apache-2.0 [asusrouter](https://github.com/Vaskivskyi/asusrouter) library.

## License

MIT
