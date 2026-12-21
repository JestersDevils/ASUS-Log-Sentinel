# ASUS Log Sentinel

A self-hosted monitor for **ASUS router logs** (stock ASUSWRT and Asuswrt-Merlin). It collects the router's system log and highlights anything that looks like a problem, each with a plain-English explanation and **what to do about it**:

- **Security:** SSH and web-UI brute force (critical when the source is on the internet), logins from the internet, port scans, SYN floods, VPN auth failures, AiProtection blocks, UPnP port openings, new devices on the network
- **Internet:** WAN disconnects, PPPoE failures, DHCP lease loss, DNS problems
- **Network / Wi-Fi:** connection-table exhaustion, DHCP pool exhaustion, link flapping, clients that keep disconnecting
- **Stability:** reboots, out-of-memory, crashes, watchdog restarts, overheating, USB/JFFS errors

It gets the logs by **syslog** (the router pushes them in real time), an **SSH pull**, a **web-login pull** (works the way the ASUS Router app does), or a **file upload**. **Email alerts** go out through Gmail (App Password) or Proton Mail (SMTP token or Bridge) whenever new issues reach the alert level you pick, with an optional daily summary. The subject carries your router's name and the alert level, and each issue is explained in detail.

![Dashboard](docs/issues-dark.png)

## Staying up to date

- Router logs sent by **syslog** arrive the moment the router writes them.
- With an **SSH or web-login pull** set up, the app fetches the router's log every 5 minutes (*Pull every* in Settings), even with no browser open.
- An open dashboard **updates itself every 5 minutes**: it asks for a fresh router pull, then reloads issues, logs, devices and network details. The status line shows when it last updated and counts down to the next update.
- The **↻ Refresh** button does the same at once: it always fetches from the router right away (if a pull is set up) and updates everything to the current time.
- If no new router logs arrive for over an hour, the status line warns you and says what to check.

## Ad-blocking DNS (Control D, NextDNS, AdGuard, Pi-hole)

Ad-blocking DNS services answer blocked domains with `0.0.0.0`. The router's DNS rebind protection rejects that answer and logs it as a *possible DNS-rebind attack*, so a busy filter can fill the Issues list with rebind warnings.

Pick your service under **Settings → Router → DNS filtering service**. Those entries are then listed as **Domains blocked by Control D** (or your service), rated *info*, with the blocked domains shown. Without a filter chosen they stay a *medium* security issue.

To stop the router logging them at all, have the filter answer NXDOMAIN instead of 0.0.0.0. In Control D: **Profile → Settings → Blocked Query Response → NXDOMAIN**. Keep the router's rebind protection on.

![Domains blocked by Control D](docs/dns-filter-blocked.png)

## Cleaning up stored logs

Log lines are deleted automatically once they're older than **Keep logs (days)** in Settings (30 days by default). To clear data yourself, use **Settings → Clean up stored data**:

- **30+ days old** or **90+ days old** deletes log lines from before that date, devices not seen since then, and old alert history.
- **Everything** deletes every log line, the device list and the alert history.

The card shows what's stored now and how much each choice will delete, and asks you to confirm first. The freed space is given back to the disk straight away. To keep more than 90 days of history, raise *Keep logs (days)* first.

![Clean up stored data](docs/cleanup-card.png)

## Pick your edition

| Edition | Runs on | Install | Folder |
|---|---|---|---|
| **Docker / UGREEN NAS** | UGREEN UGOS Pro (DXP models), any Docker host | Import the image in UGOS Docker, or `docker compose up -d` | [`docker/`](docker/) |
| **Raspberry Pi** | Raspberry Pi OS 64-bit (Bookworm/Trixie), Pi 5/4 | `sudo apt install ./asus-log-sentinel_1.5.0_arm64.deb` | [`raspberry-pi/`](raspberry-pi/) |
| **Debian PC (Intel/AMD 64-bit)** | Debian 12/13 or Ubuntu 24.04 on any x86-64 CPU (Haswell and newer, older too) | `sudo apt install ./asus-log-sentinel_1.5.0_amd64.deb` | [`debian-x86/`](debian-x86/) |

The ready-made Raspberry Pi and Debian PC packages are in [`downloads/`](downloads/). The UGOS image `.tar` (56 MB) is built with `docker/scripts/build-image-tar.sh`.

The web dashboard is on port **8765** in the UGREEN, Pi and Debian PC installs.

## Repository layout

All three editions run the **same application code**. Only the packaging differs.

```
app/              shared application: log parser, rule engine, collectors, web UI, API
  edition.py      per-edition defaults (data folder, syslog port, page wording) chosen by ASL_EDITION
tests/            unit tests for the shared code
samples/          synthetic router log that triggers most rules
docker/           Docker / UGREEN packaging: Dockerfile, compose files, UGOS project files
packaging/deb/    shared Debian package: systemd service, maintainer scripts, build-deb.sh
raspberry-pi/     Raspberry Pi edition: docs, arm64 build wrapper
debian-x86/       Debian PC edition: docs, amd64 build wrapper
```

| | Docker / UGREEN | Raspberry Pi | Debian PC |
|---|---|---|---|
| `ASL_EDITION` | `docker` (set in the Dockerfile) | `pi` (set in the systemd unit) | `debian` (set in the systemd unit) |
| Data folder | `/data` (volume) | `/var/lib/asus-log-sentinel` | `/var/lib/asus-log-sentinel` |
| Syslog port | 5514 in the container (mapped by Docker) | 514 directly | 514 directly |
| Build | `docker/scripts/build-image-tar.sh` | `raspberry-pi/scripts/build-deb.sh` → arm64 `.deb` | `debian-x86/scripts/build-deb.sh` → amd64 `.deb` |

Development, from the repository root:

```bash
pip install -r requirements.txt pytest
```

```bash
python -m pytest tests
```

```bash
DATA_DIR=./data uvicorn app.main:app --reload --port 8765
```

## Credits

The router web-login method and log-format knowledge come from the Apache-2.0 [asusrouter](https://github.com/Vaskivskyi/asusrouter) library.

## License

MIT
