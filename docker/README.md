# ASUS Log Sentinel

A small self-hosted app that collects the system log from an ASUS router (stock ASUSWRT or Asuswrt-Merlin) and points out anything that looks like a problem. It covers break-in attempts, port scans, internet drops, crashes, Wi-Fi trouble, new devices and more. Each issue comes with a plain-English explanation and **what to do about it**.

It runs as a Docker container, either on any Docker host or as an app on a **UGREEN NAS (UGOS Pro)**.

![Issues view](docs/issues-dark.png)

## Getting logs off the router

Pick one or more methods. All of them feed the same database, and duplicates are dropped automatically.

| Method | Setup on the router | Pros |
|---|---|---|
| **1. Syslog receiver** (recommended) | *Administration → System → Remote Log Server* = NAS IP, port **5514** (or 514 if there's no port field; see below) | Real-time, no router password stored |
| **2. SSH pull** | *Administration → System → Enable SSH = LAN only* | Gets the full history in `/tmp/syslog.log` |
| **3. Web-login pull** | Nothing extra. Uses your admin login. | Works with SSH off |
| **Upload** | *System Log → General Log → Save* gives `syslog.txt` | Quick one-off check |

The web-login pull identifies itself the way the ASUS Router phone app does, so it won't log you out of a browser session. That approach comes from the Apache-2.0 [asusrouter](https://github.com/Vaskivskyi/asusrouter) library.

## What it flags

| Category | Examples |
|---|---|
| Security | SSH/web-UI brute force, which escalates to **critical** when the source is on the internet; successful logins from the internet; port scans; SYN floods; VPN auth failures; AiProtection blocks; UPnP port openings; FTP/Samba login failures; new devices joining the network |
| Internet | WAN disconnects, PPPoE failures, DHCP lease loss, DNS forwarding problems |
| Network | Connection-tracking table full, DHCP pool exhausted, IP conflicts, Ethernet link flapping |
| Wi-Fi | Clients that keep disconnecting (possible deauth attack), handshake failures |
| Stability | Reboots, out-of-memory, crashes and kernel oops, watchdog restarts, overheating, NTP failures |
| Storage | USB disk and JFFS errors |

Lines that mention errors but match no rule are grouped under **Other errors**, so nothing is hidden.

---

## Install on a UGREEN NAS (UGOS Pro)

UGOS Pro installs third-party apps through its **Docker** app as a *Project* (a docker-compose stack). Docker needs an Intel-based DXP model.

### Option A: import the ready-made image (no command line)

1. **Docker → Image → Add → Import from local**, then choose `asus-log-sentinel-1.2.0-amd64.tar` (the `.tar.gz` works too if your UGOS version accepts it).
2. **Docker → Project → Create**: name it `asus-log-sentinel`, paste [`ugos/docker-compose.yml`](ugos/docker-compose.yml) and edit `TZ` and `ASL_ROUTER_HOST`. Then **Deploy**.
3. Open `http://<NAS-IP>:8765` (http, not https).

Data is kept in a Docker-managed volume, so no folder has to be created first. If 8765 is taken, change the left-hand number in the `ports` line.

### Option B: build on the NAS

Copy the whole repository (every folder, not just `docker/`) to `/volume1/docker/asus-log-sentinel/src`. Then create a Project with [`ugos/docker-compose.build-on-nas.yml`](ugos/docker-compose.build-on-nas.yml).

## Install with plain Docker (any Linux box, Synology, Unraid, Pi…)

```bash
cd docker && docker compose up -d --build
```

Then open `http://<host>:8080`.

## Router side: turn on remote syslog

1. Router web UI → **Administration → System → Remote Log Server**: enter the NAS IP.
2. If your firmware has a **Remote Log Server Port** field, set it to `5514`.
   Otherwise the router always sends to port 514. In that case change the port mapping to `"514:5514/udp"`.
3. Optional, for richer security findings: **Firewall → General → Logged packets type = Dropped**.
4. Within a minute the status line in the app shows "*N received from 192.168.x.1*".

Set `TZ` in the compose file to your local time zone. ASUS logs carry no year or time zone, so the app reads them as container-local time.

## Email alerts

On **Settings → Email alerts**, pick Gmail (App Password), Proton Mail (SMTP token or Bridge) or any SMTP server. Choose the recipients and the alert level, then click **Save & send test email**. New issues at or above that level are emailed automatically, and there's an optional daily summary.

## Configuration

Everything can be set in the web UI (**Settings**). It is saved to `/data/config.json`, which is mode 600. Passwords are stored there so the app can poll on its own. Any setting can also be preset with an environment variable `ASL_<NAME>`, for example `ASL_ROUTER_HOST`, `ASL_PULL_METHOD=ssh`, `ASL_SSH_PASSWORD` or `ASL_POLL_INTERVAL=300`.

| Variable | Purpose |
|---|---|
| `ASL_APP_PASSWORD` | Puts HTTP basic auth on the web UI. Any username works. |
| `ASL_ROUTER_NAME` | Name shown in email subjects, e.g. `Home RT-AX88U` |
| `ASL_RETENTION_DAYS` | How long log lines are kept (default 30) |
| `ASL_LEARNING_HOURS` | Devices seen in the first N hours count as known (default 24) |

## API

`GET /api/summary?hours=168` · `GET /api/storage` · `POST /api/cleanup` (`{"scope": "all"}`, `30` or `90`) · `GET /api/logs?q=dropbear` · `GET /api/devices` · `POST /api/pull` · `POST /api/ingest` (raw log text as the body) · `GET|POST /api/config` · `GET /healthz`

## Development

The app code is shared with the Raspberry Pi edition and lives at the repository root (`app/`, `tests/`). Run these from the repository root:

```bash
pip install -r requirements.txt pytest
```

```bash
python -m pytest tests
```

```bash
ASL_EDITION=docker DATA_DIR=./data uvicorn app.main:app --reload --port 8080
```

```bash
docker/scripts/build-image-tar.sh amd64   # → dist/*.tar.gz for UGOS import
```

`samples/syslog-sample.txt` is a synthetic log that triggers most rules. Upload it to see the UI populated.
