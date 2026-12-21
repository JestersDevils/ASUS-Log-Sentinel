# ASUS Log Sentinel: Raspberry Pi edition

The same router-log monitor as the Docker/UGREEN version, packaged as a native **Raspberry Pi OS app**. It installs as a `.deb`, runs as a background service from boot, and hosts its own web dashboard.

It collects the system log from an ASUS router (stock ASUSWRT or Asuswrt-Merlin) and points out break-in attempts, port scans, internet drops, crashes, Wi-Fi trouble, new devices and more. Each issue comes with a plain-English explanation and what to do.

![Issues view](docs/issues-dark.png)

## Requirements

- Raspberry Pi 5 (a Pi 4, 3 or Zero 2 W also works)
- **Raspberry Pi OS 64-bit**: Bookworm (Debian 12) or Trixie (Debian 13). Lite or Desktop.
- About 60 MB of disk. It uses roughly 60 MB of RAM when running.

No internet connection is needed during install, because all Python dependencies are bundled.

## Install

1. Copy `asus-log-sentinel_1.5.0_arm64.deb` to the Pi. For example, from a Windows PowerShell prompt:

   ```powershell
   scp .\asus-log-sentinel_1.5.0_arm64.deb pi@raspberrypi.local:~
   ```

   Or use a USB stick, or download it on the Pi itself.

2. On the Pi, install it:

   ```bash
   sudo apt install ./asus-log-sentinel_1.5.0_arm64.deb
   ```

   You can also double-click the file in the desktop file manager. The installer:
   - creates an unprivileged system user `asls`,
   - sets up a private Python environment in `/opt/asus-log-sentinel`,
   - enables and starts the `asus-log-sentinel` service,
   - prints the address of the web page.

3. Open the web page from any device on your network:

   ```
   http://<pi-ip-address>:8765      or      http://raspberrypi.local:8765
   ```

   To find the Pi's IP address, run `hostname -I`.

## Point the router at the Pi

1. Router web UI → **Administration → System → Remote Log Server**: enter the Pi's IP address. The port is **514**, the default, so no port change is needed.
2. Optional, for richer security findings: **Firewall → General → Logged packets type = Dropped**.
3. Within a minute the dashboard's status line shows "*N received from 192.168.x.1*".

You can also pull logs over SSH or the router's web login, or upload a saved `syslog.txt`. See the **Settings** tab.

Give the Pi a fixed IP address, through a DHCP reservation in the router under **LAN → DHCP Server**, so the router always finds it.

## Email alerts

On the **Settings → Email alerts** card, pick a provider, enter the recipient address(es) and pick an **alert level**, for example *High and above*. Then click **Save & send test email**. The test email shows the current issues at that level.

Set a **Router name** on the Router card, for example *Home RT-AX88U*. Subjects then read like `[Home RT-AX88U] CRITICAL alert: Failed SSH logins — from the internet (+2 more)`. Each issue in the email explains:
- what happened, including the addresses, ports, usernames and your device names involved,
- what it means,
- why it matters,
- why it got its rating,
- step-by-step what to do,
- the matching router log lines.

- **Gmail:** turn on 2-Step Verification. Create an App Password at https://myaccount.google.com/apppasswords and paste it in the *App password* field. Your normal password won't work.
- **Proton Mail:** Proton has no public sending API, so it uses SMTP. Generate a token under *Settings → IMAP/SMTP → SMTP tokens* (paid plans), or use Proton Mail Bridge.

Once set up:
- New issues at or above the level are emailed within about a minute, batched together. Each issue is emailed once, and again only if its severity changes or it comes back after a day.
- You can also choose a **daily summary** hour.
- The status line shows when the last email went out, or why it failed.

## Configure

Most settings are on the web page's **Settings** tab and are saved automatically. To delete old or all stored logs, use **Settings → Clean up stored data**.

Settings that apply at start-up live in `/etc/asus-log-sentinel/asus-log-sentinel.env`:

| Setting | Default | Meaning |
|---|---|---|
| `ASL_WEB_PORT` | `8765` | Web page port. Set it to `80` for `http://raspberrypi.local` with no port in the address. |
| `ASL_WEB_HOST` | `0.0.0.0` | `127.0.0.1` restricts access to the Pi itself |
| `ASL_SYSLOG_PORT` | `514` | Port the router sends logs to |
| `ASL_APP_PASSWORD` | *(none)* | Password-protects the web page (any username) |
| `ASL_ROUTER_HOST` | `192.168.50.1` | Your router's address |

To edit it:

```bash
sudo nano /etc/asus-log-sentinel/asus-log-sentinel.env
```

```bash
sudo systemctl restart asus-log-sentinel
```

The service holds only the `CAP_NET_BIND_SERVICE` capability. That lets it use ports below 1024 (514, and 80 if you choose it) without running as root.

## Manage

| Task | Command |
|---|---|
| Status | `systemctl status asus-log-sentinel` |
| Live log | `journalctl -u asus-log-sentinel -f` |
| Restart | `sudo systemctl restart asus-log-sentinel` |
| Stop / disable at boot | `sudo systemctl disable --now asus-log-sentinel` |
| Upgrade | `sudo apt install ./asus-log-sentinel_<new-version>_arm64.deb`. Settings and history are kept. |
| Uninstall, keep data | `sudo apt remove asus-log-sentinel` |
| Uninstall everything | `sudo apt purge asus-log-sentinel` |

Files:
- `/opt/asus-log-sentinel`: the app
- `/var/lib/asus-log-sentinel`: database and web-UI settings (back up this folder)
- `/etc/asus-log-sentinel`: start-up settings

## Troubleshooting

- **Can't open the page?** Run `sudo asus-log-sentinel status`. It checks the service, the ports, the page on `localhost` and on each LAN address, and shows the service log. The dashboard's **Settings → Network access** card lists the address to open from other devices, the ports and the router setting.

- **The page doesn't load from other devices.**
  - Run `systemctl status asus-log-sentinel` on the Pi.
  - Run `curl -I http://localhost:8765` on the Pi.
  - If you installed a firewall: `sudo ufw allow 8765/tcp && sudo ufw allow 514/udp`.
- **The dashboard shows "Syslog receiver error … address already in use".** Another program, usually `rsyslog` with remote input enabled, already uses port 514. Either set `ASL_SYSLOG_PORT=5514` and use 5514 on the router (if your firmware has a port field), or disable rsyslog's UDP input.
- **Times look wrong.** Set the Pi's time zone with `sudo raspi-config` → Localisation Options → Timezone, then restart the service.

## Build the package yourself

```bash
raspberry-pi/scripts/build-deb.sh      # run from the repository root → dist/asus-log-sentinel_<version>_arm64.deb
```

The script runs on any Linux machine with `pip` and `dpkg-deb`. It uses the packaging shared with the Debian x86-64 edition in `packaging/deb/`, and bundles arm64 wheels for Python 3.11, 3.12 and 3.13.

Run the tests on a PC:

```bash
pip install -r requirements.txt pytest && python -m pytest tests
```

Credits: the router web-login and log-format ideas come from the Apache-2.0 [asusrouter](https://github.com/Vaskivskyi/asusrouter) library.
