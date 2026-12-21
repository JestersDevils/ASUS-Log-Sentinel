# ASUS Log Sentinel: Debian x86-64 edition

The same router-log monitor as the Docker/UGREEN and Raspberry Pi versions, packaged as a native **Debian app for 64-bit Intel and AMD PCs**. It installs as a `.deb`, runs as a background service from boot, and hosts its own web dashboard.

It collects the system log from an ASUS router (stock ASUSWRT or Asuswrt-Merlin) and points out break-in attempts, port scans, internet drops, crashes, Wi-Fi trouble, new devices and more. Each issue comes with a plain-English explanation and what to do, and you can have new issues emailed to you.

![Issues view](../docs/issues-dark.png)

## Requirements

- A **64-bit Intel or AMD** computer. Any x86-64 CPU works: Intel Core 4th generation (Haswell) and newer, older Core 2 / Atom / Celeron chips, and AMD Ryzen or older. A mini PC, an old laptop, a virtual machine, or a Proxmox LXC container are all fine.
- **Debian 12 (Bookworm) or 13 (Trixie)**, 64-bit (`amd64`). Ubuntu 24.04 LTS also works.
- About 60 MB of disk. It uses roughly 60 MB of RAM when running.

32-bit (`i386`) systems aren't supported. Check yours with `dpkg --print-architecture`; it should print `amd64`.

All the app's Python libraries are bundled in the package. On a minimal Debian install, `apt` may still need to fetch `python3` and `python3-venv` from your normal Debian mirror the first time.

## Install

1. Copy `asus-log-sentinel_1.4.0_amd64.deb` to the computer. For example, from a Windows PowerShell prompt:

   ```powershell
   scp .\asus-log-sentinel_1.4.0_amd64.deb you@debian-pc:~
   ```

   Or use a USB stick, or download it on the machine itself.

2. On the Debian machine, install it:

   ```bash
   sudo apt install ./asus-log-sentinel_1.4.0_amd64.deb
   ```

   If `sudo` isn't set up (common on a fresh Debian), run `su -` first and drop `sudo`. The installer:
   - creates an unprivileged system user `asls`,
   - sets up a private Python environment in `/opt/asus-log-sentinel`,
   - enables and starts the `asus-log-sentinel` service,
   - prints the address of the web page.

3. Open the web page from any device on your network:

   ```
   http://<computer-ip-address>:8765
   ```

   To find the IP address, run `hostname -I`. If `avahi-daemon` is installed, which it is on most desktop installs, `http://<hostname>.local:8765` also works.

## Point the router at this computer

1. Router web UI → **Administration → System → Remote Log Server**: enter this computer's IP address. The port is **514**, the default, so no port change is needed.
2. Optional, for richer security findings: **Firewall → General → Logged packets type = Dropped**.
3. Within a minute the dashboard's status line shows "*N received from 192.168.x.1*".

You can also pull logs over SSH or the router's web login, or upload a saved `syslog.txt`. See the **Settings** tab.

Give the computer a fixed IP address, through a DHCP reservation in the router under **LAN → DHCP Server**, so the router always finds it.

## Email alerts

On the **Settings → Email alerts** card, pick a provider, enter the recipient address(es) and pick an **alert level**, for example *High and above*. Then click **Save & send test email**.

- **Gmail:** turn on 2-Step Verification. Create an App Password at https://myaccount.google.com/apppasswords and paste it in the *App password* field. Your normal password won't work.
- **Proton Mail:** Proton has no public sending API, so it uses SMTP. Generate a token under *Settings → IMAP/SMTP → SMTP tokens* (paid plans), or use Proton Mail Bridge.

Set a **Router name** on the Router card, for example *Home RT-AX88U*. Subjects then read like `[Home RT-AX88U] CRITICAL alert: Failed SSH logins — from the internet (+2 more)`. Each issue in the email explains what happened, what it means, why it matters, why it got its rating, and what to do step by step, followed by the matching router log lines.

## Configure

Most settings are on the web page's **Settings** tab and are saved automatically. To delete old or all stored logs, use **Settings → Clean up stored data**.

Settings that apply at start-up live in `/etc/asus-log-sentinel/asus-log-sentinel.env`:

| Setting | Default | Meaning |
|---|---|---|
| `ASL_WEB_PORT` | `8765` | Web page port. Set it to `80` to drop the port from the address. |
| `ASL_WEB_HOST` | `0.0.0.0` | `127.0.0.1` restricts access to this computer |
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

The service runs as the unprivileged `asls` user with a locked-down systemd sandbox. It holds only the `CAP_NET_BIND_SERVICE` capability, which lets it use ports below 1024 (514, and 80 if you choose it) without running as root.

## Manage

| Task | Command |
|---|---|
| Status | `systemctl status asus-log-sentinel` |
| Full health check | `sudo asus-log-sentinel status` |
| Live log | `journalctl -u asus-log-sentinel -f` |
| Restart | `sudo systemctl restart asus-log-sentinel` |
| Stop / disable at boot | `sudo systemctl disable --now asus-log-sentinel` |
| Upgrade | `sudo apt install ./asus-log-sentinel_<new-version>_amd64.deb`. Settings and history are kept. |
| Uninstall, keep data | `sudo apt remove asus-log-sentinel` |
| Uninstall everything | `sudo apt purge asus-log-sentinel` |

Files:
- `/opt/asus-log-sentinel`: the app
- `/var/lib/asus-log-sentinel`: database and web-UI settings (back up this folder)
- `/etc/asus-log-sentinel`: start-up settings

## Check that it's running

One command checks everything and says what's wrong:

```bash
sudo asus-log-sentinel status
```

It shows whether the service is running, which ports it's listening on, whether the web page answers on `localhost` **and** on each LAN address, whether a firewall is installed, and the last lines of the service log.

The installer also checks this itself. It waits until the web page really answers before it prints "ASUS Log Sentinel is running"; if it doesn't, it prints the service log instead.

## Opening it from other computers on your network

The app listens on **all network interfaces** by default, so any computer, phone or tablet on your LAN can open it. The **Settings → Network access** card in the dashboard shows everything you need:

![Network access card](../docs/network-card.png)

| What | Default | Where to change it |
|---|---|---|
| Web page port | **8765** (TCP) | `ASL_WEB_PORT` in `/etc/asus-log-sentinel/asus-log-sentinel.env` |
| Listen address | `0.0.0.0` = whole network | `ASL_WEB_HOST` in the same file (`127.0.0.1` = this computer only) |
| Syslog port (router → app) | **514** (UDP + TCP) | Settings → Syslog receiver |
| Router setting | Remote Log Server = this computer's IP | Router: Administration → System |

After editing the env file, run `sudo systemctl restart asus-log-sentinel`.

If another computer can't open the page but `curl http://localhost:8765/healthz` works on this one, a firewall is blocking it. Open the ports:

```bash
sudo ufw allow 8765/tcp && sudo ufw allow 514/udp && sudo ufw allow 514/tcp
```

or, with firewalld:

```bash
sudo firewall-cmd --permanent --add-port=8765/tcp --add-port=514/udp --add-port=514/tcp && sudo firewall-cmd --reload
```

## Troubleshooting

- **The page doesn't load from other devices.** Debian has no firewall by default. If you added one, open the ports:
  - ufw: `sudo ufw allow 8765/tcp && sudo ufw allow 514/udp`
  - firewalld: `sudo firewall-cmd --permanent --add-port=8765/tcp --add-port=514/udp && sudo firewall-cmd --reload`
- **The dashboard shows "Syslog receiver error … address already in use".** Another program already uses port 514, usually `rsyslog` or `syslog-ng` set up to receive network logs. Find it with `sudo ss -lunp 'sport = :514'`. Then either disable that program's network input, or set the listen port to `5514` in Settings and on the router (if your firmware has a port field).
- **Times look wrong.** Set the time zone, then restart the service:
  ```bash
  sudo timedatectl set-timezone America/New_York
  ```
- **The page doesn't open, even on this computer.** Run `sudo asus-log-sentinel status` and look at the service line and the log at the bottom.
- **Proxmox LXC or another container.** Some containers don't allow systemd's sandbox settings, which used to make the service crash on every start. Since 1.2.1 the installer detects this and switches to a compatibility mode (`/etc/systemd/system/asus-log-sentinel.service.d/50-compat.conf`). The service still runs as the unprivileged `asls` user. If binding port 514 fails, set `ASL_SYSLOG_PORT=5514` in the env file.
- **Debian under WSL on Windows.** WSL usually runs without systemd, so the service can't start by itself. Either start it by hand with `sudo asus-log-sentinel run`, or turn systemd on: put `[boot]` and `systemd=true` in `/etc/wsl.conf`, run `wsl --shutdown` in Windows, reopen Debian, and reinstall the package. To reach it from other computers, WSL also needs *mirrored* networking (`networkingMode=mirrored` under `[wsl2]` in `%UserProfile%\.wslconfig`) and the Windows firewall to allow port 8765. A real Debian install or a Hyper-V/VirtualBox VM with bridged networking is simpler.
