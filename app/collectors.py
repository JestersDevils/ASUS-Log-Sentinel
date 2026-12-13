"""Ways of getting logs off an ASUS router.

1. Syslog receiver – the router pushes every line to us (Administration → System →
   "Remote Log Server"). Real-time and needs no router credentials. Recommended.
2. SSH pull – runs `cat /tmp/syslog.log*` over SSH (Administration → System → Enable SSH: LAN only).
3. HTTP pull – logs into the web UI like the ASUS Router app does and dumps syslog.log.
   Approach borrowed from the Apache-2.0 `asusrouter` library (github.com/Vaskivskyi/asusrouter).
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import time
from datetime import datetime
from pathlib import Path

import httpx
import paramiko

from .parser import parse_line, strip_asus_envelope

log = logging.getLogger("collectors")

# Identifying as a "DUTUtil" app client keeps the router from kicking a logged-in
# browser session (ASUSWRT only allows one web-UI admin session at a time).
USER_AGENT = "asusrouter-logsentinel-DUTUtil-1.0"


class PullError(Exception):
    pass


# ---------------------------------------------------------------- SSH
def pull_ssh(cfg, data_dir: Path) -> str:
    client = paramiko.SSHClient()
    known = data_dir / "known_hosts"
    known.touch(exist_ok=True)
    client.load_host_keys(str(known))
    # First connection trusts and remembers the key; a later change is rejected.
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kwargs = dict(hostname=cfg["router_host"], port=int(cfg["ssh_port"]), username=cfg["ssh_user"],
                  timeout=15, banner_timeout=15, auth_timeout=15, look_for_keys=False, allow_agent=False)
    if cfg["ssh_key_path"]:
        kwargs["key_filename"] = cfg["ssh_key_path"]
    if cfg["ssh_password"]:
        kwargs["password"] = cfg["ssh_password"]
    try:
        client.connect(**kwargs)
        client.save_host_keys(str(known))
        _in, out, err = client.exec_command(cfg["ssh_command"], timeout=30)
        text = out.read().decode("utf-8", "replace")
        if not text.strip():
            e = err.read().decode("utf-8", "replace").strip()
            raise PullError(f"SSH command returned no log text. {e}")
        return text
    except paramiko.AuthenticationException as e:
        raise PullError("SSH authentication failed – check username/password/key") from e
    except (paramiko.SSHException, OSError) as e:
        raise PullError(f"SSH error: {e}") from e
    finally:
        client.close()


# ---------------------------------------------------------------- HTTP
def pull_http(cfg) -> str:
    scheme = cfg["http_scheme"]
    base = f"{scheme}://{cfg['router_host']}:{int(cfg['http_port'])}"
    auth = base64.b64encode(f"{cfg['http_user']}:{cfg['http_password']}".encode()).decode()
    headers = {"User-Agent": USER_AGENT, "Referer": f"{base}/"}
    try:
        with httpx.Client(verify=bool(cfg["http_verify_tls"]), timeout=20, headers=headers,
                          follow_redirects=False) as c:
            r = c.post(f"{base}/login.cgi", content=f"login_authorization={auth}",
                       headers={"Content-Type": "application/x-www-form-urlencoded"})
            token = None
            try:
                token = r.json().get("asus_token")
            except ValueError:
                pass
            token = token or r.cookies.get("asus_token")
            if not token:
                hint = r.text[:200].replace("\n", " ")
                raise PullError(f"Router login failed (HTTP {r.status_code}). Check user/password. Reply: {hint}")
            cookies = {"asus_token": token}
            r = c.post(f"{base}/appGet.cgi", cookies=cookies,
                       content='hook=nvram_dump("syslog.log","syslog.sh")',
                       headers={"Content-Type": "application/x-www-form-urlencoded"})
            text = strip_asus_envelope(r.text)
            try:
                c.get(f"{base}/Logout.asp", cookies=cookies)
            except httpx.HTTPError:
                pass
            if not text.strip():
                raise PullError("Logged in, but the router returned an empty log.")
            return text
    except httpx.HTTPError as e:
        raise PullError(f"HTTP error talking to router: {e}") from e


# ---------------------------------------------------------------- Syslog receiver
class _UDP(asyncio.DatagramProtocol):
    def __init__(self, sink):
        self.sink = sink

    def datagram_received(self, data, addr):
        self.sink(data.decode("utf-8", "replace"), addr[0])


class SyslogReceiver:
    """Listens on UDP and TCP. `on_line(LogLine, source_ip)` is called per message."""

    def __init__(self, port: int, on_line):
        self.port = port
        self.on_line = on_line
        self.udp = None
        self.tcp = None
        self.received = 0
        self.last_from: str | None = None
        self.last_at: str | None = None
        self.error: str | None = None
        self._recent: dict[str, int] = {}
        self._recent_t = 0.0

    def _handle(self, text: str, ip: str):
        for chunk in text.splitlines():
            ll = parse_line(chunk)
            if not ll:
                continue
            # Same text in the same second twice is still two events.
            now = time.time()
            if now - self._recent_t > 5:
                self._recent.clear()
                self._recent_t = now
            base = f"{ll.ts:%m%d%H%M%S}|{ll.message}"
            n = self._recent.get(base, 0)
            self._recent[base] = n + 1
            ll.digest = hashlib.sha1(f"{base}|{n}".encode()).hexdigest()
            self.received += 1
            self.last_from = ip
            self.last_at = datetime.now().isoformat(timespec="seconds")
            self.on_line(ll, ip)

    async def start(self):
        loop = asyncio.get_running_loop()
        try:
            self.udp, _ = await loop.create_datagram_endpoint(lambda: _UDP(self._handle),
                                                              local_addr=("0.0.0.0", self.port))
        except OSError as e:
            self.error = f"UDP {self.port}: {e}"
            log.error("syslog UDP bind failed: %s", e)

        async def on_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            ip = writer.get_extra_info("peername")[0]
            try:
                while line := await reader.readline():
                    self._handle(line.decode("utf-8", "replace"), ip)
            finally:
                writer.close()

        try:
            self.tcp = await asyncio.start_server(on_tcp, "0.0.0.0", self.port)
        except OSError as e:
            self.error = (self.error + "; " if self.error else "") + f"TCP {self.port}: {e}"
            log.error("syslog TCP bind failed: %s", e)
        if not self.error:
            log.info("Syslog receiver listening on UDP/TCP %s", self.port)

    async def stop(self):
        if self.udp:
            self.udp.close()
        if self.tcp:
            self.tcp.close()
