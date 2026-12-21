"""Settings: edition defaults <- ASL_* environment variables <- $DATA_DIR/config.json (edited from the web UI)."""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from .edition import PROFILE

DATA_DIR = Path(os.environ.get("DATA_DIR", PROFILE["data_dir"]))
CONFIG_FILE = DATA_DIR / "config.json"
SECRET_KEYS = {"ssh_password", "http_password", "smtp_password"}

DEFAULTS: dict = {
    "router_host": "192.168.50.1",
    # How to collect logs: "syslog" (router pushes to us), "ssh", "http" or "none"
    "pull_method": "none",
    "poll_interval": 300,
    "syslog_enabled": True,
    "syslog_port": PROFILE["syslog_port"],
    "ssh_port": 22,
    "ssh_user": "admin",
    "ssh_password": "",
    "ssh_key_path": "",
    "ssh_command": "for f in /tmp/syslog.log-1 /tmp/syslog.log; do [ -f \"$f\" ] && cat \"$f\"; done",
    "http_scheme": "http",
    "http_port": 80,
    "http_user": "admin",
    "http_password": "",
    "http_verify_tls": False,
    "retention_days": 30,
    # Ad-blocking DNS in use ("", controld, nextdns, adguard, pihole, other): its blocks are shown as
    # "Domains blocked by …" (info) instead of "Possible DNS rebind attacks".
    "dns_filter": "",
    "learning_hours": 24,
    # Email alerts (SMTP: Gmail app password, Proton SMTP token / Bridge, or any server)
    "router_name": "",                  # shown in email subjects, e.g. "Home RT-AX88U"; blank = router address
    "email_enabled": False,
    "email_provider": "gmail",          # gmail | proton | proton_bridge | custom
    "smtp_host": "",                    # blank = provider default
    "smtp_port": 0,                     # 0 = provider default
    "smtp_security": "",                # starttls | ssl | none ; blank = provider default
    "smtp_user": "",
    "smtp_password": "",
    "email_from": "",                   # blank = smtp_user
    "email_to": "",                     # comma-separated
    "email_min_severity": "high",
    "email_min_interval_minutes": 15,   # at most one alert email per this many minutes
    "email_digest_hour": -1,            # 0-23 = daily summary at that hour, -1 = off
    "dashboard_url": "",                # link put in emails, e.g. http://192.168.0.50:8765
}

_ENV = {k: "ASL_" + k.upper() for k in DEFAULTS}


def _coerce(default, value):
    if isinstance(default, bool):
        return str(value).strip().lower() in ("1", "true", "yes", "on")
    if isinstance(default, int):
        return int(value)
    return str(value)


class Config:
    def __init__(self):
        self._lock = threading.Lock()
        self.data = dict(DEFAULTS)
        for k, env in _ENV.items():
            if env in os.environ:
                self.data[k] = _coerce(DEFAULTS[k], os.environ[env])
        if CONFIG_FILE.exists():
            try:
                saved = json.loads(CONFIG_FILE.read_text())
                self.data.update({k: _coerce(DEFAULTS[k], v) for k, v in saved.items() if k in DEFAULTS})
            except (ValueError, OSError):
                pass

    def __getitem__(self, k):
        return self.data[k]

    def public(self) -> dict:
        d = dict(self.data)
        for k in SECRET_KEYS:
            d[k] = "********" if d[k] else ""
        return d

    def update(self, changes: dict):
        with self._lock:
            for k, v in changes.items():
                if k not in DEFAULTS:
                    continue
                if k in SECRET_KEYS and v == "********":
                    continue  # unchanged masked secret
                self.data[k] = _coerce(DEFAULTS[k], v)
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            CONFIG_FILE.write_text(json.dumps(self.data, indent=2))
            try:
                CONFIG_FILE.chmod(0o600)
            except OSError:
                pass
