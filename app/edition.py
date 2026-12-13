"""Build edition profiles. The shared code reads ASL_EDITION to pick the
defaults and page wording for each way it is packaged:

  docker – Docker image (UGREEN UGOS Pro, Synology, Unraid, any Docker host)
  pi     – native Debian package for Raspberry Pi OS (systemd service, arm64)
  debian – native Debian package for 64-bit Intel/AMD PCs (systemd service, amd64)
"""
from __future__ import annotations

import os

PROFILES: dict[str, dict] = {
    "docker": {
        "label": "",
        "data_dir": "/data",
        "syslog_port": 5514,
        "syslog_hint": "this NAS's IP, port = the host port you mapped (default <code>5514</code>; "
                       "use 514 if your firmware has no port field)",
        "syslog_port_label": "Listen port (in container)",
    },
    "pi": {
        "label": "Raspberry Pi",
        "data_dir": "/var/lib/asus-log-sentinel",
        "syslog_port": 514,
        "syslog_hint": "this Raspberry Pi's IP, port <code>514</code> "
                       "(the standard syslog port, used when your firmware has no port field)",
        "syslog_port_label": "Listen port",
    },
    "debian": {
        "label": "Debian",
        "data_dir": "/var/lib/asus-log-sentinel",
        "syslog_port": 514,
        "syslog_hint": "this computer's IP, port <code>514</code> "
                       "(the standard syslog port, used when your firmware has no port field)",
        "syslog_port_label": "Listen port",
    },
}

EDITION = os.environ.get("ASL_EDITION", "docker").strip().lower()
if EDITION not in PROFILES:
    EDITION = "docker"
PROFILE = PROFILES[EDITION]


def render_index(html: str) -> str:
    """Fill the edition placeholders in static/index.html."""
    label = PROFILE["label"]
    values = {
        "{{TITLE}}": "ASUS Log Sentinel" + (f" · {label}" if label else ""),
        "{{EDITION_BADGE}}": (f' <small style="font-weight:500;color:var(--text2);font-size:12px">{label}</small>'
                              if label else ""),
        "{{SYSLOG_HINT}}": PROFILE["syslog_hint"],
        "{{SYSLOG_PORT_LABEL}}": PROFILE["syslog_port_label"],
        "{{KEY_PATH_EXAMPLE}}": PROFILE["data_dir"].rstrip("/") + "/id_ed25519",
    }
    for k, v in values.items():
        html = html.replace(k, v)
    return html
