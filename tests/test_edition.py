import importlib
import os
import sys
from pathlib import Path

INDEX = (Path(__file__).parent.parent / "app" / "static" / "index.html").read_text()


def load(edition, monkeypatch):
    monkeypatch.setenv("ASL_EDITION", edition)
    monkeypatch.delenv("DATA_DIR", raising=False)
    for m in ("app.edition", "app.config"):
        sys.modules.pop(m, None)
    edition_mod = importlib.import_module("app.edition")
    config_mod = importlib.import_module("app.config")
    return edition_mod, config_mod


def test_docker_edition(monkeypatch):
    e, c = load("docker", monkeypatch)
    assert str(c.DATA_DIR) == "/data" and c.DEFAULTS["syslog_port"] == 5514
    html = e.render_index(INDEX)
    assert "{{" not in html and "<title>ASUS Log Sentinel</title>" in html and "in container" in html


def test_pi_edition(monkeypatch):
    e, c = load("pi", monkeypatch)
    assert str(c.DATA_DIR) == "/var/lib/asus-log-sentinel" and c.DEFAULTS["syslog_port"] == 514
    html = e.render_index(INDEX)
    assert "{{" not in html and "Raspberry Pi" in html and "/var/lib/asus-log-sentinel/id_ed25519" in html


def test_debian_edition(monkeypatch):
    e, c = load("debian", monkeypatch)
    assert str(c.DATA_DIR) == "/var/lib/asus-log-sentinel" and c.DEFAULTS["syslog_port"] == 514
    html = e.render_index(INDEX)
    assert "{{" not in html and "<title>ASUS Log Sentinel · Debian</title>" in html
    assert "this computer's IP" in html and "Raspberry Pi" not in html


def test_unknown_edition_falls_back(monkeypatch):
    e, _ = load("toaster", monkeypatch)
    assert e.EDITION == "docker"
