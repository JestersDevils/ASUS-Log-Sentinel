"""The dashboard's 5-minute refresh pulls fresh router logs, but never more than once a minute."""
import asyncio
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())

from app import main  # noqa: E402


def _run(coro):
    return asyncio.run(coro)


def test_refresh_without_pull_method_just_stamps_time():
    main.cfg.update({"pull_method": "none"})
    r = _run(main.refresh())
    assert r["ok"] and r["pulled"] is None and r["last_refresh"]


def test_refresh_pulls_and_is_rate_limited(monkeypatch):
    calls = []
    monkeypatch.setattr(main.collectors, "pull_http",
                        lambda cfg: calls.append(1) or "Dec 13 10:00:01 dnsmasq-dhcp[1]: DHCPACK(br0) 192.168.50.20 aa:bb:cc:dd:ee:ff phone\n")
    main.cfg.update({"pull_method": "http"})
    main.state["pull_started"] = float("-inf")
    first = _run(main.refresh())
    assert first["pulled"]["ok"] and len(calls) == 1
    second = _run(main.refresh())          # within 60 s: no second pull
    assert second["pulled"] is None and len(calls) == 1
    s = main.summary(hours=24)["collector"]
    assert 0 < s["next_pull_in"] <= main.pull_interval()
    main.cfg.update({"pull_method": "none"})


def test_refresh_reports_pull_errors(monkeypatch):
    def boom(cfg):
        raise main.collectors.PullError("router said no")
    monkeypatch.setattr(main.collectors, "pull_http", boom)
    main.cfg.update({"pull_method": "http"})
    main.state["pull_started"] = float("-inf")
    r = _run(main.refresh())
    assert r["pulled"] == {"ok": False, "error": "router said no"}
    main.cfg.update({"pull_method": "none"})


def test_refresh_button_forces_a_pull(monkeypatch):
    calls = []
    monkeypatch.setattr(main.collectors, "pull_http", lambda cfg: calls.append(1) or "")
    main.cfg.update({"pull_method": "http"})
    main.state["pull_started"] = float("-inf")
    _run(main.refresh())                     # auto refresh pulls...
    assert _run(main.refresh())["pulled"] is None   # ...then holds off for a minute
    forced = _run(main.refresh(force=True))  # but the Refresh button always pulls
    assert forced["pulled"]["ok"] and len(calls) == 2
    main.cfg.update({"pull_method": "none"})
