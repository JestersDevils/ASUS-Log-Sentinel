from datetime import datetime
from pathlib import Path

from app.analyzer import RULES, analyze
from app.explain import TEXT, explain
from app.parser import parse_text

SAMPLE = (Path(__file__).parent.parent / "samples" / "syslog-sample.txt").read_text()
DEVICES = [{"mac": "3c:22:fb:44:55:66", "ip": "192.168.50.34", "hostname": "iPhone",
            "first_seen": "", "last_seen": ""},
           {"mac": "b8:27:eb:aa:bb:cc", "ip": "192.168.50.40", "hostname": "raspberrypi",
            "first_seen": "", "last_seen": ""}]


def findings():
    rows = [(l.ts, l.program, l.message) for l in parse_text(SAMPLE, datetime(2026, 12, 13, 12))]
    return {f["rule"] + ":" + f["key"]: f for f in analyze(rows)}


def test_every_rule_has_text():
    for r in RULES:
        t = TEXT[r.id]
        assert t["what"] and t["risk"] and t["steps"], r.id


def test_ssh_from_internet():
    x = explain(findings()["ssh_bad_password:45.148.10.77"], DEVICES)
    assert any("on the internet" in s for s in x["facts"])
    assert any("Usernames tried: admin" in s for s in x["facts"])
    assert x["why_rating"].startswith("Rated CRITICAL because it came from the internet")


def test_port_scan_names_ports():
    x = explain(findings()["port_scan:193.163.125.9"], DEVICES)
    assert any(s.startswith("Ports probed (25 different)") for s in x["facts"])
    assert "deliberate scan" in x["why_rating"]


def test_local_ip_resolves_device_name():
    x = explain(findings()["web_login_fail:192.168.50.34"], DEVICES)
    assert any("inside your own network: iPhone (3c:22:fb:44:55:66" in s for s in x["facts"])


def test_wifi_mac_resolves_device_and_upnp_lists_app():
    f = findings()
    x = explain(f["wifi_deauth:3C:22:FB:44:55:66"], DEVICES)
    assert any(s.startswith("Device: iPhone") for s in x["facts"])
    u = explain(f["upnp_mapping:192.168.50.40"], DEVICES)
    assert any("51413 (Transmission (torrent))" in s for s in u["facts"])
    assert any("Transmission" in s and s.startswith("Requested by app") for s in u["facts"])
    assert any("raspberrypi" in s for s in u["facts"])


def test_escalation_reason():
    x = explain(findings()["wan_down:-"], DEVICES)
    assert "happened 5 times" in x["why_rating"]


def test_unknown_rule_falls_back_to_finding_text():
    f = {"rule": "future_rule", "severity": "low", "key": "-", "count": 2, "first_seen": None, "last_seen": None,
         "description": "Short description.", "recommendation": "Do the thing.", "details": {}}
    x = explain(f)
    assert x["what"] == "Short description." and x["steps"] == ["Do the thing."]
