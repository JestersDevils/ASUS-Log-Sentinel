from datetime import datetime
from pathlib import Path

from app.analyzer import analyze, extract_devices
from app.parser import parse_line, parse_text, strip_asus_envelope

NOW = datetime(2026, 12, 13, 12)
SAMPLE = (Path(__file__).parent.parent / "samples" / "syslog-sample.txt").read_text()


def rows(text):
    return [(l.ts, l.program, l.message) for l in parse_text(text, NOW)]


def by_rule(findings):
    out = {}
    for f in findings:
        out.setdefault(f["rule"], []).append(f)
    return out


def test_parse_variants():
    l = parse_line("<30>Dec  3 07:01:02 dropbear[12]: Bad password attempt for 'admin' from 1.2.3.4:5", NOW)
    assert l.program == "dropbear" and l.ts == datetime(2026, 12, 3, 7, 1, 2)
    l = parse_line("Dec 13 10:00:00 RT-AX88U-1234 dropbear[1]: hello", NOW)
    assert l.program == "dropbear" and l.message.startswith("dropbear")
    l = parse_line("Dec 13 10:00:00 WAN(0) Connection: WAN was disconnected.", NOW)
    assert l.message.startswith("WAN(0) Connection")
    # A December line read in January belongs to last year
    assert parse_line("Dec 31 23:59:59 kernel: x", datetime(2027, 1, 1)).ts.year == 2026


def test_dedup_digest_stable():
    a = parse_text(SAMPLE, NOW)
    b = parse_text(SAMPLE, NOW)
    assert [x.digest for x in a] == [x.digest for x in b]
    assert len({x.digest for x in a}) == len(a)


def test_envelope():
    assert strip_asus_envelope('{"nvram_dump-syslog.log":Dec 1 00:00:00 a: b\n}') == "Dec 1 00:00:00 a: b\n"


def test_sample_findings():
    f = by_rule(analyze(rows(SAMPLE)))
    ssh = f["ssh_bad_password"][0]
    assert ssh["severity"] == "critical" and ssh["key"] == "45.148.10.77" and ssh["count"] == 14
    scan = [x for x in f["port_scan"] if x["key"] == "193.163.125.9"][0]
    assert scan["title"] == "Port scan detected"
    assert f["reboot"][0]["count"] == 1
    assert f["wan_down"][0]["count"] == 5
    assert f["wifi_deauth"][0]["key"] == "3C:22:FB:44:55:66"
    for rule in ("conntrack_full", "crash", "dns_problems", "vpn_auth_fail", "upnp_mapping", "ntp_fail"):
        assert rule in f, rule


def test_lan_login_fail_not_critical():
    f = by_rule(analyze(rows("Dec 13 09:00:00 httpd: [LOGIN][http][Web] Failed (192.168.50.34)")))
    assert f["web_login_fail"][0]["severity"] == "medium"


def test_wan_login_success_flagged_only_when_public():
    assert not analyze(rows("Dec 13 09:00:00 httpd: [LOGIN][http][Web] Success (192.168.50.34)"))
    f = analyze(rows("Dec 13 09:00:00 httpd: [LOGIN][https][Web] Success (8.8.4.4)"))
    assert f[0]["rule"] == "web_login_ok_wan" and f[0]["severity"] == "high"


def test_devices():
    d = list(extract_devices(rows(SAMPLE)))
    assert ("66:1e:9b:de:ad:01", "192.168.50.77", "unknown-android") in [x[1:] for x in d]


def test_ssh_success_only_flagged_from_internet():
    assert not analyze(rows("Dec 13 09:00:00 dropbear[1]: Password auth succeeded for 'admin' from 192.168.50.21:5000"))
    f = analyze(rows("Dec 13 09:00:00 dropbear[1]: Password auth succeeded for 'admin' from 8.8.8.8:5000"))
    assert f[0]["rule"] == "ssh_login_ok_wan" and f[0]["severity"] == "critical"


REBIND = """Dec 13 09:00:00 dnsmasq[1590]: possible DNS-rebind attack detected: ads.example.com
Dec 13 09:00:05 dnsmasq[1590]: possible DNS-rebind attack detected: tracker.example.net
Dec 13 09:01:00 dnsmasq[1590]: possible DNS-rebind attack detected: ads.example.com
Dec 13 09:02:00 dnsmasq[1590]: Maximum number of concurrent DNS queries reached (max: 150)
"""


def test_dns_rebind_without_filter_is_a_medium_security_finding():
    f = by_rule(analyze(rows(REBIND)))
    (r,) = f["dns_rebind"]
    assert r["severity"] == "medium" and r["category"] == "security" and r["count"] == 3
    assert r["details"]["domains"] == ["ads.example.com", "tracker.example.net"]
    assert "dns_filter_blocked" not in f
    assert f["dns_problems"][0]["key"].startswith("Maximum number")   # other DNS problems are unaffected


def test_dns_rebind_with_filter_is_shown_as_blocked_domains():
    f = by_rule(analyze(rows(REBIND), dns_filter="controld"))
    assert "dns_rebind" not in f
    (b,) = f["dns_filter_blocked"]
    assert b["severity"] == "info" and b["title"] == "Domains blocked by Control D" and b["count"] == 3
    assert b["details"]["filter"] == "Control D"
    assert f["dns_problems"][0]["severity"] == "medium"


def test_explain_blocked_domains():
    from app.explain import explain
    (b,) = by_rule(analyze(rows(REBIND), dns_filter="nextdns"))["dns_filter_blocked"]
    e = explain(b)
    assert "NXDOMAIN" in " ".join(e["steps"]) and "NextDNS" in e["why_rating"]
    assert any("ads.example.com" in x for x in e["facts"])
