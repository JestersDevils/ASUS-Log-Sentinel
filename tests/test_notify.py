import smtplib

import pytest

from app import notify

F = [
    {"id": "ssh:1", "rule": "ssh_bad_password", "severity": "critical", "title": "Failed SSH logins — from the internet",
     "key": "45.148.10.77", "count": 14, "first_seen": "2026-12-11T02:10:00", "last_seen": "2026-12-11T04:49:00",
     "description": "Someone entered a wrong password.", "recommendation": "Disable SSH from WAN.",
     "samples": ["Dec 11 02:10:00 dropbear[1]: Bad password attempt for '<script>alert(1)</script>' from 45.148.10.77:4000"]},
    {"id": "wan:-", "rule": "wan_down", "severity": "medium", "title": "Internet (WAN) disconnects", "key": "-",
     "count": 5, "first_seen": None, "last_seen": None, "description": "d", "recommendation": "r", "samples": []},
]


def test_filter_by_level():
    assert [f["severity"] for f in notify.at_or_above(F, "high")] == ["critical"]
    assert len(notify.at_or_above(F, "medium")) == 2


def test_recipients():
    assert notify.recipients("a@x.com; B <b@y.org>") == ["a@x.com", "b@y.org"]
    with pytest.raises(notify.EmailError):
        notify.recipients("")
    with pytest.raises(notify.EmailError):
        notify.recipients("a@x.com\r\nBcc: evil@z.com")


def test_build_email_escapes_and_summarises():
    msg = notify.build_email(F, kind="alert", min_severity="medium", sender="me@gmail.com",
                             to=["you@proton.me"], router="192.168.50.1", router_name="Home RT-AX88U",
                             dashboard_url="http://pi:8765")
    assert msg["Subject"] == "[Home RT-AX88U] CRITICAL alert: Failed SSH logins — from the internet (+1 more)"
    assert "ASUS Log Sentinel" in msg["From"] and "me@gmail.com" in msg["From"]
    html = msg.get_body(("html",)).get_content()
    text = msg.get_body(("plain",)).get_content()
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert "Failed SSH logins" in html and "Enable SSH" in html and "http://pi:8765" in html
    assert "What this means" in html and "Why it matters" in html and "What to do" in html
    assert "1. [CRITICAL] Failed SSH logins" in text
    # explanation sections and specifics
    for part in ("What happened:", "What this means:", "Why it matters:", "What to do:", "From the router log:"):
        assert part in text, part
    assert "Source address 45.148.10.77 is on the internet" in text
    assert "Rated CRITICAL because it came from the internet" not in text  # this fixture has no 'source' detail
    assert "Happened 14 times over 2 h 39 min" in text


def test_empty_test_email_says_all_clear():
    msg = notify.build_email([], kind="test", min_severity="critical", sender="a@b.c", to=["d@e.f"], router="192.168.1.1")
    assert msg["Subject"] == "[192.168.1.1] Test email: all clear"
    assert "Nothing to report" in msg.get_body(("plain",)).get_content()


def test_router_name_is_single_line():
    msg = notify.build_email(F[1:], kind="digest", min_severity="low", sender="a@b.c", to=["d@e.f"],
                             router="r", router_name="Evil\r\nBcc: x@y.z")
    assert "\n" not in msg["Subject"] and msg["Subject"].startswith("[Evil Bcc: x@y.z] Daily report – MEDIUM: 1 issue")


class FakeSMTP:
    sent, calls = [], []

    def __init__(self, host, port, timeout=None, **kw):
        FakeSMTP.calls.append(("connect", host, port))

    def __enter__(self): return self
    def __exit__(self, *a): return False
    def ehlo(self): pass
    def starttls(self, context=None): FakeSMTP.calls.append(("starttls",))

    def login(self, user, pw):
        if pw != "app-pass":
            raise smtplib.SMTPAuthenticationError(535, b"bad")
        FakeSMTP.calls.append(("login", user))

    def send_message(self, msg): FakeSMTP.sent.append(msg)


def cfg(**kw):
    base = dict(email_provider="gmail", smtp_host="", smtp_port=0, smtp_security="", smtp_user="me@gmail.com",
                smtp_password="app-pass")
    base.update(kw)
    return base


def test_send_uses_gmail_preset(monkeypatch):
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    FakeSMTP.sent.clear(); FakeSMTP.calls.clear()
    msg = notify.build_email(F, kind="test", min_severity="high", sender="me@gmail.com", to=["x@y.z"], router="r")
    notify.send_email(cfg(), msg)
    assert FakeSMTP.calls[:3] == [("connect", "smtp.gmail.com", 587), ("starttls",), ("login", "me@gmail.com")]
    assert len(FakeSMTP.sent) == 1


def test_send_proton_preset_and_bad_password(monkeypatch):
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    FakeSMTP.calls.clear()
    msg = notify.build_email([], kind="test", min_severity="high", sender="me@proton.me", to=["x@y.z"], router="r")
    with pytest.raises(notify.EmailError, match="SMTP token"):
        notify.send_email(cfg(email_provider="proton", smtp_password="wrong"), msg)
    assert FakeSMTP.calls[0] == ("connect", "smtp.protonmail.ch", 587)
