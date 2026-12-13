"""Email alerts over SMTP.

Neither provider needs a heavyweight API integration for this:
  * Gmail   – Google's own SMTP server with an App Password
              (Google Account → Security → 2-Step Verification → App passwords).
  * Proton  – Proton Mail has no public sending API. Use an SMTP token
              (Settings → IMAP/SMTP → SMTP tokens, paid plans) or Proton Mail Bridge.
"""
from __future__ import annotations

import html
import smtplib
import ssl
from datetime import datetime
from email.message import EmailMessage
from email.utils import formataddr, formatdate, getaddresses, make_msgid

from .analyzer import SEVERITIES
from .explain import explain

PROVIDERS = {
    "gmail":         {"host": "smtp.gmail.com",       "port": 587,  "security": "starttls"},
    "proton":        {"host": "smtp.protonmail.ch",   "port": 587,  "security": "starttls"},
    "proton_bridge": {"host": "127.0.0.1",            "port": 1025, "security": "starttls"},
    "custom":        {"host": "",                     "port": 587,  "security": "starttls"},
}

SEV_COLOR = {"critical": "#dc3c3d", "high": "#f18a59", "medium": "#fbb315", "low": "#257de0", "info": "#8a8a8a"}
SEV_TEXT = {"critical": "#ffffff", "high": "#ffffff", "medium": "#0b0b0b", "low": "#ffffff", "info": "#ffffff"}


class EmailError(Exception):
    pass


def recipients(value: str) -> list[str]:
    if "\n" in value or "\r" in value:
        raise EmailError("Recipient list must not contain line breaks")
    addrs = [a for _n, a in getaddresses([value.replace(";", ",")]) if "@" in a]
    if not addrs:
        raise EmailError("Set at least one recipient address")
    return addrs


def at_or_above(findings: list[dict], min_severity: str) -> list[dict]:
    limit = SEVERITIES.index(min_severity) if min_severity in SEVERITIES else 1
    return [f for f in findings if SEVERITIES.index(f["severity"]) <= limit]


def _fmt(ts: str | None) -> str:
    if not ts:
        return "—"
    try:
        return datetime.fromisoformat(ts).strftime("%b %d %H:%M")
    except ValueError:
        return ts


def clean_name(name: str, fallback: str) -> str:
    """Router name for headers: single line, trimmed, never empty."""
    name = " ".join((name or "").split())[:60]
    return name or fallback or "ASUS router"


def build_subject(findings: list[dict], kind: str, name: str) -> str:
    top = findings[0]["severity"].upper() if findings else None
    n = len(findings)
    if kind == "alert":
        first = findings[0]["title"] if findings else "no issues"
        more = f" (+{n - 1} more)" if n > 1 else ""
        return f"[{name}] {top} alert: {first}{more}"
    label = "Daily report" if kind == "digest" else "Test email"
    if not findings:
        return f"[{name}] {label}: all clear"
    return f"[{name}] {label} – {top}: {n} issue{'s' if n != 1 else ''}"


def build_email(findings: list[dict], *, kind: str, min_severity: str, sender: str, to: list[str],
                router: str, router_name: str = "", dashboard_url: str = "", hours: int = 24,
                devices: list[dict] | None = None) -> EmailMessage:
    """kind: 'alert' (new issues), 'digest' (daily summary) or 'test'."""
    name = clean_name(router_name, router)
    where = name if name == router else f"{name} ({router})"
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] += 1
    heading = {"alert": "New router issues", "digest": "Daily router report", "test": "Test email"}[kind]
    level = min_severity.upper() if min_severity in SEVERITIES else "HIGH"
    intro = {
        "alert": f"New issues at {level} level or above were detected on {where}.",
        "digest": f"Issues at {level} level or above from the last {hours} hours on {where}.",
        "test": f"Email alerts are working. These are the current issues at {level} level or above "
                f"from the last {hours} hours on {where}.",
    }[kind]
    explained = [(f, explain(f, devices)) for f in findings]

    # ---------------- plain text
    t = [f"{heading} – {name}", "=" * 60, "", intro, ""]
    if not findings:
        t.append("Nothing to report – no issues at this level.")
    for i, (f, x) in enumerate(explained, 1):
        t += [f"{i}. [{f['severity'].upper()}] {f['title']}", ""]
        t += ["   What happened:"] + [f"   - {fact}" for fact in x["facts"]]
        if x["what"]:
            t += ["", f"   What this means: {x['what']}"]
        if x["risk"]:
            t += [f"   Why it matters: {x['risk']}"]
        t += [f"   {x['why_rating']}"]
        if x["steps"]:
            t += ["", "   What to do:"] + [f"   {n}) {step}" for n, step in enumerate(x["steps"], 1)]
        if f.get("samples"):
            t += ["", "   From the router log:"] + [f"     {s}" for s in f["samples"][:3]]
        t += ["", "-" * 60, ""]
    if dashboard_url:
        t.append(f"Dashboard: {dashboard_url}")
    t.append("Change the alert level or turn emails off in Settings → Email alerts.")
    text = "\n".join(t)

    # ---------------- HTML (log text is attacker-influenced: escape everything)
    e = html.escape
    label_css = "font-size:11px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;color:#666;margin:12px 0 4px"
    cards = []
    for f, x in explained:
        color, ink = SEV_COLOR[f["severity"]], SEV_TEXT[f["severity"]]
        facts = "".join(f"<li style=\"margin:2px 0\">{e(fact)}</li>" for fact in x["facts"])
        steps = "".join(f"<li style=\"margin:3px 0\">{e(step)}</li>" for step in x["steps"])
        samples = "".join(f"<div>{e(s)}</div>" for s in f.get("samples", [])[:3])
        cards.append(f"""
<tr><td style="padding:16px;border-top:1px solid #e7e7e7;border-left:4px solid {color}">
  <span style="background:{color};color:{ink};font-size:11px;font-weight:700;text-transform:uppercase;padding:2px 8px;border-radius:10px">{e(f['severity'])}</span>
  <b style="font-size:16px;margin-left:6px">{e(f['title'])}</b>
  <div style="{label_css}">What happened</div>
  <ul style="margin:0;padding-left:18px;color:#191919">{facts}</ul>
  {f'<div style="{label_css}">What this means</div><div style="color:#333">{e(x["what"])}</div>' if x["what"] else ""}
  {f'<div style="{label_css}">Why it matters</div><div style="color:#333">{e(x["risk"])}</div>' if x["risk"] else ""}
  <div style="margin-top:10px;font-size:13px;color:#555;font-style:italic">{e(x['why_rating'])}</div>
  {f'<div style="background:#f0f7f1;border-radius:8px;padding:10px 12px;margin-top:12px"><div style="font-weight:700;color:#006c10;margin-bottom:4px">What to do</div><ol style="margin:0;padding-left:20px;color:#191919">{steps}</ol></div>' if steps else ""}
  {f'<div style="{label_css}">From the router log</div><div style="font-family:Consolas,Menlo,monospace;font-size:11px;color:#555;background:#f4f5f7;border-radius:6px;padding:8px 10px;word-break:break-all">{samples}</div>' if samples else ""}
</td></tr>""")
    if not cards:
        cards.append('<tr><td style="padding:24px 16px;border-top:1px solid #e7e7e7;text-align:center;color:#006c10"><b>✓ Nothing to report</b> – no issues at this level.</td></tr>')
    tiles = "".join(
        f'<td style="padding:8px 10px;text-align:center"><div style="font-size:22px;font-weight:700">{counts[s]}</div>'
        f'<div style="font-size:11px;color:#666;text-transform:capitalize"><span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:{SEV_COLOR[s]}"></span> {s}</div></td>'
        for s in SEVERITIES)
    button = (f'<p style="text-align:center;margin:20px 0"><a href="{e(dashboard_url)}" style="background:#257de0;color:#fff;'
              f'text-decoration:none;padding:10px 18px;border-radius:8px;font-weight:600">Open dashboard</a></p>') if dashboard_url else ""
    body = f"""<!DOCTYPE html><html><body style="margin:0;background:#f4f5f7;font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;color:#191919;font-size:14px;line-height:1.45">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:24px 12px">
<table role="presentation" width="660" cellpadding="0" cellspacing="0" style="max-width:660px;background:#fff;border-radius:12px;overflow:hidden;border:1px solid #e2e2e2">
<tr><td style="padding:18px 16px;background:#191919;color:#fff"><b style="font-size:18px">{e(name)}</b>
  <div style="color:#bbb;font-size:13px;margin-top:2px">🛡 ASUS Log Sentinel · {e(heading)}{'' if name == router else ' · ' + e(router)}</div></td></tr>
<tr><td style="padding:14px 16px">{e(intro)}</td></tr>
<tr><td><table role="presentation" width="100%"><tr>{tiles}</tr></table></td></tr>
<tr><td><table role="presentation" width="100%" cellpadding="0" cellspacing="0">{''.join(cards)}</table></td></tr>
<tr><td>{button}<p style="color:#999;font-size:11px;text-align:center;margin:12px 16px 18px">Sent by ASUS Log Sentinel. Change the alert level or turn emails off in Settings → Email alerts.</p></td></tr>
</table></td></tr></table></body></html>"""

    msg = EmailMessage()
    msg["Subject"] = build_subject(findings, kind, name)
    msg["From"] = sender if "<" in sender else formataddr(("ASUS Log Sentinel", sender))
    msg["To"] = ", ".join(to)
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain="asus-log-sentinel.local")
    msg.set_content(text)
    msg.add_alternative(body, subtype="html")
    return msg


def send_email(cfg, msg: EmailMessage) -> None:
    preset = PROVIDERS.get(cfg["email_provider"], PROVIDERS["custom"])
    host = cfg["smtp_host"] or preset["host"]
    port = int(cfg["smtp_port"] or preset["port"])
    security = cfg["smtp_security"] or preset["security"]
    if not host:
        raise EmailError("Set the SMTP server")
    ctx = ssl.create_default_context()
    if cfg["email_provider"] == "proton_bridge":
        # Bridge uses a self-signed certificate on localhost.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        if security == "ssl":
            server = smtplib.SMTP_SSL(host, port, timeout=20, context=ctx)
        else:
            server = smtplib.SMTP(host, port, timeout=20)
        with server:
            server.ehlo()
            if security == "starttls":
                server.starttls(context=ctx)
                server.ehlo()
            if cfg["smtp_user"]:
                server.login(cfg["smtp_user"], cfg["smtp_password"])
            server.send_message(msg)
    except smtplib.SMTPAuthenticationError as e:
        hint = (" For Gmail, use a 16-character App Password, not your normal password."
                if "gmail" in host else " For Proton, use an SMTP token (or the Bridge password).")
        raise EmailError(f"Login to {host} refused.{hint}") from e
    except (smtplib.SMTPException, OSError, ssl.SSLError) as e:
        raise EmailError(f"Sending via {host}:{port} failed: {e}") from e
