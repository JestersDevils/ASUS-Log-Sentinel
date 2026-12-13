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
from email.utils import formatdate, getaddresses, make_msgid

from .analyzer import SEVERITIES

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


def build_email(findings: list[dict], *, kind: str, min_severity: str, sender: str, to: list[str],
                router: str, dashboard_url: str = "", hours: int = 24) -> EmailMessage:
    """kind: 'alert' (new issues), 'digest' (daily summary) or 'test'."""
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] += 1
    summary = ", ".join(f"{n} {s}" for s, n in counts.items() if n) or "no issues"
    heading = {"alert": "New router issues", "digest": "Daily router report",
               "test": "Test email – current router issues"}[kind]
    subject = f"[ASUS Log Sentinel] {heading}: {summary}"

    intro = {
        "alert": f"These issues at <b>{html.escape(min_severity)}</b> level or above were detected on your ASUS router ({html.escape(router)}).",
        "digest": f"Issues at <b>{html.escape(min_severity)}</b> level or above from the last {hours} hours on {html.escape(router)}.",
        "test": f"Email alerts are working. Below are the current issues at <b>{html.escape(min_severity)}</b> level or above from the last {hours} hours.",
    }[kind]

    # ---- plain text
    lines = [heading, "=" * len(heading), "", html.unescape(intro.replace("<b>", "").replace("</b>", "")), ""]
    if not findings:
        lines.append("Nothing to report – no issues at this level.")
    for f in findings:
        lines += [f"[{f['severity'].upper()}] {f['title']}" + (f"  ({f['key']})" if f.get("key") not in (None, "-") else ""),
                  f"  {f['count']}x, last {_fmt(f.get('last_seen'))}",
                  f"  {f['description']}",
                  f"  What to do: {f['recommendation']}"]
        lines += [f"    {s}" for s in f.get("samples", [])[:3]]
        lines.append("")
    if dashboard_url:
        lines.append(f"Dashboard: {dashboard_url}")
    text = "\n".join(lines)

    # ---- HTML (log text is attacker-influenced: escape everything)
    e = html.escape
    rows = []
    for f in findings:
        key = f.get("key")
        samples = "".join(f"<div>{e(s)}</div>" for s in f.get("samples", [])[:3])
        rows.append(f"""
<tr><td style="padding:14px 16px;border-top:1px solid #e7e7e7;border-left:4px solid {SEV_COLOR[f['severity']]}">
  <span style="background:{SEV_COLOR[f['severity']]};color:{SEV_TEXT[f['severity']]};font-size:11px;font-weight:700;text-transform:uppercase;padding:2px 8px;border-radius:10px">{e(f['severity'])}</span>
  <b style="font-size:15px;margin-left:6px">{e(f['title'])}</b>
  {f'<div style="font-family:Consolas,monospace;color:#666;font-size:12px;margin-top:3px">{e(str(key))}</div>' if key not in (None, "-") else ""}
  <div style="color:#444;margin-top:6px">{e(f['description'])}</div>
  <div style="color:#666;font-size:12px;margin-top:4px">{f['count']}× · first {e(_fmt(f.get('first_seen')))} · last {e(_fmt(f.get('last_seen')))}</div>
  <div style="background:#f4f5f7;border-radius:6px;padding:8px 10px;margin-top:8px"><b style="color:#006c10">What to do:</b> {e(f['recommendation'])}</div>
  {f'<div style="font-family:Consolas,monospace;font-size:11px;color:#555;background:#f4f5f7;border-radius:6px;padding:8px 10px;margin-top:6px;word-break:break-all">{samples}</div>' if samples else ""}
</td></tr>""")
    if not rows:
        rows.append('<tr><td style="padding:24px 16px;border-top:1px solid #e7e7e7;text-align:center;color:#006c10"><b>✓ Nothing to report</b> – no issues at this level.</td></tr>')
    tiles = "".join(
        f'<td style="padding:8px 10px;text-align:center"><div style="font-size:22px;font-weight:700">{counts[s]}</div>'
        f'<div style="font-size:11px;color:#666;text-transform:capitalize"><span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:{SEV_COLOR[s]}"></span> {s}</div></td>'
        for s in SEVERITIES)
    button = (f'<p style="text-align:center;margin:20px 0"><a href="{e(dashboard_url)}" style="background:#257de0;color:#fff;'
              f'text-decoration:none;padding:10px 18px;border-radius:8px;font-weight:600">Open dashboard</a></p>') if dashboard_url else ""
    body = f"""<!DOCTYPE html><html><body style="margin:0;background:#f4f5f7;font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;color:#191919">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:24px 12px">
<table role="presentation" width="640" cellpadding="0" cellspacing="0" style="max-width:640px;background:#fff;border-radius:12px;overflow:hidden;border:1px solid #e2e2e2">
<tr><td style="padding:18px 16px;background:#191919;color:#fff"><b style="font-size:17px">🛡 ASUS Log Sentinel</b>
  <div style="color:#bbb;font-size:13px;margin-top:2px">{e(heading)} · {e(router)}</div></td></tr>
<tr><td style="padding:14px 16px;font-size:14px">{intro}</td></tr>
<tr><td><table role="presentation" width="100%"><tr>{tiles}</tr></table></td></tr>
<tr><td><table role="presentation" width="100%" cellpadding="0" cellspacing="0">{''.join(rows)}</table></td></tr>
<tr><td>{button}<p style="color:#999;font-size:11px;text-align:center;margin:12px 16px 18px">Sent by ASUS Log Sentinel. Change the alert level or turn emails off in Settings → Email alerts.</p></td></tr>
</table></td></tr></table></body></html>"""

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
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
