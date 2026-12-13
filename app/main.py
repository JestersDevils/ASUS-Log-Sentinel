"""ASUS Log Sentinel – web app + background collectors."""
from __future__ import annotations

import asyncio
import base64
import logging
import os
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from . import collectors
from . import notify
from .analyzer import SEVERITIES, analyze, extract_devices
from .config import DATA_DIR, Config
from .edition import EDITION, render_index
from .db import DB
from .parser import LogLine, parse_text

logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("sentinel")

VERSION = "1.1.0"
STATIC = Path(__file__).parent / "static"
APP_PASSWORD = os.environ.get("ASL_APP_PASSWORD", "")

cfg = Config()
db = DB(DATA_DIR / "sentinel.db")
state = {"last_pull": None, "last_pull_ok": None, "last_pull_error": None, "last_pull_added": 0,
         "receiver": None, "pull_running": False,
         "email_last_sent": None, "email_last_error": None, "email_last_kind": None, "email_last_try": 0.0}


# ------------------------------------------------------------------ ingest
def ingest(lines: list[LogLine], source: str) -> int:
    if not lines:
        return 0
    added = db.insert_lines(lines, source)
    for ts, mac, ip, name in extract_devices((l.ts, l.program, l.message) for l in lines):
        db.upsert_device(ts, mac, ip, name)
    return added


def _on_syslog_line(line: LogLine, ip: str):
    ingest([line], f"syslog:{ip}")


async def do_pull() -> dict:
    method = cfg["pull_method"]
    if method not in ("ssh", "http"):
        raise HTTPException(400, "No pull method configured (choose SSH or HTTP in Settings).")
    if state["pull_running"]:
        raise HTTPException(409, "A pull is already running.")
    state["pull_running"] = True
    state["last_pull"] = datetime.now().isoformat(timespec="seconds")
    try:
        if method == "ssh":
            text = await asyncio.to_thread(collectors.pull_ssh, cfg, DATA_DIR)
        else:
            text = await asyncio.to_thread(collectors.pull_http, cfg)
        lines = parse_text(text)
        added = ingest(lines, method)
        state.update(last_pull_ok=state["last_pull"], last_pull_error=None, last_pull_added=added)
        log.info("Pulled %d lines via %s (%d new)", len(lines), method, added)
        return {"ok": True, "lines": len(lines), "added": added}
    except collectors.PullError as e:
        state["last_pull_error"] = str(e)
        log.warning("Pull failed: %s", e)
        raise HTTPException(502, str(e))
    finally:
        state["pull_running"] = False


# ------------------------------------------------------------------ findings
def compute_findings(hours: int) -> list[dict]:
    since = datetime.now() - timedelta(hours=hours)
    findings = analyze(db.rows_since(since))
    # New devices (after the initial learning period so day one isn't all "new").
    installed = datetime.fromisoformat(db.stats()["installed_at"])
    learn_until = installed + timedelta(hours=cfg["learning_hours"])
    for d in db.devices():
        first = datetime.fromisoformat(d["first_seen"])
        if first >= since and first > learn_until:
            findings.append({
                "id": f"new_device:{d['mac']}", "rule": "new_device", "category": "network", "severity": "medium",
                "title": "New device joined your network", "key": d["mac"], "count": 1,
                "first_seen": d["first_seen"], "last_seen": d["last_seen"],
                "description": f"{d['hostname'] or 'Unnamed device'} ({d['mac']}) got IP {d['ip']} for the first time.",
                "recommendation": "If you don't recognise it, block it (Network Map → Clients) and change your Wi-Fi password.",
                "samples": [], "details": {"hostname": d["hostname"], "ip": d["ip"]}})
    rank = {s: i for i, s in enumerate(SEVERITIES)}
    findings.sort(key=lambda f: (rank[f["severity"]], -f["count"]))
    return findings


async def notify_new_findings():
    url = cfg["webhook_url"]
    if not url:
        return
    min_rank = SEVERITIES.index(cfg["webhook_min_severity"]) if cfg["webhook_min_severity"] in SEVERITIES else 1
    for f in compute_findings(24):
        if SEVERITIES.index(f["severity"]) > min_rank or not db.should_notify(f["id"], f["severity"]):
            continue
        text = f"[{f['severity'].upper()}] ASUS router: {f['title']} ({f['key']}, {f['count']}x)\n{f['description']}"
        try:
            async with httpx.AsyncClient(timeout=10) as c:
                if "ntfy" in url:
                    await c.post(url, content=text.encode(), headers={"Title": f["title"], "Priority": "high"})
                else:  # Discord uses "content", Slack/Teams/Mattermost/Gotify-proxies "text"
                    await c.post(url, json={"text": text, "content": text, "finding": f})
            db.mark_notified(f["id"], f["severity"])
        except httpx.HTTPError as e:
            log.warning("Webhook failed: %s", e)
            return


# ------------------------------------------------------------------ email
def _email_due(f: dict) -> bool:
    """New finding, a severity change, or fresh activity more than a day after the last email."""
    prev = db.notify_state("email:" + f["id"])
    if prev is None:
        return True
    sev, at = prev
    if sev != f["severity"]:
        return True
    last = datetime.fromisoformat(f["last_seen"]) if f.get("last_seen") else None
    return bool(last and last > at and datetime.now() - at > timedelta(hours=24))


async def send_findings_email(kind: str, findings: list[dict], hours: int = 24):
    to = notify.recipients(cfg["email_to"])
    msg = notify.build_email(findings, kind=kind, min_severity=cfg["email_min_severity"],
                             sender=cfg["email_from"] or cfg["smtp_user"], to=to, router=cfg["router_host"],
                             dashboard_url=cfg["dashboard_url"], hours=hours)
    try:
        await asyncio.to_thread(notify.send_email, cfg, msg)
    except notify.EmailError as e:
        state["email_last_error"] = str(e)
        raise
    state.update(email_last_sent=datetime.now().isoformat(timespec="seconds"), email_last_error=None,
                 email_last_kind=kind)
    log.info("Sent %s email to %s (%d issues)", kind, ", ".join(to), len(findings))


async def email_tick():
    if not cfg["email_enabled"] or not cfg["email_to"]:
        return
    findings = notify.at_or_above(compute_findings(24), cfg["email_min_severity"])
    # Immediate alerts, batched and rate-limited.
    due = [f for f in findings if _email_due(f)]
    interval = max(1, int(cfg["email_min_interval_minutes"])) * 60
    if due and time.monotonic() - state["email_last_try"] >= interval:
        state["email_last_try"] = time.monotonic()
        try:
            await send_findings_email("alert", due)
            for f in due:
                db.mark_notified("email:" + f["id"], f["severity"])
        except notify.EmailError as e:
            log.warning("Alert email failed: %s", e)
    # Daily digest.
    hour = int(cfg["email_digest_hour"])
    today = datetime.now().date().isoformat()
    if 0 <= hour <= 23 and datetime.now().hour == hour and db.meta("last_digest") != today:
        db.set_meta("last_digest", today)
        try:
            await send_findings_email("digest", findings)
        except notify.EmailError as e:
            log.warning("Digest email failed: %s", e)


# ------------------------------------------------------------------ background
async def start_receiver():
    if state["receiver"]:
        await state["receiver"].stop()
        state["receiver"] = None
    if cfg["syslog_enabled"]:
        r = collectors.SyslogReceiver(int(cfg["syslog_port"]), _on_syslog_line)
        await r.start()
        state["receiver"] = r


async def background_loop():
    last_pull = float("-inf")  # pull right away on start-up
    last_housekeeping = float("-inf")
    while True:
        try:
            now = time.monotonic()
            if cfg["pull_method"] in ("ssh", "http") and now - last_pull >= max(30, int(cfg["poll_interval"])):
                last_pull = now
                try:
                    await do_pull()
                except HTTPException:
                    pass
            if now - last_housekeeping >= 60:
                last_housekeeping = now
                await notify_new_findings()
                await email_tick()
                db.prune(int(cfg["retention_days"]))
        except Exception:  # never let the loop die
            log.exception("background loop error")
        await asyncio.sleep(10)


@asynccontextmanager
async def lifespan(_app):
    await start_receiver()
    task = asyncio.create_task(background_loop())
    yield
    task.cancel()
    if state["receiver"]:
        await state["receiver"].stop()


app = FastAPI(title="ASUS Log Sentinel", version=VERSION, lifespan=lifespan)


@app.middleware("http")
async def basic_auth(request: Request, call_next):
    if APP_PASSWORD and request.url.path != "/healthz":
        ok = False
        h = request.headers.get("authorization", "")
        if h.lower().startswith("basic "):
            try:
                _u, _, p = base64.b64decode(h[6:]).decode().partition(":")
                ok = secrets.compare_digest(p, APP_PASSWORD)
            except ValueError:
                ok = False
        if not ok:
            return Response(status_code=401, headers={"WWW-Authenticate": 'Basic realm="ASUS Log Sentinel"'})
    return await call_next(request)


# ------------------------------------------------------------------ API
@app.get("/healthz")
def healthz():
    return {"ok": True, "version": VERSION, "edition": EDITION}


@app.get("/api/summary")
def summary(hours: int = 168):
    findings = compute_findings(hours)
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] += 1
    r = state["receiver"]
    return {
        "version": VERSION, "edition": EDITION, "hours": hours, "counts": counts, "findings": findings,
        "server_time": datetime.now().isoformat(timespec="seconds"),
        "stats": db.stats(),
        "collector": {
            "pull_method": cfg["pull_method"], "router_host": cfg["router_host"],
            "last_pull": state["last_pull"], "last_pull_ok": state["last_pull_ok"],
            "last_pull_error": state["last_pull_error"], "last_pull_added": state["last_pull_added"],
            "syslog_enabled": cfg["syslog_enabled"], "syslog_port": cfg["syslog_port"],
            "syslog_received": r.received if r else 0, "syslog_last_from": r.last_from if r else None,
            "syslog_last_at": r.last_at if r else None, "poll_interval": cfg["poll_interval"],
            "email_enabled": cfg["email_enabled"], "email_last_sent": state["email_last_sent"],
            "email_last_error": state["email_last_error"], "email_last_kind": state["email_last_kind"],
            "syslog_error": r.error if r else None,
        },
    }


@app.get("/api/logs")
def logs(hours: int = 168, q: str = "", limit: int = 500):
    return db.search(datetime.now() - timedelta(hours=hours), q, min(limit, 5000))


@app.get("/api/devices")
def devices():
    return db.devices()


@app.post("/api/pull")
async def pull_now():
    return await do_pull()


@app.post("/api/ingest")
async def ingest_upload(request: Request):
    """Upload a saved router log (System Log → 'Save' gives syslog.txt) as the raw request body."""
    body = (await request.body()).decode("utf-8", "replace")
    if len(body) > 50_000_000:
        raise HTTPException(413, "File too large")
    lines = parse_text(collectors.strip_asus_envelope(body))
    return {"lines": len(lines), "added": ingest(lines, "upload")}


@app.get("/api/config")
def get_config():
    return cfg.public()


@app.post("/api/config")
async def set_config(request: Request):
    data = await request.json()
    old = (cfg["syslog_enabled"], cfg["syslog_port"])
    try:
        cfg.update(data)
    except (ValueError, TypeError) as e:
        raise HTTPException(400, f"Invalid value: {e}")
    if (cfg["syslog_enabled"], cfg["syslog_port"]) != old:
        await start_receiver()
    return cfg.public()


@app.post("/api/email/test")
async def email_test():
    """Send the current issues (last 24 h, at/above the email alert level) right now."""
    try:
        findings = notify.at_or_above(compute_findings(24), cfg["email_min_severity"])
        await send_findings_email("test", findings)
    except notify.EmailError as e:
        raise HTTPException(502, str(e))
    return {"ok": True, "issues": len(findings), "to": notify.recipients(cfg["email_to"])}


@app.post("/api/clear")
def clear():
    db.clear()
    return {"ok": True}


_INDEX = render_index((STATIC / "index.html").read_text(encoding="utf-8"))


@app.get("/", response_class=HTMLResponse)
def index():
    return _INDEX


app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.exception_handler(HTTPException)
async def http_exc(_req, exc: HTTPException):
    return JSONResponse({"error": exc.detail}, status_code=exc.status_code)
