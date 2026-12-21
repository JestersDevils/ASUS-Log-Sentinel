"""ASUS Log Sentinel – web app + background collectors."""
from __future__ import annotations

import asyncio
import base64
import logging
import os
import secrets
import shutil
import socket
import subprocess
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from pathlib import Path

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

VERSION = "1.5.0"
STATIC = Path(__file__).parent / "static"
APP_PASSWORD = os.environ.get("ASL_APP_PASSWORD", "")

cfg = Config()
db = DB(DATA_DIR / "sentinel.db")
state = {"last_pull": None, "last_pull_ok": None, "last_pull_error": None, "last_pull_added": 0,
         "receiver": None, "pull_running": False,
         "pull_started": float("-inf"),   # monotonic; shared by the background loop and /api/refresh
         "last_refresh": None,
         "email_last_sent": None, "email_last_error": None, "email_last_kind": None,
         "email_last_try": float("-inf")}  # monotonic clock starts at boot: don't hold back the first alert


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
    state["pull_started"] = time.monotonic()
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
    findings = analyze(db.rows_since(since), dns_filter=cfg["dns_filter"])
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
                             sender=cfg["email_from"] or cfg["smtp_user"], to=to,
                             router_name=cfg["router_name"], router=cfg["router_host"],
                             dashboard_url=cfg["dashboard_url"], hours=hours, devices=db.devices())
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


def pull_interval() -> int:
    return max(30, int(cfg["poll_interval"]))


def pull_configured() -> bool:
    return cfg["pull_method"] in ("ssh", "http")


async def background_loop():
    last_housekeeping = float("-inf")
    while True:
        try:
            now = time.monotonic()
            if pull_configured() and not state["pull_running"] and now - state["pull_started"] >= pull_interval():
                try:
                    await do_pull()
                except HTTPException:
                    pass
            if now - last_housekeeping >= 60:
                last_housekeeping = now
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


def _local_ipv4() -> tuple[str | None, list[str]]:
    """(address this machine uses to reach the router, all LAN IPv4 addresses)."""
    route_ip = None
    for target in (cfg["router_host"], "192.168.0.1"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((target, 514))          # UDP connect sends nothing; it only picks a route
                route_ip = s.getsockname()[0]
                break
        except OSError:
            continue
    ips: list[str] = []
    try:
        out = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=3).stdout
        ips = [a for a in out.split() if ":" not in a]
    except (OSError, subprocess.SubprocessError):
        pass
    if route_ip and route_ip not in ips:
        ips.insert(0, route_ip)
    return route_ip, [a for a in ips if not a.startswith("127.")]


@app.get("/api/network")
def network(request: Request):
    """Everything needed to reach the dashboard from the LAN and to point the router at us."""
    r = state["receiver"]
    host = os.environ.get("ASL_WEB_HOST", "0.0.0.0")
    port = int(os.environ.get("ASL_WEB_PORT") or request.url.port or 80)
    route_ip, ips = _local_ipv4()
    data = {
        "edition": EDITION, "hostname": socket.gethostname(),
        "web_host": host, "web_port": port,
        "lan_open": host in ("0.0.0.0", "::", ""),
        "syslog_enabled": cfg["syslog_enabled"], "syslog_port": int(cfg["syslog_port"]),
        "syslog_listening": bool(r and not r.error), "syslog_error": r.error if r else None,
        "syslog_received": r.received if r else 0, "syslog_last_from": r.last_from if r else None,
        "router_host": cfg["router_host"],
        "firewalls": [n for n in ("ufw", "firewall-cmd") if shutil.which(n)],
    }
    if EDITION == "docker":
        # Inside a container our own IPs are Docker-internal: the browser's address is the useful one.
        data.update(lan_ips=[], route_ip=None,
                    settings_file="the ports: section of your docker-compose.yml (UGOS: Docker → Project → Edit)")
    else:
        data.update(lan_ips=ips, route_ip=route_ip,
                    settings_file="/etc/asus-log-sentinel/asus-log-sentinel.env")
    return data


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
            "next_pull_in": (max(0, round(pull_interval() - (time.monotonic() - state["pull_started"])))
                             if pull_configured() else None),
            "last_refresh": state["last_refresh"],
            "email_enabled": cfg["email_enabled"], "email_last_sent": state["email_last_sent"],
            "email_last_error": state["email_last_error"], "email_last_kind": state["email_last_kind"],
            "syslog_error": r.error if r else None,
        },
    }


@app.post("/api/refresh")
async def refresh(force: bool = False):
    """Fetch fresh router logs, then the page reloads everything.
    The 5-minute auto refresh shares the pull timer with the background loop (at most one pull a minute),
    so several open browsers don't hammer the router. force=true (the Refresh button) always pulls now;
    if a pull is already running it waits for that one instead of starting another."""
    pulled = None
    if force and state["pull_running"]:
        for _ in range(60):
            await asyncio.sleep(0.5)
            if not state["pull_running"]:
                break
        if pull_configured():
            pulled = {"ok": state["last_pull_error"] is None, "added": state["last_pull_added"],
                      "error": state["last_pull_error"]}
    elif pull_configured() and not state["pull_running"] and (force or time.monotonic() - state["pull_started"] >= 60):
        try:
            pulled = await do_pull()
        except HTTPException as e:
            pulled = {"ok": False, "error": e.detail}
    state["last_refresh"] = datetime.now().isoformat(timespec="seconds")
    return {"ok": True, "pulled": pulled, "last_refresh": state["last_refresh"]}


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


CLEANUP_AGES = (30, 90)


@app.get("/api/storage")
def storage():
    return db.storage(CLEANUP_AGES)


@app.post("/api/cleanup")
async def cleanup(request: Request):
    """Settings → Clean up stored data. {"scope": "all"} deletes everything; {"scope": 30 or 90} deletes
    log lines older than that many days, devices last seen before then, and old alert history."""
    scope = str((await request.json()).get("scope", ""))
    if scope == "all":
        before = db.storage(())
        db.clear()
        deleted = {"lines": before["lines"], "devices": before["devices"]}
    elif scope.isdigit() and int(scope) in CLEANUP_AGES:
        deleted = db.delete_older_than(int(scope))
    else:
        raise HTTPException(400, "scope must be 'all', 30 or 90")
    log.info("cleanup %s: deleted %s", scope, deleted)
    return {"ok": True, "scope": scope, "deleted": deleted, "storage": db.storage(CLEANUP_AGES)}


_INDEX = render_index((STATIC / "index.html").read_text(encoding="utf-8"))


@app.get("/", response_class=HTMLResponse)
def index():
    return _INDEX


app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.exception_handler(HTTPException)
async def http_exc(_req, exc: HTTPException):
    return JSONResponse({"error": exc.detail}, status_code=exc.status_code)
