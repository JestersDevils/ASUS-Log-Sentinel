"""SQLite storage for log lines, devices and notification state."""
from __future__ import annotations

import sqlite3
import threading
from datetime import datetime, timedelta
from pathlib import Path

from .parser import LogLine

_SCHEMA = """
CREATE TABLE IF NOT EXISTS lines (
    id INTEGER PRIMARY KEY,
    digest TEXT UNIQUE NOT NULL,
    ts TEXT NOT NULL,
    program TEXT,
    message TEXT NOT NULL,
    source TEXT,
    received_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_lines_ts ON lines(ts);
CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    ip TEXT,
    hostname TEXT
);
CREATE TABLE IF NOT EXISTS notified (
    finding_id TEXT PRIMARY KEY,
    severity TEXT,
    at TEXT
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
"""


class DB:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_SCHEMA)
        self._lock = threading.Lock()
        if not self.meta("installed_at"):
            self.set_meta("installed_at", datetime.now().isoformat(timespec="seconds"))

    # ---- meta ----
    def meta(self, k: str) -> str | None:
        r = self._conn.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return r[0] if r else None

    def set_meta(self, k: str, v: str):
        with self._lock, self._conn:
            self._conn.execute("INSERT OR REPLACE INTO meta(k,v) VALUES(?,?)", (k, v))

    # ---- lines ----
    def insert_lines(self, lines: list[LogLine], source: str) -> int:
        now = datetime.now().isoformat(timespec="seconds")
        rows = [(l.digest, l.ts.isoformat(timespec="seconds"), l.program, l.message, source, now) for l in lines]
        with self._lock, self._conn:
            before = self._conn.total_changes
            self._conn.executemany(
                "INSERT OR IGNORE INTO lines(digest,ts,program,message,source,received_at) VALUES(?,?,?,?,?,?)", rows)
            added = self._conn.total_changes - before
        if added:
            self.set_meta("last_ingest", now)
        return added

    def rows_since(self, since: datetime):
        cur = self._conn.execute(
            "SELECT ts, program, message FROM lines WHERE ts >= ? ORDER BY ts, id", (since.isoformat(),))
        for ts, prog, msg in cur:
            yield datetime.fromisoformat(ts), prog or "", msg

    def search(self, since: datetime, q: str = "", limit: int = 500):
        sql = "SELECT ts, program, message, source FROM lines WHERE ts >= ?"
        args: list = [since.isoformat()]
        if q:
            sql += " AND message LIKE ?"
            args.append(f"%{q}%")
        sql += " ORDER BY ts DESC, id DESC LIMIT ?"
        args.append(limit)
        return [dict(ts=t, program=p, message=m, source=s) for t, p, m, s in self._conn.execute(sql, args)]

    def stats(self):
        n, first, last = self._conn.execute("SELECT COUNT(*), MIN(ts), MAX(ts) FROM lines").fetchone()
        by_source = dict(self._conn.execute("SELECT source, COUNT(*) FROM lines GROUP BY source").fetchall())
        return dict(lines=n, first=first, last=last, by_source=by_source, last_ingest=self.meta("last_ingest"),
                    installed_at=self.meta("installed_at"))

    def prune(self, keep_days: int):
        cutoff = (datetime.now() - timedelta(days=keep_days)).isoformat()
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM lines WHERE ts < ?", (cutoff,))

    def clear(self):
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM lines")
            self._conn.execute("DELETE FROM devices")
            self._conn.execute("DELETE FROM notified")
        self.compact()

    def storage(self, ages=(30, 90)) -> dict:
        """How much is stored, and how much of it is older than each age (in days)."""
        n, first = self._conn.execute("SELECT COUNT(*), MIN(ts) FROM lines").fetchone()
        devices = self._conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
        older = {}
        for days in ages:
            cutoff = (datetime.now() - timedelta(days=days)).isoformat()
            older[str(days)] = dict(
                lines=self._conn.execute("SELECT COUNT(*) FROM lines WHERE ts < ?", (cutoff,)).fetchone()[0],
                devices=self._conn.execute("SELECT COUNT(*) FROM devices WHERE last_seen < ?", (cutoff,)).fetchone()[0])
        return dict(lines=n, devices=devices, oldest=first, older_than=older)

    def delete_older_than(self, days: int) -> dict:
        """Delete log lines, devices not seen since, and alert history from before `days` days ago."""
        cutoff = (datetime.now() - timedelta(days=days)).isoformat()
        with self._lock, self._conn:
            lines = self._conn.execute("DELETE FROM lines WHERE ts < ?", (cutoff,)).rowcount
            devices = self._conn.execute("DELETE FROM devices WHERE last_seen < ?", (cutoff,)).rowcount
            self._conn.execute("DELETE FROM notified WHERE at < ?", (cutoff,))
        self.compact()
        return dict(lines=lines, devices=devices)

    def compact(self):
        """Give freed space back to the disk (SQLite keeps it in the file otherwise)."""
        with self._lock:
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            self._conn.execute("VACUUM")

    # ---- devices ----
    def upsert_device(self, ts: datetime, mac: str, ip: str, hostname: str) -> bool:
        """Returns True if this MAC was never seen before."""
        t = ts.isoformat(timespec="seconds")
        with self._lock, self._conn:
            r = self._conn.execute("SELECT first_seen, last_seen FROM devices WHERE mac=?", (mac,)).fetchone()
            if r is None:
                self._conn.execute("INSERT INTO devices VALUES(?,?,?,?,?)", (mac, t, t, ip, hostname))
                return True
            first, last = r
            self._conn.execute(
                "UPDATE devices SET first_seen=MIN(first_seen,?), last_seen=MAX(last_seen,?),"
                " ip=CASE WHEN ?>=last_seen THEN ? ELSE ip END,"
                " hostname=CASE WHEN ?<>'' AND ?>=last_seen THEN ? ELSE hostname END WHERE mac=?",
                (t, t, t, ip, hostname, t, hostname, mac))
            return False

    def devices(self):
        cur = self._conn.execute("SELECT mac, first_seen, last_seen, ip, hostname FROM devices ORDER BY last_seen DESC")
        return [dict(mac=a, first_seen=b, last_seen=c, ip=d, hostname=e) for a, b, c, d, e in cur]

    # ---- notifications ----
    def should_notify(self, fid: str, severity: str) -> bool:
        r = self._conn.execute("SELECT severity FROM notified WHERE finding_id=?", (fid,)).fetchone()
        return r is None or r[0] != severity

    def notify_state(self, fid: str):
        """(severity, notified_at) of the last notification for this finding, or None."""
        r = self._conn.execute("SELECT severity, at FROM notified WHERE finding_id=?", (fid,)).fetchone()
        return (r[0], datetime.fromisoformat(r[1])) if r else None

    def mark_notified(self, fid: str, severity: str):
        with self._lock, self._conn:
            self._conn.execute("INSERT OR REPLACE INTO notified VALUES(?,?,?)",
                               (fid, severity, datetime.now().isoformat(timespec="seconds")))
