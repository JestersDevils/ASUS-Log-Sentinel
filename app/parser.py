"""Parse ASUSWRT / Asuswrt-Merlin syslog lines.

ASUS routers run BusyBox syslogd, so lines look like:
    Dec 13 10:22:01 dropbear[1234]: Bad password attempt for 'admin' from 1.2.3.4:5555
Lines forwarded to a remote syslog server may carry a <PRI> prefix and
sometimes a hostname. The year is never present.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta

_PRI = re.compile(r"^<\d{1,3}>")
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
# BusyBox timestamp, e.g. "Dec  3 07:01:02"
_TS = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<rest>.*)$")
# RFC5424-ish / ISO timestamp, e.g. "2026-12-13T10:22:01+00:00 host prog: msg"
_ISO = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+(?P<rest>.*)$")
# Program token: "dropbear[123]:" / "kernel:" / "ovpn-server1[1]:"
_PROG = re.compile(r"^(?P<prog>[A-Za-z0-9_.()/-]+?)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$")
_HOST_PROG = re.compile(r"^(?P<host>[A-Za-z0-9_.-]+)\s+(?P<prog>[A-Za-z0-9_.()/-]+?)(?:\[(?P<pid>\d+)\])?:\s(?P<msg>.*)$")
# Tokens that look like a hostname but are really the start of a message
_NOT_HOSTS = {"WAN", "kernel", "syslogd", "klogd", "ntp", "dhcp", "lan", "wan"}

_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


@dataclass
class LogLine:
    ts: datetime
    program: str
    message: str   # text after the timestamp (incl. program) – what rules match against
    raw: str
    digest: str = ""


def _parse_bsd_ts(text: str, now: datetime) -> datetime | None:
    try:
        mon, day, clock = text.split()
        h, m, s = (int(x) for x in clock.split(":"))
        dt = datetime(now.year, _MONTHS[mon], int(day), h, m, s)
    except (ValueError, KeyError):
        return None
    # No year in BusyBox logs: a date "in the future" belongs to last year.
    if dt > now + timedelta(days=2):
        dt = dt.replace(year=now.year - 1)
    return dt


def parse_line(raw: str, now: datetime | None = None) -> LogLine | None:
    now = now or datetime.now()
    line = _ANSI.sub("", raw).strip("\r\n\x00 ")
    line = _PRI.sub("", line).strip()
    if not line:
        return None

    ts: datetime | None = None
    rest = line
    m = _TS.match(line)
    if m:
        ts = _parse_bsd_ts(m["ts"], now)
        rest = m["rest"]
    else:
        m = _ISO.match(line)
        if m:
            try:
                ts = datetime.fromisoformat(m["ts"].replace(" ", "T"))
                rest = m["rest"]
            except ValueError:
                ts = None
    if ts is None:
        ts = now

    program = ""
    pm = _PROG.match(rest)
    hm = _HOST_PROG.match(rest)
    if pm and " " not in pm["prog"]:
        program = pm["prog"]
    elif hm and hm["host"] not in _NOT_HOSTS:
        # "RT-AX88U-1234 dropbear[1]: msg" – drop the hostname so rules see the same text
        program = hm["prog"]
        rest = rest[len(hm["host"]):].lstrip()
    else:
        program = rest.split(" ", 1)[0].rstrip(":")
    return LogLine(ts=ts, program=program[:64], message=rest, raw=line)


def parse_text(text: str, now: datetime | None = None) -> list[LogLine]:
    """Parse a whole log dump. Continuation lines (no timestamp) are folded
    into the previous record. Identical lines get an occurrence index so a
    log that is re-read on every poll de-duplicates cleanly."""
    now = now or datetime.now()
    out: list[LogLine] = []
    seen: dict[str, int] = {}
    for raw in text.splitlines():
        stripped = _PRI.sub("", _ANSI.sub("", raw)).strip()
        if not stripped:
            continue
        if out and not (_TS.match(stripped) or _ISO.match(stripped)):
            out[-1].message += " " + stripped
            out[-1].raw += "\n" + stripped
            continue
        ll = parse_line(raw, now)
        if ll:
            out.append(ll)
    for ll in out:
        base = f"{ll.ts:%m%d%H%M%S}|{ll.message}"
        n = seen.get(base, 0)
        seen[base] = n + 1
        ll.digest = hashlib.sha1(f"{base}|{n}".encode()).hexdigest()
    return out


def strip_asus_envelope(text: str) -> str:
    """appGet.cgi replies with broken JSON: {"nvram_dump-syslog.log":<raw text>}."""
    key = '"nvram_dump-syslog.log":'
    i = text.find(key)
    if i != -1:
        text = text[i + len(key):].rstrip()
        if text.endswith("}"):
            text = text[:-1]
    return text
