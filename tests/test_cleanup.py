"""Settings → Clean up stored data: delete everything, or only what's older than 30 / 90 days."""
import asyncio
import os
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())

from app import main  # noqa: E402
from app.db import DB  # noqa: E402
from app.parser import LogLine  # noqa: E402


class _Req:
    def __init__(self, body):
        self._body = body

    async def json(self):
        return self._body


def _seed(db: DB):
    now = datetime.now()
    lines = [LogLine(ts=now - timedelta(days=d), program="kernel", message=f"line {d}", raw="", digest=f"d{d}")
             for d in (1, 10, 45, 100, 200)]
    db.insert_lines(lines, "test")
    for mac, d in (("aa", 1), ("bb", 45), ("cc", 120)):
        db.upsert_device(now - timedelta(days=d), mac, "192.168.50.2", "")
    db.mark_notified("old", "high")
    db._conn.execute("UPDATE notified SET at=?", ((now - timedelta(days=100)).isoformat(),))
    db._conn.commit()


@pytest.fixture
def db(monkeypatch, tmp_path):
    d = DB(tmp_path / "t.db")
    _seed(d)
    monkeypatch.setattr(main, "db", d)
    return d


def _cleanup(scope):
    return asyncio.run(main.cleanup(_Req({"scope": scope})))


def test_storage_counts_by_age(db):
    s = main.storage()
    assert s["lines"] == 5 and s["devices"] == 3
    assert s["older_than"]["30"] == {"lines": 3, "devices": 2}
    assert s["older_than"]["90"] == {"lines": 2, "devices": 1}


def test_delete_older_than_90_days(db):
    r = _cleanup(90)
    assert r["deleted"] == {"lines": 2, "devices": 1}
    assert r["storage"]["lines"] == 3 and r["storage"]["older_than"]["90"]["lines"] == 0
    assert db.notify_state("old") is None


def test_delete_older_than_30_days(db):
    r = _cleanup("30")
    assert r["deleted"] == {"lines": 3, "devices": 2}
    assert [x["message"] for x in db.search(datetime(2000, 1, 1))] == ["line 1", "line 10"]
    assert [d["mac"] for d in db.devices()] == ["aa"]


def test_delete_all(db):
    r = _cleanup("all")
    assert r["deleted"] == {"lines": 5, "devices": 3}
    assert r["storage"]["lines"] == 0 and r["storage"]["devices"] == 0


@pytest.mark.parametrize("scope", ["", "7", "everything", None])
def test_rejects_unknown_scope(db, scope):
    with pytest.raises(main.HTTPException):
        _cleanup(scope)
    assert main.storage()["lines"] == 5
