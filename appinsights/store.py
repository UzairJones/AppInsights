"""What AppInsights remembers between runs, in one SQLite file in the user's profile.

Holds where apps connected and which kinds of details they sent. Never the details themselves, and never the
contents of a request.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS apps(key TEXT PRIMARY KEY, name TEXT, publisher TEXT, path TEXT, first_seen REAL, last_seen REAL);
CREATE TABLE IF NOT EXISTS places(app TEXT, address TEXT, port INTEGER, protocol TEXT, host TEXT, first_seen REAL,
  last_seen REAL, times INTEGER DEFAULT 0, sent INTEGER DEFAULT 0, received INTEGER DEFAULT 0,
  PRIMARY KEY(app, address, port, protocol));
CREATE INDEX IF NOT EXISTS places_seen ON places(last_seen);
CREATE TABLE IF NOT EXISTS findings(app TEXT, fact TEXT, label TEXT, grp TEXT, form TEXT, host TEXT, first_seen REAL,
  last_seen REAL, times INTEGER, PRIMARY KEY(app, fact, form, host));
CREATE TABLE IF NOT EXISTS signatures(path TEXT PRIMARY KEY, stamp TEXT, result TEXT);
CREATE TABLE IF NOT EXISTS settings(name TEXT PRIMARY KEY, value TEXT);
"""


def data_folder() -> Path:
    return Path(os.environ.get("APPINSIGHTS_DATA") or
                Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "AppInsights")


class Store:
    def __init__(self, path: Path | str):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._open = True
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.execute("PRAGMA secure_delete=ON")       # what is deleted is overwritten, not just marked as free
        self._db.executescript(SCHEMA)

    def close(self) -> None:
        """Whatever was still being read or checked can finish, but isn't saved any more."""
        with self._lock:
            self._open = False
            self._db.close()

    def _all(self, sql: str, values=()) -> list[dict]:
        with self._lock:
            return [dict(row) for row in self._db.execute(sql, values)] if self._open else []

    def _many(self, sql: str, rows: list[tuple]) -> None:
        with self._lock:
            if rows and self._open:
                self._db.execute("BEGIN")
                try:
                    self._db.executemany(sql, rows)
                    self._db.execute("COMMIT")
                except BaseException:
                    self._db.execute("ROLLBACK")
                    raise

    # ------------------------------------------------------------ apps and where they connect

    def save_apps(self, apps: list[tuple[str, str, str, str]]) -> None:
        now = time.time()
        self._many("INSERT INTO apps VALUES(?,?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET name=excluded.name, "
                   "publisher=excluded.publisher, path=excluded.path, last_seen=excluded.last_seen",
                   [(*app, now, now) for app in apps])

    def add_places(self, rows: list[tuple[str, str, int, str, str | None, int, int, int]]) -> None:
        """(app, address, port, protocol, host, times, sent, received), added to what is already there."""
        now = time.time()
        self._many("INSERT INTO places(app,address,port,protocol,host,first_seen,last_seen,times,sent,received) "
                   "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(app,address,port,protocol) DO UPDATE SET "
                   "host=COALESCE(excluded.host,host), last_seen=excluded.last_seen, times=times+excluded.times, "
                   "sent=sent+excluded.sent, received=received+excluded.received",
                   [(*row[:5], now, now, *row[5:]) for row in rows])

    def name_places(self, names: dict[tuple[str, str], str]) -> None:
        """(app, address) -> the name that app used for it."""
        self._many("UPDATE places SET host=? WHERE app=? AND address=?", [(host, *place) for place, host in names.items()])

    def name_addresses(self, names: dict[str, str]) -> None:
        self._many("UPDATE places SET host=? WHERE address=? AND host IS NULL", [(h, a) for a, h in names.items()])

    def places(self, app: str | None = None) -> list[dict]:
        if app is None:
            return self._all("SELECT * FROM places ORDER BY last_seen DESC")
        return self._all("SELECT * FROM places WHERE app=? ORDER BY last_seen DESC", (app,))

    def apps(self) -> list[dict]:
        return self._all("SELECT * FROM apps")

    # ------------------------------------------------------------ details found in requests

    def add_findings(self, app: str, host: str, findings: list[tuple[str, str, str, str]]) -> None:
        now = time.time()
        self._many("INSERT INTO findings VALUES(?,?,?,?,?,?,?,?,1) ON CONFLICT(app,fact,form,host) DO UPDATE SET "
                   "last_seen=excluded.last_seen, times=times+1",
                   [(app, fact, label, group, form, host, now, now) for fact, label, group, form in set(findings)])

    def findings(self, app: str | None = None) -> list[dict]:
        if app is None:
            return self._all("SELECT * FROM findings ORDER BY last_seen DESC")
        return self._all("SELECT * FROM findings WHERE app=? ORDER BY last_seen DESC", (app,))

    # ------------------------------------------------------------ signatures, settings, housekeeping

    def signature(self, path: str, stamp: str) -> dict | None:
        rows = self._all("SELECT result FROM signatures WHERE path=? AND stamp=?", (path, stamp))
        return json.loads(rows[0]["result"]) if rows else None

    def save_signature(self, path: str, stamp: str, result: dict) -> None:
        self._many("INSERT OR REPLACE INTO signatures VALUES(?,?,?)", [(path, stamp, json.dumps(result))])

    def setting(self, name: str, default=None):
        rows = self._all("SELECT value FROM settings WHERE name=?", (name,))
        return json.loads(rows[0]["value"]) if rows else default

    def set_setting(self, name: str, value) -> None:
        self._many("INSERT OR REPLACE INTO settings VALUES(?,?)", [(name, json.dumps(value))])

    def forget(self, older_than_days: float = 0) -> None:
        """Delete history. 0 deletes all of it."""
        limit = time.time() - older_than_days * 86400 if older_than_days else float("inf")
        for table in ("places", "findings", "apps"):
            self._many(f"DELETE FROM {table} WHERE last_seen < ?", [(limit,)])
        with self._lock:
            if not self._open:
                return
            if not older_than_days:
                self._db.execute("DELETE FROM signatures")       # these name the programs that were used
                self._db.execute("VACUUM")                       # versions before 1.0.2 only marked things as free
            self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()      # recent changes are also kept in a second file
