"""Tiny SQLite result cache (emails are stored only as hashed keys)."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from pathlib import Path

from .models import CheckResult


def default_cache_path() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return Path(base) / "passenger" / "cache.sqlite3"


class Cache:
    """Best-effort cache; every failure degrades to a cache miss."""

    def __init__(self, path: str | os.PathLike[str] | None = None) -> None:
        self.path = str(path) if path is not None else str(default_cache_path())
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        try:
            if self.path != ":memory:":
                Path(self.path).expanduser().parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(self.path, timeout=2.0, check_same_thread=False)
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS results ("
                "key TEXT PRIMARY KEY, created_at REAL NOT NULL, payload TEXT NOT NULL)"
            )
            self._conn.commit()
        except Exception:
            self._conn = None

    @property
    def enabled(self) -> bool:
        return self._conn is not None

    @staticmethod
    def make_key(email: str, site: str, source: str, mode: str) -> str:
        raw = f"{email.strip().lower()}|{site}|{source}|{mode}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def get(self, key: str, ttl: float) -> CheckResult | None:
        if self._conn is None:
            return None
        try:
            with self._lock:
                row = self._conn.execute(
                    "SELECT created_at, payload FROM results WHERE key = ?", (key,)
                ).fetchone()
            if row is None:
                return None
            created_at, payload = row
            if ttl >= 0 and (time.time() - created_at) > ttl:
                return None
            result = CheckResult.from_dict(json.loads(payload))
            result.cached = True
            return result
        except Exception:
            return None

    def set(self, key: str, result: CheckResult) -> None:
        if self._conn is None or result.status.value == "error":
            return
        try:
            payload = json.dumps(result.to_dict(), ensure_ascii=False)
            with self._lock:
                self._conn.execute(
                    "INSERT OR REPLACE INTO results (key, created_at, payload) VALUES (?, ?, ?)",
                    (key, time.time(), payload),
                )
                self._conn.commit()
        except Exception:
            pass

    def clear(self) -> None:
        if self._conn is None:
            return
        try:
            with self._lock:
                self._conn.execute("DELETE FROM results")
                self._conn.commit()
        except Exception:
            pass

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            finally:
                self._conn = None

    def __enter__(self) -> "Cache":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
