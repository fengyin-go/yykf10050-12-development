"""受控报告包的持久化仓库。

复用主库文件 ``WORKBENCH_DB``（默认 ``backend/runtime/workbench.sqlite3``），
但使用独立的 ``controlled_state`` / ``controlled_events`` 表，与 18 个通用
业务模块的 ``modules`` 表互不干扰。每个操作使用短连接，进程内用一把
可重入锁把“检查-修改-落库”临界区串行化，支撑领取与回收的确定性竞态。
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any


def now_iso() -> str:
    return datetime.now().isoformat(timespec="milliseconds")


class ControlledRepository:
    def __init__(self, path: str | os.PathLike[str] | None = None) -> None:
        self.path = str(
            path or os.environ.get("WORKBENCH_DB") or "runtime/workbench.sqlite3"
        )
        parent = Path(self.path).parent
        parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        with self.connect() as db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS controlled_state (
                    collection TEXT NOT NULL,
                    id         TEXT NOT NULL,
                    data       TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (collection, id)
                )
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS controlled_events (
                    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
                    at          TEXT NOT NULL,
                    aggregate   TEXT NOT NULL,
                    step        TEXT NOT NULL,
                    type        TEXT NOT NULL,
                    data        TEXT NOT NULL
                )
                """
            )

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=15)
        conn.execute("PRAGMA busy_timeout=15000")
        return conn

    @property
    def lock(self) -> threading.RLock:
        return self._lock

    # ---- 状态集合 -------------------------------------------------------

    def put(self, collection: str, item_id: str, data: dict[str, Any]) -> None:
        payload = json.dumps(data, ensure_ascii=False, default=str)
        with self._lock, self.connect() as db:
            db.execute(
                "INSERT INTO controlled_state(collection, id, data, updated_at) "
                "VALUES (?, ?, ?, ?) ON CONFLICT(collection, id) DO UPDATE SET "
                "data=excluded.data, updated_at=excluded.updated_at",
                (collection, str(item_id), payload, now_iso()),
            )

    def get(self, collection: str, item_id: str) -> dict[str, Any] | None:
        with self._lock, self.connect() as db:
            row = db.execute(
                "SELECT data FROM controlled_state WHERE collection=? AND id=?",
                (collection, str(item_id)),
            ).fetchone()
        return json.loads(row[0]) if row else None

    def list(self, collection: str) -> list[dict[str, Any]]:
        with self._lock, self.connect() as db:
            rows = db.execute(
                "SELECT data FROM controlled_state WHERE collection=? ORDER BY rowid",
                (collection,),
            ).fetchall()
        return [json.loads(row[0]) for row in rows]

    def delete_collection(self, collection: str) -> None:
        with self._lock, self.connect() as db:
            db.execute("DELETE FROM controlled_state WHERE collection=?", (collection,))

    def reset(self) -> None:
        with self._lock, self.connect() as db:
            db.execute("DELETE FROM controlled_state")
            db.execute("DELETE FROM controlled_events")
            sqlite_sequence = db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='sqlite_sequence'"
            ).fetchone()
            if sqlite_sequence:
                db.execute("DELETE FROM sqlite_sequence WHERE name='controlled_events'")

    # ---- 事件台账（签发证据） ------------------------------------------

    def event(
        self,
        aggregate: str,
        event_type: str,
        *,
        step: str = "",
        data: dict[str, Any] | None = None,
        at: str | None = None,
    ) -> int:
        payload = json.dumps(data or {}, ensure_ascii=False, default=str)
        with self._lock, self.connect() as db:
            cursor = db.execute(
                "INSERT INTO controlled_events(at, aggregate, step, type, data) "
                "VALUES (?, ?, ?, ?, ?)",
                (at or now_iso(), str(aggregate), step or "", event_type, payload),
            )
            return int(cursor.lastrowid)

    def events(self, aggregate: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
        with self._lock, self.connect() as db:
            if aggregate is None:
                rows = db.execute(
                    "SELECT seq, at, aggregate, step, type, data FROM controlled_events "
                    "ORDER BY seq DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT seq, at, aggregate, step, type, data FROM controlled_events "
                    "WHERE aggregate=? ORDER BY seq ASC LIMIT ?",
                    (str(aggregate), limit),
                ).fetchall()
        result = []
        for seq, at, agg, step, event_type, data in rows:
            result.append(
                {
                    "seq": seq,
                    "at": at,
                    "aggregate": agg,
                    "step": step,
                    "type": event_type,
                    "data": json.loads(data),
                }
            )
        if aggregate is None:
            result.reverse()
        return result
