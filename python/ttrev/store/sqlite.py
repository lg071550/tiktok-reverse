"""AES-256-GCM encrypted SQLite store for accounts, cookies, and idempotent jobs."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from collections.abc import Collection, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..exceptions import (
    ConfigurationError,
    ExpiredRecordError,
    MissingRecordError,
    StateConflictError,
)
from ..types import AccountState


def _load_aesgcm() -> Any:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ModuleNotFoundError as exc:
        raise ConfigurationError(
            "cryptography is required for StateStore; install with `pip install 'ttrev[store]'`"
        ) from exc
    return AESGCM


@dataclass(frozen=True)
class StoredItem:
    id: str
    kind: str
    status: str
    payload: dict[str, Any]
    created_at: int
    updated_at: int
    expires_at: int | None


class StateStore:
    """Encrypted SQLite store using AES-256-GCM with AAD `(id, kind)`, idempotency, and TTLs."""

    def __init__(self, path: Path | str, key: bytes) -> None:
        if not isinstance(key, bytes):
            raise TypeError("store key must be bytes")
        if len(key) != 32:
            raise ValueError("store key must be exactly 32 bytes")
        aes_cls = _load_aesgcm()
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._cipher = aes_cls(key)
        self._lock = threading.Lock()
        self._closed = False

        with self._conn() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS items (
                    id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    status TEXT NOT NULL,
                    ciphertext BLOB NOT NULL,
                    nonce BLOB NOT NULL,
                    idempotency_key TEXT,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    expires_at INTEGER
                );
                CREATE UNIQUE INDEX IF NOT EXISTS items_kind_idem
                    ON items (kind, idempotency_key)
                    WHERE idempotency_key IS NOT NULL;
                """
            )

    @property
    def path(self) -> Path:
        return self._path

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            if self._closed:
                raise RuntimeError("store is closed")
        conn = sqlite3.connect(self._path, timeout=30)
        conn.execute("PRAGMA busy_timeout=30000")
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    @staticmethod
    def _now() -> int:
        return int(time.time())

    @staticmethod
    def _aad(item_id: str, kind: str) -> bytes:
        return json.dumps([item_id, kind], separators=(",", ":")).encode("utf-8")

    def _seal(self, item_id: str, kind: str, payload: dict[str, Any]) -> tuple[bytes, bytes]:
        pt = json.dumps(payload, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        nonce = os.urandom(12)
        ct = self._cipher.encrypt(nonce, pt, self._aad(item_id, kind))
        return bytes(ct), nonce

    def _open_row(self, row: sqlite3.Row) -> StoredItem:
        pt = self._cipher.decrypt(
            bytes(row["nonce"]),
            bytes(row["ciphertext"]),
            self._aad(row["id"], row["kind"]),
        )
        return StoredItem(
            id=row["id"],
            kind=row["kind"],
            status=row["status"],
            payload=json.loads(pt.decode("utf-8")),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            expires_at=row["expires_at"],
        )

    @staticmethod
    def _expire_if_past(conn: sqlite3.Connection, row: sqlite3.Row, now: int) -> bool:
        exp = row["expires_at"]
        if exp is None or exp > now:
            return False
        if row["status"] != "expired":
            conn.execute(
                "UPDATE items SET status = 'expired', updated_at = ? WHERE id = ?",
                (now, row["id"]),
            )
        return True

    def create(
        self,
        kind: str,
        payload: dict[str, Any],
        *,
        item_id: str | None = None,
        status: str = "pending",
        idempotency_key: str | None = None,
        ttl_seconds: int | None = None,
    ) -> StoredItem:
        if ttl_seconds is not None and ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        with self._conn() as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            if idempotency_key is not None:
                prev = conn.execute(
                    "SELECT * FROM items WHERE kind = ? AND idempotency_key = ?",
                    (kind, idempotency_key),
                ).fetchone()
                if prev is not None:
                    return self._open_row(prev)

            rid = item_id or str(uuid.uuid4())
            now = self._now()
            exp = now + ttl_seconds if ttl_seconds is not None else None
            ct, nonce = self._seal(rid, kind, payload)
            conn.execute(
                """
                INSERT INTO items (
                    id, kind, status, ciphertext, nonce, idempotency_key,
                    created_at, updated_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (rid, kind, status, ct, nonce, idempotency_key, now, now, exp),
            )
            row = conn.execute("SELECT * FROM items WHERE id = ?", (rid,)).fetchone()
        return self._open_row(row)

    def get(self, item_id: str, *, kind: str | None = None) -> StoredItem:
        expired = False
        with self._conn() as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
            if row is None or (kind is not None and row["kind"] != kind):
                raise MissingRecordError(item_id)
            expired = self._expire_if_past(conn, row, self._now())
        if expired:
            raise ExpiredRecordError(item_id)
        return self._open_row(row)

    def update(
        self,
        item_id: str,
        status: str,
        payload: dict[str, Any],
        *,
        expected_statuses: Collection[str] | None = None,
        extend_expiry: int | None = None,
    ) -> StoredItem:
        if extend_expiry is not None and extend_expiry <= 0:
            raise ValueError("extend_expiry must be positive")
        expired = False
        with self._conn() as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
            if row is None:
                raise MissingRecordError(item_id)
            now = self._now()
            expired = self._expire_if_past(conn, row, now)
            if not expired:
                if expected_statuses is not None and row["status"] not in expected_statuses:
                    raise StateConflictError(item_id)
                ct, nonce = self._seal(item_id, row["kind"], payload)
                exp = row["expires_at"]
                if extend_expiry is not None and exp is not None:
                    exp += extend_expiry
                conn.execute(
                    """
                    UPDATE items
                    SET status = ?, ciphertext = ?, nonce = ?, updated_at = ?, expires_at = ?
                    WHERE id = ?
                    """,
                    (status, ct, nonce, now, exp, item_id),
                )
                row = conn.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
        if expired:
            raise ExpiredRecordError(item_id)
        return self._open_row(row)

    def cancel(self, item_id: str) -> StoredItem:
        rec = self.get(item_id)
        return self.update(item_id, "cancelled", rec.payload)

    def delete(self, item_id: str) -> None:
        with self._conn() as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute("DELETE FROM items WHERE id = ?", (item_id,))
            if cur.rowcount == 0:
                raise MissingRecordError(item_id)

    def list_by_kind(self, kind: str) -> list[StoredItem]:
        now = self._now()
        out: list[StoredItem] = []
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM items WHERE kind = ? ORDER BY created_at DESC", (kind,)
            ).fetchall()
            for row in rows:
                if row["expires_at"] is not None and row["expires_at"] <= now:
                    continue
                out.append(self._open_row(row))
        return out

    def save_account(self, account: AccountState) -> StoredItem:
        payload = account.model_dump(mode="json")
        now = self._now()
        ct, nonce = self._seal(account.account_id, "account", payload)
        with self._conn() as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO items (
                    id, kind, status, ciphertext, nonce, idempotency_key,
                    created_at, updated_at, expires_at
                ) VALUES (?, 'account', ?, ?, ?, NULL, ?, ?, NULL)
                ON CONFLICT(id) DO UPDATE SET
                    kind = 'account',
                    status = excluded.status,
                    ciphertext = excluded.ciphertext,
                    nonce = excluded.nonce,
                    updated_at = excluded.updated_at,
                    expires_at = NULL
                """,
                (account.account_id, account.status, ct, nonce, now, now),
            )
            row = conn.execute("SELECT * FROM items WHERE id = ?", (account.account_id,)).fetchone()
        return self._open_row(row)

    def load_account(self, account_id: str) -> AccountState:
        return AccountState.model_validate(self.get(account_id, kind="account").payload)

    def list_accounts(self) -> list[AccountState]:
        return [AccountState.model_validate(r.payload) for r in self.list_by_kind("account")]

    def close(self) -> None:
        with self._lock:
            self._closed = True

    def __enter__(self) -> StateStore:
        with self._lock:
            if self._closed:
                raise RuntimeError("store is closed")
        return self

    def __exit__(self, *_args: Any) -> None:
        self.close()
