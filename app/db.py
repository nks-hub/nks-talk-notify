"""SQLite-backed device registry.

One row per Nextcloud `deviceIdentifier` (a base64 SHA-512 digest, see
crypto.py). `user_public_key` is pinned on first registration and never
overwritten by a later registration with a different key: that is what stops
a third party from re-registering someone else's already-known
deviceIdentifier and hijacking delivery of their notifications. A device is
free to update its `push_token` (app reinstall, APNs token rotation) as long
as it keeps proving ownership of the original private key.

All request threads share one connection, so one lock serializes every use of
it. Reads need it as much as writes: two threads executing the same statement
on a shared connection reset each other's cursor, which surfaces as
sqlite3.InterfaceError or as the wrong row.
"""
from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional


class PublicKeyMismatch(ValueError):
    """Raised when a registration reuses a deviceIdentifier with a different key."""


@dataclass(frozen=True)
class Device:
    device_identifier: str
    user_public_key: str
    push_token: str
    push_token_hash: str
    push_provider: Optional[str]
    push_environment: Optional[str]
    voip_token: Optional[str]
    created_at: str
    updated_at: str


SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    device_identifier TEXT PRIMARY KEY,
    user_public_key   TEXT NOT NULL,
    push_token        TEXT NOT NULL,
    push_token_hash   TEXT NOT NULL,
    push_provider     TEXT,
    push_environment  TEXT,
    voip_token        TEXT,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_devices_push_token_hash ON devices(push_token_hash);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _restrict_to_owner(db_path: str) -> None:
    """S8: push tokens are sensitive, so the database is owner-only.

    Runs before SQLite opens the file, because SQLite gives a new -wal/-shm
    the mode the database has at that moment. Ones left behind by a killed
    process keep their old mode and are fixed up here.
    """
    try:
        os.close(os.open(db_path, os.O_CREAT | os.O_RDWR, 0o600))
        for path in (db_path, f"{db_path}-wal", f"{db_path}-shm"):
            if os.path.exists(path):
                os.chmod(path, 0o600)
    except OSError:
        pass  # e.g. a filesystem without permissions; opening it decides


class DeviceStore:
    def __init__(self, db_path: str):
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        _restrict_to_owner(db_path)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.executescript(SCHEMA)
        columns = {
            row[1] for row in self._conn.execute("PRAGMA table_info(devices)")
        }
        if "push_environment" not in columns:
            self._conn.execute(
                "ALTER TABLE devices ADD COLUMN push_environment TEXT"
            )
        if "push_provider" not in columns:
            self._conn.execute("ALTER TABLE devices ADD COLUMN push_provider TEXT")
        if "voip_token" not in columns:
            self._conn.execute("ALTER TABLE devices ADD COLUMN voip_token TEXT")
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Cursor]:
        with self._lock:
            cur = self._conn.cursor()
            try:
                yield cur
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def get(self, device_identifier: str) -> Optional[Device]:
        with self._lock:
            row = self._conn.execute(
                "SELECT device_identifier, user_public_key, push_token, push_token_hash,"
                " push_provider, push_environment, voip_token, created_at, updated_at"
                " FROM devices WHERE device_identifier = ?",
                (device_identifier,),
            ).fetchone()
        return Device(*row) if row else None

    def register(
        self,
        *,
        device_identifier: str,
        user_public_key: str,
        push_token: str,
        push_token_hash: str,
        push_provider: Optional[str] = None,
        push_environment: Optional[str] = None,
        voip_token: Optional[str] = None,
    ) -> Device:
        """Insert a new device, or refresh push_token for an existing one.

        Raises PublicKeyMismatch if device_identifier already exists under a
        different user_public_key.

        The key check used to be a separate SELECT before this INSERT --
        racy, because two concurrent first-registrations under different
        keys could both pass the check before either had written anything
        (reproduced live). The `WHERE` on the UPSERT makes the check and the
        write one atomic statement: if the existing row's key doesn't match,
        the conflict resolution is a no-op (SQLite UPSERT semantics) and
        `rowcount` comes back 0 -- the only way this exact statement can
        affect zero rows, since a brand-new device_identifier always inserts
        directly and a matching-key conflict always updates `updated_at`.
        """
        now = _now()
        with self._write() as cur:
            cur.execute(
                """
                INSERT INTO devices (
                    device_identifier, user_public_key, push_token,
                    push_token_hash, push_provider, push_environment,
                    voip_token, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(device_identifier) DO UPDATE SET
                    push_token = excluded.push_token,
                    push_token_hash = excluded.push_token_hash,
                    push_provider = excluded.push_provider,
                    push_environment = excluded.push_environment,
                    voip_token = excluded.voip_token,
                    updated_at = excluded.updated_at
                WHERE devices.user_public_key = excluded.user_public_key
                """,
                (
                    device_identifier,
                    user_public_key,
                    push_token,
                    push_token_hash,
                    push_provider,
                    push_environment,
                    voip_token,
                    now,
                    now,
                ),
            )
            if cur.rowcount == 0:
                raise PublicKeyMismatch(device_identifier)
        return self.get(device_identifier)  # type: ignore[return-value]

    def clear_voip_token(self, device_identifier: str, voip_token: str) -> None:
        """Forget only the PushKit registration.

        APNs refusing a VoIP token says nothing about the ordinary one, so the
        device keeps its row and its alert delivery; the next registration
        brings a fresh PushKit token with it. `voip_token` is the refused one:
        a token registered while the push was in flight is left alone.
        """
        with self._write() as cur:
            cur.execute(
                "UPDATE devices SET voip_token = NULL, updated_at = ?"
                " WHERE device_identifier = ? AND voip_token = ?",
                (_now(), device_identifier, voip_token),
            )

    def delete(self, device_identifier: str, push_token: Optional[str] = None) -> bool:
        """Delete a device; with `push_token`, only while it still has that token."""
        with self._write() as cur:
            cur.execute(
                "DELETE FROM devices WHERE device_identifier = ? AND push_token = COALESCE(?, push_token)",
                (device_identifier, push_token),
            )
            return cur.rowcount > 0

    def count(self) -> int:
        with self._lock:
            (n,) = self._conn.execute("SELECT COUNT(*) FROM devices").fetchone()
        return int(n)
