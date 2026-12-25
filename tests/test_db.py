from __future__ import annotations

import os
import stat
import threading

import pytest

from app.db import DeviceStore, PublicKeyMismatch


@pytest.fixture
def store(tmp_path):
    s = DeviceStore(str(tmp_path / "devices.db"))
    yield s
    s.close()


def test_register_new_device(store):
    device = store.register(
        device_identifier="id-1", user_public_key="pubkey-1", push_token="token-1", push_token_hash="hash-1"
    )
    assert device.device_identifier == "id-1"
    assert device.push_environment is None
    assert device.push_provider is None
    assert store.count() == 1


def test_register_same_identifier_updates_push_token(store):
    store.register(device_identifier="id-1", user_public_key="pubkey-1", push_token="old-token", push_token_hash="old-hash")
    updated = store.register(
        device_identifier="id-1",
        user_public_key="pubkey-1",
        push_token="new-token",
        push_token_hash="new-hash",
        push_provider="apns",
        push_environment="production",
    )
    assert updated.push_token == "new-token"
    assert updated.push_token_hash == "new-hash"
    assert updated.push_environment == "production"
    assert updated.push_provider == "apns"
    assert store.count() == 1  # still one row, not a duplicate


def test_register_same_identifier_different_key_is_rejected(store):
    store.register(device_identifier="id-1", user_public_key="pubkey-1", push_token="token-1", push_token_hash="hash-1")
    with pytest.raises(PublicKeyMismatch):
        store.register(device_identifier="id-1", user_public_key="pubkey-ATTACKER", push_token="token-x", push_token_hash="hash-x")
    # original registration must be untouched
    assert store.get("id-1").user_public_key == "pubkey-1"


def test_get_missing_device_returns_none(store):
    assert store.get("does-not-exist") is None


def test_delete_device(store):
    store.register(device_identifier="id-1", user_public_key="pubkey-1", push_token="token-1", push_token_hash="hash-1")
    assert store.delete("id-1") is True
    assert store.get("id-1") is None
    assert store.delete("id-1") is False  # idempotent, already gone


def test_concurrent_first_registrations_under_different_keys_never_corrupt(store):
    """Regression test for a real race: the key-mismatch check used to be a
    SELECT before the INSERT, outside the write lock. Two concurrent first
    registrations of the same (brand new) device_identifier under different
    keys could both pass the check, then one caller's key would land next
    to the *other* caller's push_token -- a stored row that belongs to
    neither registration. Fire N of these at once; exactly one may win, and
    whichever wins must be fully self-consistent (its own key AND its own
    token, never a mix)."""
    import threading

    n = 8
    results: list[tuple[int, bool]] = []
    results_lock = threading.Lock()
    barrier = threading.Barrier(n)

    def attempt(i: int) -> None:
        barrier.wait()  # maximize actual overlap, not just call ordering
        try:
            store.register(
                device_identifier="shared-id",
                user_public_key=f"pubkey-{i}",
                push_token=f"token-{i}",
                push_token_hash=f"hash-{i}",
            )
            ok = True
        except PublicKeyMismatch:
            ok = False
        with results_lock:
            results.append((i, ok))

    threads = [threading.Thread(target=attempt, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    winners = [i for i, ok in results if ok]
    assert len(winners) == 1, f"expected exactly one winner, got {winners}"
    (winner,) = winners

    stored = store.get("shared-id")
    assert stored.user_public_key == f"pubkey-{winner}"
    assert stored.push_token == f"token-{winner}"  # never another thread's token


def test_existing_database_is_migrated_without_changing_legacy_row(tmp_path):
    import sqlite3

    path = tmp_path / "old-devices.db"
    connection = sqlite3.connect(path)
    connection.executescript(
        """
        CREATE TABLE devices (
            device_identifier TEXT PRIMARY KEY,
            user_public_key TEXT NOT NULL,
            push_token TEXT NOT NULL,
            push_token_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        INSERT INTO devices VALUES (
            'legacy-id', 'legacy-key', 'legacy-token', 'legacy-hash',
            '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z'
        );
        """
    )
    connection.commit()
    connection.close()

    migrated = DeviceStore(str(path))
    try:
        device = migrated.get("legacy-id")
        assert device.device_identifier == "legacy-id"
        assert device.user_public_key == "legacy-key"
        assert device.push_token == "legacy-token"
        assert device.push_token_hash == "legacy-hash"
        assert device.push_provider is None
        assert device.push_environment is None
        assert device.created_at == "2026-01-01T00:00:00Z"
        assert device.updated_at == "2026-01-02T00:00:00Z"
    finally:
        migrated.close()


def test_delete_only_matches_the_expected_push_token(store):
    store.register(device_identifier="id-1", user_public_key="pubkey-1", push_token="new", push_token_hash="hash")
    assert store.delete("id-1", push_token="old") is False
    assert store.get("id-1") is not None
    assert store.delete("id-1", push_token="new") is True


def test_clear_voip_token_keeps_a_newer_one(store):
    store.register(
        device_identifier="id-1",
        user_public_key="pubkey-1",
        push_token="token",
        push_token_hash="hash",
        voip_token="new",
    )
    store.clear_voip_token("id-1", "old")
    assert store.get("id-1").voip_token == "new"
    store.clear_voip_token("id-1", "new")
    assert store.get("id-1").voip_token is None


def test_concurrent_reads_and_writes_share_the_connection(store):
    """Unlocked reads raised sqlite3.InterfaceError or returned another thread's row."""
    ids = [f"id-{i}" for i in range(8)]
    for device_id in ids:
        store.register(device_identifier=device_id, user_public_key="k", push_token=device_id, push_token_hash="h")
    errors = []
    start = threading.Barrier(len(ids))

    def work(device_id):
        start.wait()
        try:
            for i in range(1500):
                device = store.get(device_id)
                assert device is not None and device.device_identifier == device_id
                if i % 100 == 0:
                    store.count()
                    store.register(
                        device_identifier=device_id, user_public_key="k", push_token=device_id, push_token_hash="h"
                    )
        except Exception as exc:
            errors.append(repr(exc))

    threads = [threading.Thread(target=work, args=(device_id,)) for device_id in ids]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_database_and_wal_are_owner_only(tmp_path):
    path = tmp_path / "devices.db"
    previous_umask = os.umask(0o022)
    try:
        store = DeviceStore(str(path))
        store.register(device_identifier="id-1", user_public_key="k", push_token="t", push_token_hash="h")
        modes = {f.name: stat.S_IMODE(f.stat().st_mode) for f in tmp_path.iterdir()}
        store.close()
    finally:
        os.umask(previous_umask)
    assert modes == {"devices.db": 0o600, "devices.db-wal": 0o600, "devices.db-shm": 0o600}
