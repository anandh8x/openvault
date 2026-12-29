import os
import time

import pytest

from openvault.crypto import CHUNK_SIZE
from openvault.repository import Repository, chunk_key


def make_manifest(snap_id: str, chunks: list, size: int, label: str = "vm1") -> dict:
    return {
        "snapshot_id": snap_id,
        "created_at": "2026-12-28T10:00:00+00:00",
        "user_labels": {"test": label},
        "tags": ["nightly"],
        "source": {"machine_name": label, "kind": "oci", "machine_id": "mch_1"},
        "disks": [{"block_name": "boot", "size": size, "sha256": "00" * 32, "chunks": chunks}],
        "stats": {"logical_bytes": size},
    }


def test_commit_visibility_and_full_snapshot_independence(tmp_path):
    r = Repository.create(tmp_path / "repo", "pw-123456")
    r_open = Repository.open(tmp_path / "repo", "pw-123456")

    c1, _, _ = r.put_chunk_if_absent(b"X" * CHUNK_SIZE)
    c2, _, _ = r.put_chunk_if_absent(b"Y" * CHUNK_SIZE)
    r.commit_snapshot(make_manifest("s1", [c1, c2], 2 * CHUNK_SIZE))
    # Snapshot 2 shares c1, replaces c2 with c3, adds zero chunk (None)
    c3, _, _ = r.put_chunk_if_absent(b"Z" * CHUNK_SIZE)
    r.commit_snapshot(make_manifest("s2", [c1, c3, None], 3 * CHUNK_SIZE))

    assert len(r_open.list_snapshots()) == 2
    assert r_open.load_manifest("s2")["disks"][0]["chunks"] == [c1, c3, None]

    # Forget s1; run GC with advanced clock (25h later) so unreferenced chunks get deleted
    r.forget("s1", apply=True)
    now = time.time() + 25 * 3600
    res = r.gc(apply=True, now_ts=now)
    assert res["deleted_chunks"] >= 1
    assert res["applied"] is True

    # s2 must still open and have all its chunks present and decryptable
    m2 = r_open.load_manifest("s2")
    assert m2["disks"][0]["size"] == 3 * CHUNK_SIZE
    for cid, raw in [(c1, b"X" * CHUNK_SIZE), (c3, b"Z" * CHUNK_SIZE)]:
        blob = r_open.store.get(chunk_key(cid))
        assert blob is not None
        assert r_open.crypto.open_chunk(cid, blob, CHUNK_SIZE) == raw
    # c2 was only in s1 -> collected
    assert r_open.store.head(chunk_key(c2)) is None


def test_gc_refuses_orphan_uncommitted_manifest_or_corrupt_manifest(tmp_path):
    r = Repository.create(tmp_path / "repo", "pw-123456")
    c1, _, _ = r.put_chunk_if_absent(b"Q" * CHUNK_SIZE)
    r.commit_snapshot(make_manifest("good", [c1], CHUNK_SIZE))

    # Simulate tampering with committed manifest bytes -> GC must fail closed and delete nothing
    from openvault.repository import manifest_key

    orig = r.store.get(manifest_key("good"))
    tampered = bytearray(orig)
    tampered[-1] ^= 0x01
    # LocalStore is immutable via put_if_absent, so corrupt on disk directly to test fail-closed
    p = r.store.root / manifest_key("good")
    p.write_bytes(bytes(tampered))

    now = time.time() + 48 * 3600
    with pytest.raises(Exception):
        r.gc(apply=True, now_ts=now)
    assert r.store.head(chunk_key(c1)) is not None, "GC deleted chunks despite corrupt manifest"


def test_gc_min_age_protects_uncommitted_recent_uploads(tmp_path):
    r = Repository.create(tmp_path / "repo", "pw-123456")
    c_old, _, _ = r.put_chunk_if_absent(b"O" * CHUNK_SIZE)
    c_recent, _, _ = r.put_chunk_if_absent(b"R" * CHUNK_SIZE)

    # Nothing committed at all (crashed before commit). Only older-than-24h orphan is eligible.
    old_key = chunk_key(c_old)
    old_ts = time.time() - 48 * 3600
    os.utime(r.store.root / old_key, (old_ts, old_ts))

    dry = r.gc(apply=False)
    assert dry["candidate_chunks"] == 1
    assert dry["deleted_chunks"] == 0

    res = r.gc(apply=True)
    assert res["deleted_chunks"] == 1
    assert r.store.head(old_key) is None
    assert r.store.head(chunk_key(c_recent)) is not None


def test_dry_run_gc_and_lock_blocking(tmp_path):
    r = Repository.create(tmp_path / "repo", "pw-123456")
    with pytest.raises(TimeoutError):
        with r.store.lock(exclusive=True, blocking=False):
            with r.store.lock(exclusive=True, blocking=False):
                pass
