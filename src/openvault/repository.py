from __future__ import annotations

import hashlib
import json
import time

from .crypto import CHUNK_SIZE, CryptoError, RepoCrypto, load_repo_crypto, make_repo_config, utc_now_iso
from pathlib import Path
from .stores import LocalStore


def config_key() -> str:
    return "config.json"


def chunk_key(cid: str) -> str:
    return f"chunks/{cid[:2]}/{cid}.bin"


def manifest_key(snap_id: str) -> str:
    return f"snapshots/{snap_id}.json.enc"


def commit_key(snap_id: str) -> str:
    return f"commits/{snap_id}.json"


def raw_chunk_len(size: int, index: int, chunk_size: int = CHUNK_SIZE) -> int:
    start = index * chunk_size
    return max(0, min(chunk_size, size - start))


class Repository:
    """Single-writer encrypted deduplicated repository with atomic commit-last markers."""

    def __init__(self, store: LocalStore, crypto: RepoCrypto) -> None:
        self.store = store
        self.crypto = crypto

    @classmethod
    def create(cls, root: "str | Path", passphrase: str) -> "Repository":
        store = LocalStore(root)
        cfg, crypto = make_repo_config(passphrase)
        if not store.put_if_absent(config_key(), json.dumps(cfg, indent=2, sort_keys=True).encode()):
            existing = store.get(config_key())
            assert existing is not None
            cfg = json.loads(existing.decode())
            crypto = load_repo_crypto(cfg, passphrase)
        return cls(store, crypto)

    @classmethod
    def open(cls, root: "str | Path", passphrase: str) -> "Repository":
        store = LocalStore(root)
        raw = store.get(config_key())
        if raw is None:
            raise FileNotFoundError(f"no repository config.json at {root}")
        cfg = json.loads(raw.decode())
        return cls(store, load_repo_crypto(cfg, passphrase))

    def put_chunk_if_absent(self, raw: bytes, *, known: set[str] | None = None) -> tuple[str, bool, int]:
        """Returns (cid, uploaded_new, stored_bytes_delta). Uses in-memory known cache for O(1) skip."""
        cid = self.crypto.chunk_id(raw)
        key = chunk_key(cid)
        if known is not None and cid in known:
            return cid, False, 0
        # Verify existing object is valid before trusting it for dedup.
        existing = self.store.get(key)
        if existing is not None:
            self.crypto.open_chunk(cid, existing, len(raw))
            if known is not None:
                known.add(cid)
            return cid, False, 0
        blob = self.crypto.seal_chunk(cid, raw)
        created = self.store.put_if_absent(key, blob)
        if known is not None:
            known.add(cid)
        return cid, created, len(blob) if created else 0

    def commit_snapshot(self, manifest: dict) -> dict:
        snap_id = manifest["snapshot_id"]
        manifest["format_version"] = 1
        manifest["chunk_size"] = self.crypto.config["chunk_size"]
        manifest["repo_id"] = self.crypto.repo_id
        env = self.crypto.seal_json(b"manifest", snap_id.encode(), manifest)
        # Guard against caller error where some referenced chunks were never uploaded.
        referenced: set[str] = set()
        for d in manifest["disks"]:
            for cid in d["chunks"]:
                if cid is not None:
                    referenced.add(cid)
        missing = []
        for cid in sorted(referenced):
            if self.store.head(chunk_key(cid)) is None:
                missing.append(cid)
        if missing:
            raise RuntimeError(f"cannot commit snapshot: {len(missing)} referenced chunks missing from store")

        with self.store.lock(exclusive=True, blocking=False) as _:
            # Re-check commit absent inside lock.
            if self.store.head(commit_key(snap_id)) is not None:
                raise FileExistsError(f"snapshot {snap_id} already committed")
            self.store.put_if_absent(manifest_key(snap_id), env)
            got = self.store.get(manifest_key(snap_id))
            if got != env:
                raise RuntimeError("manifest verification readback mismatch")
            card = {
                "snapshot_id": snap_id,
                "created_at": manifest.get("created_at") or utc_now_iso(),
                "manifest_sha256": hashlib.sha256(env).hexdigest(),
                "source_machine_name": manifest.get("source", {}).get("machine_name"),
                "kind": manifest.get("source", {}).get("kind"),
                "user_labels": manifest.get("user_labels", {}),
                "tags": manifest.get("tags", []),
                "stats": manifest.get("stats", {}),
            }
            raw_card = json.dumps(card, sort_keys=True, separators=(",", ":")).encode()
            if not self.store.put_if_absent(commit_key(snap_id), raw_card):
                raise FileExistsError(f"commit marker appeared for {snap_id}")
            back = self.store.get(commit_key(snap_id))
            if back != raw_card:
                raise RuntimeError("commit marker verification readback mismatch")
            return card

    def list_snapshots(self) -> list[dict]:
        out = []
        for key in self.store.list_keys("commits/"):
            if not key.endswith(".json"):
                continue
            raw = self.store.get(key)
            if raw is None:
                continue
            card = json.loads(raw.decode())
            snap_id = card["snapshot_id"]
            env = self.store.get(manifest_key(snap_id))
            card["manifest_present"] = env is not None and hashlib.sha256(env).hexdigest() == card.get("manifest_sha256")
            out.append(card)
        out.sort(key=lambda c: (c.get("created_at", ""), c.get("snapshot_id", "")), reverse=True)
        return out

    def load_manifest(self, snap_id: str) -> dict:
        card_raw = self.store.get(commit_key(snap_id))
        if card_raw is None:
            raise KeyError(f"snapshot {snap_id} is not committed (no commit marker)")
        card = json.loads(card_raw.decode())
        env = self.store.get(manifest_key(snap_id))
        if env is None:
            raise CryptoError(f"snapshot {snap_id} missing manifest object")
        actual_hash = hashlib.sha256(env).hexdigest()
        if actual_hash != card["manifest_sha256"]:
            raise CryptoError(f"snapshot {snap_id} manifest envelope hash mismatch with commit marker")
        return self.crypto.open_json(b"manifest", snap_id.encode(), env)

    def forget(self, snap_id: str, apply: bool = False) -> dict:
        env = self.store.get(manifest_key(snap_id))
        present = self.store.head(commit_key(snap_id)) is not None
        result = {"snapshot_id": snap_id, "commit_present": present, "manifest_present": env is not None, "applied": False}
        if not apply:
            return result
        with self.store.lock(exclusive=True, blocking=False):
            # Delete commit marker FIRST so snapshot immediately becomes invisible.
            self.store.delete(commit_key(snap_id))
            self.store.delete(manifest_key(snap_id))
        result["applied"] = True
        return result

    def prune(self, keep_last: int = 5, keep_daily: int = 0, apply: bool = False) -> dict:
        snaps = self.list_snapshots()  # sorted newest first
        keep: set[str] = {s["snapshot_id"] for s in snaps[: max(0, keep_last)]}
        if keep_daily > 0:
            seen_days: dict[str, int] = {}
            for s in snaps:
                day = (s.get("created_at") or "")[:10]
                count = seen_days.get(day, 0)
                if count < keep_daily:
                    keep.add(s["snapshot_id"])
                    seen_days[day] = count + 1
        to_delete = [s["snapshot_id"] for s in snaps if s["snapshot_id"] not in keep]
        if apply:
            with self.store.lock(exclusive=True, blocking=False):
                for sid in to_delete:
                    self.store.delete(commit_key(sid))
                    self.store.delete(manifest_key(sid))
        return {"deleted_candidates": to_delete, "kept": sorted(keep), "applied": apply}

    def gc(self, apply: bool = False, min_age_hours: float = 24.0, now_ts: float | None = None) -> dict:
        """Offline mark-and-sweep. Refuses to sweep if any committed manifest cannot be authenticated."""
        if min_age_hours < 1.0 and apply:
            raise ValueError("min_age_hours must be >= 1 for destructive GC")
        now = time.time() if now_ts is None else now_ts
        cutoff = now - min_age_hours * 3600.0

        with self.store.lock(exclusive=True, blocking=False):
            committed = self.list_snapshots()
            referenced: set[str] = set()
            for card in committed:
                # Fail closed: any missing/corrupt manifest aborts before deleting anything.
                m = self.load_manifest(card["snapshot_id"])
                for d in m["disks"]:
                    referenced.update(cid for cid in d["chunks"] if cid is not None)

            # Also protect references in any leftover uncommitted manifests (never delete chunks they name).
            for key in self.store.list_keys("snapshots/"):
                if not key.endswith(".json.enc"):
                    continue
                try:
                    env = self.store.get(key)
                    assert env is not None
                    snap_id = key.split("/")[-1].split(".")[0]
                    m = self.crypto.open_json(b"manifest", snap_id.encode(), env)
                    for d in m["disks"]:
                        referenced.update(cid for cid in d["chunks"] if cid is not None)
                except Exception as e:
                    raise RuntimeError(f"GC aborted: leftover manifest {key} could not be verified: {e}") from e

            candidates: list[tuple[str, int]] = []
            skipped_recent = 0
            for key in self.store.list_keys("chunks/"):
                cid = key.split("/")[-1].split(".")[0]
                if cid in referenced:
                    continue
                info = self.store.head(key)
                if info is None:
                    continue
                size, mtime = info
                if mtime > cutoff:
                    skipped_recent += 1
                    continue
                candidates.append((key, size))

            deleted = 0
            reclaimed = 0
            if apply:
                for key, size in candidates:
                    if self.store.delete(key):
                        deleted += 1
                        reclaimed += size

            orphan_manifests = []
            for key in self.store.list_keys("snapshots/"):
                if not key.endswith(".json.enc"):
                    continue
                sid = key.split("/")[-1].split(".")[0]
                if self.store.head(commit_key(sid)) is None:
                    info = self.store.head(key)
                    if info and info[1] <= cutoff:
                        orphan_manifests.append(key)
                        if apply:
                            self.store.delete(key)

            return {
                "committed_snapshots": len(committed),
                "referenced_chunks": len(referenced),
                "candidate_chunks": len(candidates),
                "candidate_bytes": sum(s for _, s in candidates),
                "skipped_recent_chunks": skipped_recent,
                "orphan_manifests_cleaned": len(orphan_manifests),
                "deleted_chunks": deleted,
                "reclaimed_bytes": reclaimed,
                "applied": apply,
            }
