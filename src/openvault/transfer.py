from __future__ import annotations

import hashlib
import hmac

from . import vault_pb2 as pb
from .crypto import CHUNK_SIZE
from .repository import Repository, chunk_key, raw_chunk_len
from .wire import MoverClient, SingleClientPool, TunnelPool

WINDOW = 1024 * 1024
SCAN_SPAN = 64 * 1024 * 1024
MAX_ZERO_SPAN = 32 * 1024 * 1024
ZERO_CHUNK = b"\x00" * CHUNK_SIZE
ZERO_MV = memoryview(ZERO_CHUNK)


def _as_pool(x) -> SingleClientPool | TunnelPool:
    if isinstance(x, (SingleClientPool, TunnelPool)):
        return x
    return SingleClientPool(x)


async def scan_logical_spans(executor, handle: str, size: int, *, span_bytes: int = SCAN_SPAN) -> list[tuple[int, int, dict[int, bytes]]]:
    """Parallelly scans logical [0, size) via SCAN, returning ordered list of
    (span_offset, span_covered_bytes, {chunk_index: raw_piece})."""
    pool = _as_pool(executor)
    jobs: list[tuple[int, int]] = []
    off = 0
    while off < size:
        ln = min(span_bytes, size - off)
        jobs.append((off, ln))
        off += ln

    async def worker(mc, job: tuple[int, int]) -> tuple[int, int, dict[int, bytes]]:
        span_off, span_len = job
        pos = span_off
        end = span_off + span_len
        by_idx: dict[int, bytes] = {}
        while pos < end:
            want = end - pos
            rep = await mc.call(pb.SCAN, handle=handle, offset=pos, length=want, timeout=120)
            cov = int(rep.size)
            if cov <= 0:
                raise RuntimeError(f"SCAN zero progress at {pos} (span end {end})")
            for sc in rep.chunks:
                idx = int(sc.index)
                piece = bytes(sc.data)
                if len(piece) != sc.raw_len:
                    raise RuntimeError("SCAN piece length mismatch")
                by_idx[idx] = piece
            pos += cov
        if pos != end:
            raise RuntimeError(f"SCAN span overrun pos={pos} expected end={end}")
        return span_off, span_len, by_idx

    return await pool.map_workers(jobs, worker)


async def backup_disk_stream(executor, handle: str, size: int, repo: Repository, known: set[str]) -> tuple[dict, dict]:
    """Parallel SCAN transfer of only non-zero chunks; sequential single-engine dedup/encrypt/manifest/hash."""
    import time as _t

    t0 = _t.monotonic()
    spans = await scan_logical_spans(executor, handle, size)
    t_scan_done = _t.monotonic()

    chunks: list[str | None] = []
    hasher = hashlib.sha256()
    zero_bytes = 0
    nonzero_logical = 0
    new_stored_bytes = 0
    reused_chunks = 0
    new_chunks = 0

    for span_off, span_len, by_idx in spans:
        pos = span_off
        end = span_off + span_len
        while pos < end:
            idx = len(chunks)
            if pos != idx * CHUNK_SIZE:
                raise RuntimeError(f"SCAN alignment drift at {pos}")
            rlen = raw_chunk_len(size, idx)
            piece = by_idx.get(idx)
            if piece is None:
                chunks.append(None)
                hasher.update(ZERO_MV[:rlen])
                zero_bytes += rlen
            else:
                if len(piece) != rlen:
                    raise RuntimeError("SCAN piece raw length mismatch")
                cid, is_new, delta = repo.put_chunk_if_absent(piece, known=known)
                chunks.append(cid)
                if is_new:
                    new_chunks += 1
                    new_stored_bytes += delta
                else:
                    reused_chunks += 1
                hasher.update(piece)
                nonzero_logical += rlen
            pos += rlen
        if pos != end:
            raise RuntimeError("span chunk assembly overrun")
    t_local_done = _t.monotonic()

    nchunks = (size + CHUNK_SIZE - 1) // CHUNK_SIZE if size else 0
    if len(chunks) != nchunks:
        raise RuntimeError(f"chunk vector length {len(chunks)} != expected {nchunks}")

    entry = {"size": size, "sha256": hasher.hexdigest(), "chunk_size": CHUNK_SIZE, "chunks": chunks}
    stats = {
        "logical_bytes": size,
        "zero_bytes": zero_bytes,
        "nonzero_logical_bytes": nonzero_logical,
        "wire_nonzero_bytes": nonzero_logical,
        "chunks_total": nchunks,
        "chunks_reused": reused_chunks,
        "chunks_uploaded_new": new_chunks,
        "stored_new_bytes": new_stored_bytes,
        "scan_parallel_ms": round((t_scan_done - t0) * 1000.0, 1),
        "local_dedup_hash_store_ms": round((t_local_done - t_scan_done) * 1000.0, 1),
    }
    return entry, stats


async def restore_disk_stream(executor, handle: str, size: int, manifest_disk: dict, repo: Repository) -> dict:
    """Parallel positional WRITE/ZERO across worker tunnels (disjoint offsets, order-independent), then SYNC."""
    pool = _as_pool(executor)
    chunks = manifest_disk["chunks"]
    if size != manifest_disk["size"]:
        raise RuntimeError(f"target size {size} != manifest size {manifest_disk['size']}")

    ops: list[tuple] = []  # ("zero", offset, length) or ("write", offset, bytes)
    nchunks = len(chunks)
    offset = 0
    i = 0
    while i < nchunks:
        cid = chunks[i]
        if cid is None:
            span_start = offset
            span_len = 0
            while i < nchunks and chunks[i] is None and span_len + raw_chunk_len(size, i) <= MAX_ZERO_SPAN:
                span_len += raw_chunk_len(size, i)
                i += 1
            ops.append(("zero", span_start, span_len))
            offset = span_start + span_len
        else:
            # Coalesce contiguous non-null chunks into 1 MiB write batches
            woff = offset
            pieces: list[bytes] = []
            while i < nchunks and chunks[i] is not None and sum(len(p) for p in pieces) < WINDOW:
                rlen = raw_chunk_len(size, i)
                cid_i = chunks[i]
                blob = repo.store.get(chunk_key(cid_i))
                if blob is None:
                    raise RuntimeError(f"restore missing chunk {cid_i}")
                raw = repo.crypto.open_chunk(cid_i, blob, rlen)
                pieces.append(raw)
                i += 1
            payload = b"".join(pieces)
            ops.append(("write", woff, payload))
            offset = woff + len(payload)

    if offset != size:
        raise RuntimeError(f"planned restore offset {offset} != size {size}")

    async def worker(mc: MoverClient, op: tuple) -> tuple[str, int]:
        kind, off, val = op
        if kind == "zero":
            rep = await mc.call(pb.ZERO, handle=handle, offset=off, length=val, timeout=180)
            m = rep.method or "discard"
            return m, val
        data: bytes = val
        await mc.call(pb.WRITE, handle=handle, offset=off, data=data, length=len(data), timeout=120)
        return "payload", len(data)

    results = await pool.map_workers(ops, worker)
    sync_mc = pool.mcs[0]
    await sync_mc.call(pb.SYNC, handle=handle, timeout=120)

    zero_discarded = sum(v for m, v in results if m == "discard")
    zero_written = sum(v for m, v in results if m in ("write", "mixed"))
    payload_written = sum(v for m, v in results if m == "payload")
    return {
        "restored_nonzero_bytes": payload_written,
        "zero_discarded_bytes": zero_discarded,
        "zero_written_bytes": zero_written,
        "ops_total": len(ops),
    }


async def hash_mover_disk(executor, handle: str, size: int) -> str:
    """Computes full logical disk SHA-256 using parallel sparse SCAN (transfers only non-zero bytes)."""
    spans = await scan_logical_spans(executor, handle, size)
    hasher = hashlib.sha256()
    for span_off, span_len, by_idx in spans:
        pos = span_off
        end = span_off + span_len
        while pos < end:
            idx = pos // CHUNK_SIZE
            rlen = raw_chunk_len(size, idx)
            piece = by_idx.get(idx)
            if piece is None:
                hasher.update(ZERO_MV[:rlen])
            else:
                hasher.update(piece)
            pos += rlen
    return hasher.hexdigest()


def sha_matches(a: str, b: str) -> bool:
    return hmac.compare_digest(a.lower(), b.lower())
