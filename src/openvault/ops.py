from __future__ import annotations

import asyncio
import contextlib
import hashlib
import os
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, AsyncIterator

import virtax

from . import vault_pb2 as pb
from .crypto import CHUNK_SIZE, utc_now_iso
from .deploy import deploy_mover
from .lifecycle import (
    BASE_LABEL,
    ROLE_LABEL,
    create_idempotent,
    create_mover_vm,
    ensure_base_image_disk,
    is_missing,
    labels_for,
    new_op_id,
    plug_and_wait,
    remove_disk_safe,
    remove_mover_vm_full,
    retry_read,
    unplug_and_wait,
    wait_disk_ready,
    wait_point_ready,
)
from .repository import Repository, raw_chunk_len
from .spec import build_restore_create_kwargs, capture_source_spec
from .transfer import (
    backup_disk_stream,
    hash_mover_disk,
    scan_logical_spans,
    restore_disk_stream,
    sha_matches,
)
from .wire import MoverClient, TunnelPool, open_tunnel_stream

MOVER_PORT = 17770
MIN_CREATE_DISK = 64 * 1024 * 1024  # Conservative OpenVault floor for Disk.Create target size


@dataclass
class SourceCopy:
    block_name: str
    copy_disk_id: str
    size: int
    mount_at: str | None
    source_disk_id: str


@dataclass
class AcquiredSource:
    entries: list[SourceCopy]
    source_spec: dict
    point_id: str | None
    consistency: str
    phase_at_capture: str
    temp_point_ids: list[str] = field(default_factory=list)


async def run_exec_checked(client: virtax.AsyncClient, machine_id: str, argv: list[str], timeout_s: float = 60) -> None:
    from datetime import timedelta

    cmd = await client.inside.exec(machine_id, argv, timeout=timedelta(seconds=timeout_s), keep=False)
    code: int | None = None
    errors = bytearray()
    async with cmd:
        await cmd.end()
        async for ev in cmd:
            if isinstance(ev, virtax.Exited):
                code = ev.code
            elif isinstance(ev, virtax.Errors):
                errors.extend(ev.bytes[:4096])
    if code != 0:
        raise RuntimeError(f"exec {argv} failed with exit code {code}: {errors.decode('utf-8', 'replace')[:500]}")


async def acquire_source_copies(
    client: virtax.AsyncClient,
    m: virtax.Placed,
    op_id: str,
    *,
    mode: str = "auto",
    sync_before: bool = True,
    keep_point: bool = False,
) -> AcquiredSource:
    if m.labels.get(BASE_LABEL) == "true" and m.labels.get(ROLE_LABEL) in ("mover-vm", "base-image"):
        raise ValueError("refusing to back up OpenVault's own temporary mover/base machine")

    phase = str(m.phase)
    want_point = (phase in ("running", "paused", "hibernated") and mode in ("auto", "capture"))
    temp_point_ids: list[str] = []
    point_id: str | None = None

    if want_point:
        if sync_before and str(m.shape.kind) == "oci":
            try:
                await run_exec_checked(client, m.id, ["sync"])
            except Exception:
                # Non-fatal if exec unsupported; sync is best-effort flush.
                pass

        p_role = "warm-point" if keep_point else "point"
        plabels = labels_for(op_id, p_role, "p0", src=m.id)
        p = await create_idempotent(
            lambda l: client.point.list(labels=l),
            lambda: client.machine.capture(m.id, name=f"ov-pt-{op_id[:8]}"[:120], labels=plabels, wait=False),
            plabels,
        )
        temp_point_ids.append(p.id)
        point_id = p.id
        p = await wait_point_ready(client, p.id)
        shape = p.shape
        inside = p.inside
        disk_refs = [(pd.name, str(pd.disk)) for pd in p.disks]
        consistency = "point-all-disks-same-instant"
    else:
        m_now = await retry_read(lambda: client.machine.get(m.id))
        shape = m_now.shape
        inside = m_now.inside
        disk_refs = [(d.name, str(d.disk)) for d in shape.devices if isinstance(d, virtax.BlockDevice)]
        consistency = "stopped-clean-disk-state" if str(m_now.phase) == "stopped" else "per-disk-crash-consistent"
        phase = str(m_now.phase)

    if not disk_refs:
        raise RuntimeError(f"machine {m.id} has no block devices to back up")

    source_spec = await capture_source_spec(
        client, shape, inside, str(shape.kind), machine_name=m.name, machine_id=m.id, labels=m.labels, tags=m.tags
    )

    entries: list[SourceCopy] = []
    for bname, src_disk_id in disk_refs:
        if bname is None:
            raise RuntimeError("block device has empty name")
        sd = await retry_read(lambda: client.disk.get(src_disk_id))
        if sd.failed or sd.lost is not None or sd.doubtful is not None:
            raise RuntimeError(f"source disk {src_disk_id} not healthy (failed={sd.failed}, lost={sd.lost}, doubtful={sd.doubtful})")

        clabels = labels_for(op_id, "copy", bname, src=src_disk_id)
        cp = await create_idempotent(
            lambda l: client.disk.list(labels=l),
            lambda: client.disk.copy(src_disk_id, name=f"ov-cp-{bname}-{op_id[:8]}"[:120], labels=clabels, wait=False),
            clabels,
        )
        cp = await wait_disk_ready(client, cp.id)
        mount_at = source_spec.get("blocks", {}).get(bname, {}).get("mount_at")
        entries.append(SourceCopy(bname, cp.id, cp.size, mount_at, src_disk_id))

    source_spec["consistency"] = consistency
    source_spec["phase_at_capture"] = phase
    source_spec["point_id"] = point_id
    source_spec["block_order"] = [e.block_name for e in entries]

    return AcquiredSource(
        entries=entries,
        source_spec=source_spec,
        point_id=point_id,
        consistency=consistency,
        phase_at_capture=phase,
        temp_point_ids=temp_point_ids,
    )


@dataclass
class ManagedMover:
    client: virtax.AsyncClient
    machine_id: str
    mc: MoverClient
    pool: TunnelPool
    tracked_mover_disks: list[str]
    is_pool: bool = False


async def _try_open_running(client: virtax.AsyncClient, machine_id: str, port: int, timeout: float = 5.0) -> MoverClient | None:
    try:
        t = await open_tunnel_stream(client, machine_id, port)
        mc = MoverClient(t)
        await mc.connect(timeout=timeout)
        return mc
    except Exception:
        return None


def _file_sha(path: str | Path) -> str:
    import hashlib as _hl
    h = _hl.sha256()
    h.update(Path(path).read_bytes())
    return h.hexdigest()


async def _try_reuse_warm_mover(client: virtax.AsyncClient, binary_path: str | Path, slot: str) -> tuple[str, MoverClient] | None:
    want_sha = _file_sha(binary_path)
    cands = await retry_read(lambda: client.machine.list(labels={BASE_LABEL: "true", ROLE_LABEL: "mover-pool", "openvault.io/slot": slot}), timeout=15)
    for m in cands:
        if str(m.phase) != "running":
            continue
        mc = await _try_open_running(client, m.id, MOVER_PORT, timeout=5.0)
        if mc is None:
            continue
        try:
            if mc.server_sha != want_sha:
                await mc.close()
                continue
            # Clean reset of handles and mounts from any previous op; refuse reuse if still holding anything.
            await mc.call(pb.CLOSE_ALL, timeout=15)
            st = await retry_read(lambda: client.machine.get(m.id), timeout=10)
            extra_blocks = [d.name for d in st.shape.devices if isinstance(d, virtax.BlockDevice) and d.name != "boot"]
            if extra_blocks:
                await mc.close()
                # Detach leftover blocks from crashed external client so next candidate clean.
                for bname in extra_blocks:
                    with contextlib.suppress(Exception):
                        await unplug_and_wait(client, m.id, bname)
                continue
            return m.id, mc
        except Exception:
            with contextlib.suppress(Exception):
                await mc.close()
            continue
    return None


@contextlib.asynccontextmanager
async def managed_mover(
    client: virtax.AsyncClient,
    op_id: str,
    binary_path: str | Path,
    *,
    slot: str = "pool0",
    keep_warm: bool = True,
) -> AsyncIterator[ManagedMover]:
    mc: MoverClient | None = None
    pool: TunnelPool | None = None
    reused = False
    mid = ""
    boot_copy_id = ""
    clean_success = False

    if keep_warm:
        found = await _try_reuse_warm_mover(client, binary_path, slot)
        if found is not None:
            mid, mc = found
            reused = True

    try:
        if not reused:
            base_disk = await ensure_base_image_disk(client)
            mid, boot_copy_id = await create_mover_vm(client, op_id, base_disk, slot=slot, role="mover-pool" if keep_warm else "mover-vm")
            mc = await deploy_mover(client, mid, binary_path, port=MOVER_PORT, keep_name=f"ov-mover-{op_id[:12]}")
        pool = await TunnelPool.open(client, mid, n=8, port=MOVER_PORT)
        yield ManagedMover(client=client, machine_id=mid, mc=mc, pool=pool, tracked_mover_disks=[] if reused else [boot_copy_id], is_pool=keep_warm)
        clean_success = True
    finally:
        if pool is not None:
            with contextlib.suppress(Exception):
                await pool.close()
        if mc is not None:
            with contextlib.suppress(Exception):
                await mc.call(pb.CLOSE_ALL, timeout=20)
            with contextlib.suppress(Exception):
                await mc.close()

        should_keep = bool(keep_warm and clean_success)
        disks_to_remove: list[str] = []
        with contextlib.suppress(Exception):
            st = await client.machine.get(mid)
            nonboot = [d for d in st.shape.devices if isinstance(d, virtax.BlockDevice) and d.name != "boot"]
            all_bd = [str(d.disk) for d in st.shape.devices if isinstance(d, virtax.BlockDevice)]
            disks_to_remove = all_bd
            if nonboot or str(st.phase) != "running":
                should_keep = False
        if not should_keep:
            with contextlib.suppress(Exception):
                await remove_mover_vm_full(client, mid, disks_to_remove, [])


async def list_partition_info_for_copy(mc: MoverClient, block_name: str, expected_size: int) -> tuple[str, list[dict]]:
    rep = await mc.call(pb.INSPECT, block=block_name, expected_size=expected_size)
    parts = [
        {"number": p.number, "offset": p.offset, "size": p.size, "fs_hint": p.fs_hint}
        for p in rep.partitions
    ]
    return rep.info, parts


async def backup_vm(
    client: virtax.AsyncClient,
    repo: Repository,
    machine_id: str,
    binary_path: str | Path,
    *,
    mode: str = "auto",
    sync_before: bool = True,
    keep_point: bool = False,
    user_labels: dict[str, str] | None = None,
    tags: list[str] | None = None,
    comment: str = "",
    mover_slot: str = "pool0",
    keep_warm: bool = True,
) -> dict:
    import time as _t

    t_all = _t.monotonic()
    op_id = new_op_id()
    m = await retry_read(lambda: client.machine.get(machine_id))
    acq = await acquire_source_copies(
        client, m, op_id, mode=mode, sync_before=sync_before, keep_point=keep_point
    )
    t_acq_done = _t.monotonic()
    copy_ids = [e.copy_disk_id for e in acq.entries]
    known: set[str] = set()
    disk_manifests: list[dict] = []
    total_stats: dict[str, Any] = {
        "logical_bytes": 0,
        "zero_bytes": 0,
        "nonzero_logical_bytes": 0,
        "wire_nonzero_bytes": 0,
        "chunks_total": 0,
        "chunks_reused": 0,
        "chunks_uploaded_new": 0,
        "stored_new_bytes": 0,
        
    }

    stage_ms: dict[str, float] = {}
    result: dict | None = None
    try:
        t_m0 = _t.monotonic()
        async with managed_mover(client, op_id, binary_path, slot=mover_slot, keep_warm=keep_warm) as mm:
            mover_up_ms = (_t.monotonic() - t_m0) * 1000.0
            for entry in acq.entries:
                bslot = "vb0"
                plugged = False
                handle: str | None = None
                try:
                    await plug_and_wait(client, mm.machine_id, entry.copy_disk_id, bslot)
                    plugged = True
                    scheme, parts_info = await list_partition_info_for_copy(mm.mc, bslot, entry.size)
                    orep = await mm.mc.call(pb.OPEN_RO, block=bslot, expected_size=entry.size)
                    handle = orep.handle
                    t_s0 = _t.monotonic()
                    dentry, st = await backup_disk_stream(mm.pool, handle, entry.size, repo, known)
                    stream_one_ms = (_t.monotonic() - t_s0) * 1000.0
                    await mm.mc.call(pb.CLOSE, handle=handle, timeout=30)
                    handle = None
                    dentry.update(
                        {
                            "block_name": entry.block_name,
                            "boot": entry.block_name == "boot",
                            "mount_at": entry.mount_at,
                            "source_disk_id": entry.source_disk_id,
                            "partition_scheme": scheme,
                            "partitions": parts_info,
                        }
                    )
                    disk_manifests.append(dentry)
                    for k in ("logical_bytes", "zero_bytes", "nonzero_logical_bytes", "wire_nonzero_bytes", "chunks_total", "chunks_reused", "chunks_uploaded_new", "stored_new_bytes"):
                        total_stats[k] += int(st.get(k, 0))
                    total_stats["scan_parallel_ms"] = round(float(total_stats.get("scan_parallel_ms", 0.0)) + float(st.get("scan_parallel_ms", 0.0)), 1)
                    total_stats["local_dedup_hash_store_ms"] = round(float(total_stats.get("local_dedup_hash_store_ms", 0.0)) + float(st.get("local_dedup_hash_store_ms", 0.0)), 1)
                    total_stats["stream_disk_ms"] = round(float(total_stats.get("stream_disk_ms", 0.0)) + stream_one_ms, 1)
                finally:
                    if handle is not None:
                        with contextlib.suppress(Exception):
                            await mm.mc.call(pb.CLOSE, handle=handle, timeout=20)
                    if plugged:
                        await unplug_and_wait(client, mm.machine_id, bslot)
            t_before_exit = _t.monotonic()
        mover_close_ms = (_t.monotonic() - t_before_exit) * 1000.0

        snap_id = uuid.uuid4().hex
        nonzero_logical = int(total_stats["nonzero_logical_bytes"])
        total_stats["dedup_ratio_nonzero"] = (
            round(nonzero_logical / total_stats["stored_new_bytes"], 2)
            if total_stats["stored_new_bytes"] > 0
            else 0.0
        )
        stage_ms = {
            "acquire_point_and_copies_ms": round((t_acq_done - t_all) * 1000.0, 1),
            "mover_up_and_deploy_ms": round(mover_up_ms, 1),
            "stream_incl_plug_verify_ms": round(float(total_stats.get("stream_disk_ms", 0.0)), 1),
            "scan_parallel_ms": round(float(total_stats.get("scan_parallel_ms", 0.0)), 1),
            "local_dedup_hash_store_ms": round(float(total_stats.get("local_dedup_hash_store_ms", 0.0)), 1),
            "mover_close_and_remove_ms": round(mover_close_ms, 1),
        }
        t_c0 = _t.monotonic()
        manifest = {
            "snapshot_id": snap_id,
            "created_at": utc_now_iso(),
            "user_labels": user_labels or {},
            "tags": tags or [],
            "comment": comment,
            "source": acq.source_spec,
            "disks": disk_manifests,
            "warm_point": (
                {"point_id": acq.point_id, "retained": True}
                if keep_point and acq.point_id
                else ({"point_id": acq.point_id, "retained": False} if acq.point_id else None)
            ),
            "stats": total_stats,
            "timings_ms": stage_ms,
        }
        card = repo.commit_snapshot(manifest)
        commit_ms = (_t.monotonic() - t_c0) * 1000.0
        stage_ms["commit_manifest_ms"] = round(commit_ms, 1)
        result = {
            "snapshot_id": snap_id,
            "point_id": acq.point_id if keep_point else None,
            "consistency": acq.consistency,
            "card": card,
            "stats": total_stats,
            "timings_ms": stage_ms,
        }
        return result
    finally:
        t_cl0 = _t.monotonic()
        for did in copy_ids:
            with contextlib.suppress(Exception):
                await remove_disk_safe(client, did)
        if not keep_point:
            for pid in acq.temp_point_ids:
                with contextlib.suppress(Exception):
                    await client.point.remove(pid)
        if result is not None:
            result["timings_ms"]["cleanup_copies_and_point_ms"] = round((_t.monotonic() - t_cl0) * 1000.0, 1)
            result["wall_seconds"] = round(_t.monotonic() - t_all, 3)


def plan_target_alloc(size: int) -> int:
    """Exact size when safe for Disk.Create; otherwise 4096-aligned >= size with OpenVault floor."""
    aligned = ((size + 4095) // 4096) * 4096
    if size >= MIN_CREATE_DISK and size % 4096 == 0:
        return size
    return max(MIN_CREATE_DISK, aligned)


async def restore_to_disks(
    client: virtax.AsyncClient,
    repo: Repository,
    snap_id: str,
    binary_path: str | Path,
    *,
    verify: str = "full",
    mover_slot: str = "pool0",
    keep_warm: bool = True,
) -> tuple[dict[str, str], list[str], dict]:
    """Restores all manifest disks into fresh unattached pool disks and verifies SHA-256.
    Returns (disk_id_by_block, ordered_target_disk_ids, stats). On failure before VM creation caller deletes targets."""
    manifest = repo.load_manifest(snap_id)
    op_id = new_op_id()
    target_ids_by_block: dict[str, str] = {}
    target_order: list[str] = []
    alloc_sizes: dict[str, int] = {}
    total_verify_stats = {"zero_discarded_bytes": 0, "zero_written_bytes": 0, "restored_nonzero_bytes": 0, "verified_bytes": 0}

    try:
        # Check target pool headroom roughly before allocating.
        with contextlib.suppress(Exception):
            await client.cluster.pool()

        for d in manifest["disks"]:
            size = int(d["size"])
            alloc = plan_target_alloc(size)
            alloc_sizes[d["block_name"]] = alloc
            tl = labels_for(op_id, "target-disk", d["block_name"], snap=snap_id)
            td = await create_idempotent(
                lambda l: client.disk.list(labels=l),
                lambda size=size, alloc=alloc, tl=tl, bname=d["block_name"]: client.disk.create(
                    alloc, name=f"ov-tgt-{bname}-{op_id[:8]}"[:120], labels=tl, wait=False
                ),
                tl,
            )
            target_ids_by_block[d["block_name"]] = td.id
            target_order.append(td.id)
            await wait_disk_ready(client, td.id)

        async with managed_mover(client, op_id, binary_path, slot=mover_slot, keep_warm=keep_warm) as mm:
            for d in manifest["disks"]:
                bname = d["block_name"]
                size = int(d["size"])
                alloc = alloc_sizes[bname]
                tid = target_ids_by_block[bname]
                wslot = "vb0"
                handle: str | None = None
                plugged = False
                try:
                    await plug_and_wait(client, mm.machine_id, tid, wslot)
                    plugged = True
                    orep = await mm.mc.call(pb.OPEN_RW, block=wslot, expected_size=alloc)
                    handle = orep.handle
                    wstats = await restore_disk_stream(mm.pool, handle, size, d, repo)
                    for k in ("zero_discarded_bytes", "zero_written_bytes", "restored_nonzero_bytes"):
                        total_verify_stats[k] += wstats[k]
                    # Clear any extra tail if allocation was padded up from a non-4096 source size.
                    if alloc > size:
                        for off in range(size, alloc, 32 * 1024 * 1024):
                            zlen = min(32 * 1024 * 1024, alloc - off)
                            zr = await mm.mc.call(pb.ZERO, handle=handle, offset=off, length=zlen, timeout=120)
                            if zr.method == "discard":
                                total_verify_stats["zero_discarded_bytes"] += zlen
                            else:
                                total_verify_stats["zero_written_bytes"] += zlen
                    await mm.mc.call(pb.CLOSE, handle=handle, timeout=30)
                    handle = None
                    await unplug_and_wait(client, mm.machine_id, wslot)
                    plugged = False
                    if verify != "full":
                        await client.disk.update(
                            tid,
                            labels={
                                BASE_LABEL: "true",
                                ROLE_LABEL: "restored-disk",
                                "openvault.io/restored-from": snap_id,
                                "openvault.io/slot": bname,
                            },
                        )

                    if verify == "full":
                        # Re-plug as a different block name so verification proves fresh device discovery & pool bytes.
                        vslot = "vb1"
                        vhandle: str | None = None
                        vplugged = False
                        try:
                            await plug_and_wait(client, mm.machine_id, tid, vslot)
                            vplugged = True
                            vrep = await mm.mc.call(pb.OPEN_RO, block=vslot, expected_size=size)
                            vhandle = vrep.handle
                            got_sha = await hash_mover_disk(mm.pool, vhandle, size)
                            if not sha_matches(got_sha, d["sha256"]):
                                raise RuntimeError(
                                    f"restore SHA-256 MISMATCH on block {bname}: got {got_sha} expected {d['sha256']} — refusing VM creation"
                                )
                            total_verify_stats["verified_bytes"] += size
                            await mm.mc.call(pb.CLOSE, handle=vhandle, timeout=30)
                            vhandle = None
                            await unplug_and_wait(client, mm.machine_id, vslot)
                            vplugged = False
                            # Promote to permanent role only after full reattachment hash verified.
                            await client.disk.update(
                                tid,
                                labels={
                                    BASE_LABEL: "true",
                                    ROLE_LABEL: "restored-disk",
                                    "openvault.io/restored-from": snap_id,
                                    "openvault.io/slot": bname,
                                },
                            )
                        finally:
                            if vhandle is not None:
                                with contextlib.suppress(Exception):
                                    await mm.mc.call(pb.CLOSE, handle=vhandle, timeout=20)
                            if vplugged:
                                await unplug_and_wait(client, mm.machine_id, vslot)
                finally:
                    if handle is not None:
                        with contextlib.suppress(Exception):
                            await mm.mc.call(pb.CLOSE, handle=handle, timeout=20)
                    if plugged:
                        await unplug_and_wait(client, mm.machine_id, wslot)

        return target_ids_by_block, target_order, total_verify_stats
    except Exception:
        # Safe to remove targets only because no user VM has been created from them yet.
        for tid in target_order:
            with contextlib.suppress(Exception):
                await remove_disk_safe(client, tid)
        raise


async def restore_snapshot(
    client: virtax.AsyncClient,
    repo: Repository,
    snap_id: str,
    binary_path: str | Path,
    *,
    name: str | None = None,
    isolated: bool = True,
    verify: str = "full",
    keep_warm: bool = True,
    net_mapping: dict[str, str] | None = None,
    mapped_store_ids: dict[str, str] | None = None,
) -> dict:
    manifest = repo.load_manifest(snap_id)
    src = manifest["source"]
    kind = src["kind"]
    if kind not in ("oci", "efi"):
        raise ValueError(f"unsupported kind {kind!r}")

    # Preflight secrets and run config BEFORE allocating any target disk.
    mapped = dict(mapped_store_ids or {})
    needed_store_ids = []
    for ref in (src.get("env_secret_refs") or {}).values():
        needed_store_ids.append(ref["store_id"])
    for sf in src.get("secret_files") or []:
        needed_store_ids.append(sf["store_id"])
    for s in src.get("env_from") or []:
        needed_store_ids.append(s["store_id"])

    for sid in needed_store_ids:
        target_store_id = mapped.get(sid)
        if target_store_id is not None:
            st = await retry_read(lambda: client.secret.get_store(target_store_id))
            continue
        # Same-cluster default: store id already valid on this cluster if it still exists.
        try:
            st = await client.secret.get_store(sid)
            mapped[sid] = st.id
        except Exception as e:
            if is_missing(e):
                raise RuntimeError(
                    f"restore preflight failed: secret store {sid} does not exist on target cluster; pass store mapping"
                ) from e
            raise

    # Validate secret names exist in mapped stores.
    for ref in (src.get("env_secret_refs") or {}).values():
        st = await client.secret.get_store(mapped[ref["store_id"]])
        if ref["secret_name"] not in st.secrets:
            raise RuntimeError(f"secret {ref['secret_name']} missing in target store {st.name}")
    for sf in src.get("secret_files") or []:
        st = await client.secret.get_store(mapped[sf["store_id"]])
        if sf["secret_name"] not in st.secrets:
            raise RuntimeError(f"secret {sf['secret_name']} missing in target store {st.name}")

    if kind == "oci":
        run = src.get("run", {})
        if not (run.get("command") or run.get("args")):
            raise RuntimeError("manifest lacks command/args for oci cold-boot restore (NothingToRun would occur)")

    net_map = dict(net_mapping or {})
    iso_net_id: str | None = None
    if isolated and src.get("networks"):
        net_name = f"ov-iso-{snap_id[:8]}"
        existing = await client.network.list(name=net_name)
        if existing:
            iso_net_id = existing[0].id
        else:
            net_obj = await client.network.create(name=net_name)
            iso_net_id = net_obj.id
    elif src.get("networks") and not net_map:
        # Safe default: try mapping by unique source network name on target if present, else omit NICs.
        for n in src["networks"]:
            nname = n.get("network_name")
            if not nname:
                continue
            cands = await client.network.list(name=nname)
            if len(cands) == 1:
                net_map[n["network_id"]] = cands[0].id

    disk_ids_by_block, target_order, vstats = await restore_to_disks(
        client, repo, snap_id, binary_path, verify=verify, keep_warm=keep_warm
    )

    op_id = new_op_id()
    restore_labels = {
        "openvault.io/restored-from": snap_id,
        BASE_LABEL: "true",
        ROLE_LABEL: "restored-vm",
        "openvault.io/op": op_id,
        "openvault.io/slot": "final",
    }
    start, kw = build_restore_create_kwargs(
        src,
        disk_ids_by_block,
        boot_block="boot",
        net_mapping=net_map,
        isolated_network_id=iso_net_id,
        egress_isolated=isolated,
        mapped_secret_store_ids=mapped,
        name_override=name,
        restore_labels=restore_labels,
        block_order=[d["block_name"] for d in manifest["disks"]],
    )
    kw["labels"] = dict(restore_labels) | {k: v for k, v in kw["labels"].items() if not k.startswith("openvault.io/")}

    vm_labels_query = {
        "openvault.io/op": kw["labels"]["openvault.io/op"],
        ROLE_LABEL: "restored-vm",
        "openvault.io/slot": "final",
    }
    vm_created = False
    try:
        new_m = await create_idempotent(
            lambda l: client.machine.list(labels=l),
            lambda: client.machine.create(start, **kw, wait=False),
            vm_labels_query,
        )
        vm_created = True
        async with asyncio.timeout(300):
            await client.machine.until(new_m.id, "running")
        new_m = await retry_read(lambda: client.machine.get(new_m.id))

        post_check: dict[str, Any] = {"verified_before_boot": verify == "full"}
        if kind == "oci":
            # Best-effort workload proof after boot; do not fail restore if app takes extra seconds to start.
            try:
                await run_exec_checked(client, new_m.id, ["true"], timeout_s=30)
                post_check["exec_ok"] = True
            except Exception as e:
                post_check["exec_ok"] = False
                post_check["exec_note"] = str(e)[:300]

        return {
            "snapshot_id": snap_id,
            "restored_machine_id": new_m.id,
            "restored_machine_name": new_m.name,
            "phase": new_m.phase,
            "kind": kind,
            "disk_ids": disk_ids_by_block,
            "isolated_network_id": iso_net_id,
            "verify_stats": vstats,
            "post_check": post_check,
        }
    except Exception as e:
        if not vm_created:
            for did in target_order:
                with contextlib.suppress(Exception):
                    await remove_disk_safe(client, did)
            raise
        # VM was created (or ambiguously adopted): NEVER delete its attached disks.
        raise RuntimeError(f"restored VM creation failed after creation started; preserved disks {target_order} for inspection: {e}") from e


async def export_disk_raw(
    client: virtax.AsyncClient,
    disk_id: str,
    output_path: str | Path,
    binary_path: str | Path,
    *,
    mover_slot: str = "pool0",
    verify_local: bool = True,
    keep_warm: bool = True,
) -> dict:
    """Streams a byte-exact raw image out of a disk CoW copy using SCAN sparse chunk offsets."""
    op_id = new_op_id()
    d = await retry_read(lambda: client.disk.get(disk_id))
    if d.failed or d.lost is not None:
        raise RuntimeError(f"source disk {disk_id} not healthy: failed={d.failed} lost={d.lost}")
    size = d.size

    clabels = labels_for(op_id, "copy", "export", src=d.id)
    cp = await create_idempotent(
        lambda l: client.disk.list(labels=l),
        lambda: client.disk.copy(d.id, name=f"ov-exp-{op_id[:8]}"[:120], labels=clabels, wait=False),
        clabels,
    )
    cp = await wait_disk_ready(client, cp.id)

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + f".{op_id[:8]}.part")
    
    try:
        async with managed_mover(client, op_id, binary_path, slot=mover_slot, keep_warm=keep_warm) as mm:
            plugged = False
            handle: str | None = None
            digest = ""
            try:
                await plug_and_wait(client, mm.machine_id, cp.id, "vb0")
                plugged = True
                orep = await mm.mc.call(pb.OPEN_RO, block="vb0", expected_size=size)
                handle = orep.handle

                with open(tmp, "wb") as f:
                    spans = await scan_logical_spans(mm.pool, handle, size)
                    for span_off, span_len, by_idx in spans:
                        pos = span_off
                        end = span_off + span_len
                        while pos < end:
                            idx = pos // CHUNK_SIZE
                            rlen = raw_chunk_len(size, idx)
                            raw = by_idx.get(idx)
                            if raw is not None:
                                if len(raw) != rlen:
                                    raise RuntimeError("export SCAN raw length mismatch")
                                f.seek(idx * CHUNK_SIZE, os.SEEK_SET)
                                f.write(raw)
                            pos += rlen
                    f.truncate(size)
                    f.flush()
                    os.fsync(f.fileno())

                digest = await hash_mover_disk(mm.mc, handle, size)
                await mm.mc.call(pb.CLOSE, handle=handle, timeout=30)
                handle = None
                await unplug_and_wait(client, mm.machine_id, "vb0")
                plugged = False
            finally:
                if handle is not None:
                    with contextlib.suppress(Exception):
                        await mm.mc.call(pb.CLOSE, handle=handle, timeout=20)
                if plugged:
                    await unplug_and_wait(client, mm.machine_id, "vb0")

        if tmp.stat().st_size != size:
            raise RuntimeError(f"exported file size {tmp.stat().st_size} != logical {size}")
        if verify_local:
            h = hashlib.sha256()
            with open(tmp, "rb") as rf:
                while True:
                    chunk = rf.read(4 * 1024 * 1024)
                    if not chunk:
                        break
                    h.update(chunk)
            if not sha_matches(h.hexdigest(), digest):
                raise RuntimeError("local exported file SHA-256 does not match mover disk SHA-256")
        os.replace(tmp, out)
        return {"disk_id": d.id, "size": size, "sha256": digest, "path": str(out), "local_verified": verify_local}
    except Exception:
        with contextlib.suppress(FileNotFoundError):
            tmp.unlink()
        raise
    finally:
        with contextlib.suppress(Exception):
            await remove_disk_safe(client, cp.id)


async def rescue_inspect(
    client: virtax.AsyncClient,
    disk_id: str,
    binary_path: str | Path,
    keep_warm: bool = True,
) -> dict:
    op_id = new_op_id()
    d = await retry_read(lambda: client.disk.get(disk_id))
    clabels = labels_for(op_id, "copy", "rescue", src=d.id)
    cp = await create_idempotent(
        lambda l: client.disk.list(labels=l),
        lambda: client.disk.copy(d.id, name=f"ov-rsc-{op_id[:8]}"[:120], labels=clabels, wait=False),
        clabels,
    )
    cp = await wait_disk_ready(client, cp.id)
    try:
        async with managed_mover(client, op_id, binary_path, slot="pool0", keep_warm=keep_warm) as mm:
            plugged = False
            try:
                await plug_and_wait(client, mm.machine_id, cp.id, "vb0")
                plugged = True
                scheme, parts = await list_partition_info_for_copy(mm.mc, "vb0", cp.size)
                await unplug_and_wait(client, mm.machine_id, "vb0")
                plugged = False
            finally:
                if plugged:
                    await unplug_and_wait(client, mm.machine_id, "vb0")
            return {"disk_id": disk_id, "copy_disk_id": cp.id, "size": cp.size, "scheme": scheme, "partitions": parts}
    finally:
        with contextlib.suppress(Exception):
            await remove_disk_safe(client, cp.id)


async def rescue_ls(
    client: virtax.AsyncClient,
    disk_id: str,
    path: str,
    binary_path: str | Path,
    *,
    partition: int = 0,
    fs: str = "ext4",
    keep_warm: bool = True,
) -> dict:
    op_id = new_op_id()
    d = await retry_read(lambda: client.disk.get(disk_id))
    clabels = labels_for(op_id, "copy", "rescue", src=d.id)
    cp = await create_idempotent(
        lambda l: client.disk.list(labels=l),
        lambda: client.disk.copy(d.id, name=f"ov-rsc-{op_id[:8]}"[:120], labels=clabels, wait=False),
        clabels,
    )
    cp = await wait_disk_ready(client, cp.id)
    try:
        async with managed_mover(client, op_id, binary_path, slot="pool0", keep_warm=keep_warm) as mm:
            mount_id: str | None = None
            plugged = False
            try:
                await plug_and_wait(client, mm.machine_id, cp.id, "vb0")
                plugged = True
                mrep = await mm.mc.call(pb.MOUNT_RO, block="vb0", partition=partition, fs=fs, expected_size=cp.size)
                mount_id = mrep.mount_id
                entries_out = []
                offset = 0
                while True:
                    lrep = await mm.mc.call(pb.LIST, mount_id=mount_id, path=path.encode(), offset=offset, length=256)
                    for e in lrep.entries:
                        entries_out.append(
                            {
                                "name": bytes(e.name).decode("utf-8", "surrogateescape"),
                                "kind": {1: "file", 2: "dir", 3: "symlink"}.get(e.kind, "other"),
                                "size": e.size,
                                "mode": oct(e.mode & 0o7777),
                            }
                        )
                    if lrep.info != "more":
                        break
                    offset = lrep.next_offset
                await mm.mc.call(pb.UNMOUNT, mount_id=mount_id, timeout=30)
                mount_id = None
                await unplug_and_wait(client, mm.machine_id, "vb0")
                plugged = False
                return {"disk_id": disk_id, "partition": partition, "path": path, "entries": entries_out}
            finally:
                if mount_id is not None:
                    with contextlib.suppress(Exception):
                        await mm.mc.call(pb.UNMOUNT, mount_id=mount_id, timeout=20)
                if plugged:
                    await unplug_and_wait(client, mm.machine_id, "vb0")
    finally:
        with contextlib.suppress(Exception):
            await remove_disk_safe(client, cp.id)


async def rescue_get(
    client: virtax.AsyncClient,
    disk_id: str,
    remote_path: str,
    output_path: str | Path,
    binary_path: str | Path,
    *,
    partition: int = 0,
    fs: str = "ext4",
    keep_warm: bool = True,
) -> dict:
    op_id = new_op_id()
    d = await retry_read(lambda: client.disk.get(disk_id))
    clabels = labels_for(op_id, "copy", "rescue", src=d.id)
    cp = await create_idempotent(
        lambda l: client.disk.list(labels=l),
        lambda: client.disk.copy(d.id, name=f"ov-rsc-{op_id[:8]}"[:120], labels=clabels, wait=False),
        clabels,
    )
    cp = await wait_disk_ready(client, cp.id)

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + f".{op_id[:8]}.part")
    hasher = hashlib.sha256()

    try:
        async with managed_mover(client, op_id, binary_path, slot="pool0", keep_warm=keep_warm) as mm:
            mount_id: str | None = None
            plugged = False
            try:
                await plug_and_wait(client, mm.machine_id, cp.id, "vb0")
                plugged = True
                mrep = await mm.mc.call(pb.MOUNT_RO, block="vb0", partition=partition, fs=fs, expected_size=cp.size)
                mount_id = mrep.mount_id

                total_size = None
                read_total = 0
                with open(tmp, "wb") as f:
                    while True:
                        want = 512 * 1024
                        rrep = await mm.mc.call(
                            pb.READ_FILE, mount_id=mount_id, path=remote_path.encode(), offset=read_total, length=want, timeout=60
                        )
                        if total_size is None:
                            total_size = rrep.size
                        if not rrep.data:
                            if read_total < total_size:
                                raise RuntimeError(f"unexpected EOF at {read_total} of {total_size}")
                            break
                        f.write(rrep.data)
                        hasher.update(rrep.data)
                        read_total += len(rrep.data)
                        if read_total >= total_size:
                            break
                    f.flush()
                    os.fsync(f.fileno())

                if total_size is None or read_total != total_size:
                    raise RuntimeError(f"read {read_total} != file size {total_size}")
                os.replace(tmp, out)
                await mm.mc.call(pb.UNMOUNT, mount_id=mount_id, timeout=30)
                mount_id = None
                await unplug_and_wait(client, mm.machine_id, "vb0")
                plugged = False
                return {"disk_id": disk_id, "path": remote_path, "size": read_total, "sha256": hasher.hexdigest(), "output": str(out)}
            finally:
                if mount_id is not None:
                    with contextlib.suppress(Exception):
                        await mm.mc.call(pb.UNMOUNT, mount_id=mount_id, timeout=20)
                if plugged:
                    await unplug_and_wait(client, mm.machine_id, "vb0")
    except Exception:
        with contextlib.suppress(FileNotFoundError):
            tmp.unlink()
        raise
    finally:
        with contextlib.suppress(Exception):
            await remove_disk_safe(client, cp.id)


async def warm_pool_down(client: virtax.AsyncClient) -> dict:
    ms = await client.machine.list(labels={BASE_LABEL: "true", ROLE_LABEL: "mover-pool"})
    removed = []
    for m in ms:
        disk_ids = [str(d.disk) for d in m.shape.devices if isinstance(d, virtax.BlockDevice)]
        with contextlib.suppress(Exception):
            await client.machine.stop(m.id, force=True, wait=True)
        with contextlib.suppress(Exception):
            await client.machine.remove(m.id)
        for did in disk_ids:
            with contextlib.suppress(Exception):
                await remove_disk_safe(client, did)
        removed.append(m.id)
    return {"pool_movers_removed": removed}
