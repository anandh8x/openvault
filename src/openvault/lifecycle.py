from __future__ import annotations

import asyncio
import secrets
from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import Any

import virtax

BASE_LABEL = "openvault.io/managed"
ROLE_LABEL = "openvault.io/role"
OP_LABEL = "openvault.io/op"
SLOT_LABEL = "openvault.io/slot"
SRC_LABEL = "openvault.io/source"

PERMANENT_ROLES = frozenset({"base-image", "restored-vm", "restored-disk", "warm-point", "mover-pool"})
TEMP_ROLES = frozenset({"copy", "point", "mover-vm", "mover-boot", "target-disk"})


class AmbiguousResourceError(RuntimeError):
    pass


def new_op_id() -> str:
    return secrets.token_hex(16)


def labels_for(op_id: str, role: str, slot: str = "0", **extra: str) -> dict[str, str]:
    labels = {
        BASE_LABEL: "true",
        OP_LABEL: op_id,
        ROLE_LABEL: role,
        SLOT_LABEL: slot,
    }
    for k, v in extra.items():
        if v:
            labels[k] = str(v)[:255]
    return labels


def is_missing(exc: Exception) -> bool:
    return isinstance(exc, virtax.Missing)


def is_failure(exc: Exception, cls: type) -> bool:
    return isinstance(exc, virtax.Conflict) and isinstance(getattr(exc, "failure", None), cls)


async def retry_read(fn: Callable[[], Awaitable[Any]], *, timeout: float = 60.0) -> Any:
    """Retries pure read calls on transient Unavailable; never retries ambiguous writes."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    delay = 0.25
    while True:
        try:
            return await fn()
        except virtax.Unavailable as e:
            if isinstance(e.failure, virtax.OutcomeUnknown) or loop.time() + delay > deadline:
                raise
            await asyncio.sleep(delay)
            delay = min(delay * 2, 5.0)


async def create_idempotent(
    list_by_labels: Callable[[dict[str, str]], Awaitable[list]],
    create_fn: Callable[[], Awaitable[Any]],
    labels: dict[str, str],
    *,
    validate: Callable[[Any], None] | None = None,
) -> Any:
    """On OutcomeUnknown / ambiguous connection failure, looks up by exact labels before deciding."""
    query = {k: labels[k] for k in (OP_LABEL, ROLE_LABEL, SLOT_LABEL) if k in labels}

    async def find() -> list:
        found = await retry_read(lambda: list_by_labels(query), timeout=30)
        out = []
        for x in found:
            lbl = getattr(x, "labels", None)
            if lbl is None and isinstance(x, dict):
                lbl = x.get("labels", {})
            if all((lbl or {}).get(k) == v for k, v in query.items()):
                out.append(x)
        return out

    # Pure Conflict refusals provably change nothing on Virtax -> safe bounded retry for async let-go states.
    loop = asyncio.get_running_loop()
    conflict_deadline = loop.time() + 180.0
    conflict_delay = 0.5
    ambiguous = False
    while True:
        try:
            return await create_fn()
        except virtax.Conflict as e:
            not_ready_cls = getattr(virtax, "NotReady", None)
            is_not_ready = (not_ready_cls is not None and isinstance(e.failure, not_ready_cls))
            if isinstance(e.failure, virtax.DiskNotLetGo) or is_not_ready:
                if loop.time() + conflict_delay > conflict_deadline:
                    raise
                await asyncio.sleep(conflict_delay)
                conflict_delay = min(conflict_delay * 1.5, 5.0)
                continue
            raise
        except virtax.Unavailable:
            ambiguous = True
            break
        except ConnectionError:
            ambiguous = True
            break
    if not ambiguous:
        raise RuntimeError("unexpected create_idempotent flow state")
    # Ambiguous outcome: reconcile via label lookup with brief settling window.
    for attempt in range(3):
        found = await find()
        if len(found) > 1:
            raise AmbiguousResourceError(f"multiple resources matched unique creation labels {query}: {[getattr(x, 'id', None) or x.get('id') for x in found]}")
        if len(found) == 1:
            res = found[0]
            if validate:
                validate(res)
            return res
        await asyncio.sleep(1.0 + attempt)
    return await create_fn()


async def wait_disk_ready(client: virtax.AsyncClient, disk_id: str, *, timeout: float = 300.0):
    async with asyncio.timeout(timeout):
        while True:
            d = await retry_read(lambda: client.disk.ready(disk_id), timeout=60)
            if d.failed:
                raise RuntimeError(f"disk {disk_id} failed to become ready: {d.failed}")
            if d.lost is not None:
                raise RuntimeError(f"disk {disk_id} marked lost by worker: {d.lost}")
            if d.doubtful is not None:
                raise RuntimeError(f"disk {disk_id} is doubtful: {d.doubtful}")
            if d.ready:
                return d
            await asyncio.sleep(0.3)


async def wait_point_ready(client: virtax.AsyncClient, point_id: str, *, timeout: float = 300.0):
    async with asyncio.timeout(timeout):
        while True:
            p = await retry_read(lambda: client.point.ready(point_id), timeout=60)
            if p.failed:
                raise RuntimeError(f"point {point_id} failed: {p.failed}")
            if p.doubtful is not None:
                raise RuntimeError(f"point {point_id} is doubtful: {p.doubtful}")
            if p.ready:
                return p
            await asyncio.sleep(0.3)


async def ensure_base_image_disk(
    client: virtax.AsyncClient,
    image: str = "docker.io/library/busybox:1.37",
    *,
    slot: str = "busybox",
) -> str:
    labels = labels_for("base", "base-image", slot=slot)
    existing = await client.disk.list(labels=labels)
    for d in existing:
        if d.ready and not d.failed and d.lost is None and d.doubtful is None:
            return d.id
    d = await create_idempotent(
        lambda l: client.disk.list(labels=l),
        lambda: client.disk.from_image(image, name="openvault-base-" + slot, labels=labels, wait=False),
        labels,
        validate=lambda disk: (None if disk.size > 0 else (_ for _ in ()).throw(RuntimeError("bad base disk"))),
    )
    ready = await wait_disk_ready(client, d.id)
    return ready.id


async def create_mover_vm(
    client: virtax.AsyncClient,
    op_id: str,
    base_disk_id: str,
    *,
    slot: str = "mover",
    cpus: int = 2,
    memory: int = 2 * 1024**3,
    role: str = "mover-vm",
) -> tuple[str, str]:
    """Creates a network-less oci mover VM from a CoW copy of base_disk_id.
    Returns (machine_id, mover_boot_copy_disk_id)."""
    boot_role = "mover-pool-boot" if role == "mover-pool" else "mover-boot"
    boot_labels = labels_for(op_id, boot_role, slot=slot)
    boot_copy = await create_idempotent(
        lambda l: client.disk.list(labels=l),
        lambda: client.disk.copy(base_disk_id, name=f"ov-mboot-{op_id[:8]}-{slot}"[:120], labels=boot_labels, wait=False),
        boot_labels,
    )
    boot_copy = await wait_disk_ready(client, boot_copy.id)
    vm_labels = labels_for(op_id, role, slot=slot)
    m = await create_idempotent(
        lambda l: client.machine.list(labels=l),
        lambda: client.machine.create(
            virtax.FromOci(disk=boot_copy.id),
            cpus=cpus,
            memory=memory,
            command=["/bin/sleep"],
            args=["86400"],
            devices=[],  # Zero NICs: only reachable through Virtax control channel via Inside.
            name=f"ov-mover-{op_id[:8]}"[:120],
            labels=vm_labels,
            wait=False,
        ),
        vm_labels,
    )
    async with asyncio.timeout(180):
        await client.machine.until(m.id, "running")
    return m.id, boot_copy.id


async def plug_and_wait(
    client: virtax.AsyncClient,
    machine_id: str,
    disk_id: str,
    block_name: str,
) -> None:
    if len(block_name) > 20:
        raise ValueError("block_name must be <= 20 chars")
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 180
    delay = 0.5
    while True:
        try:
            await client.machine.plug(machine_id, virtax.BlockDevice(disk=disk_id, name=block_name, mount_at=None))
            break
        except virtax.Conflict as e:
            if not isinstance(e.failure, (virtax.DiskNotLetGo,)) or loop.time() + delay > deadline:
                raise
            await asyncio.sleep(delay)
            delay = min(delay * 2, 5.0)

    async with asyncio.timeout(120):
        while True:
            m = await client.machine.get(machine_id)
            if m.phase != "running":
                raise RuntimeError(f"mover VM {machine_id} left running phase ({m.phase}) during plug")
            for dev in m.shape.devices:
                if isinstance(dev, virtax.BlockDevice) and dev.name == block_name:
                    if str(dev.disk) != str(disk_id):
                        raise RuntimeError(f"block {block_name} mapped to unexpected disk {dev.disk} (expected {disk_id})")
                    return
            await asyncio.sleep(0.5)


async def unplug_and_wait(client: virtax.AsyncClient, machine_id: str, block_name: str) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 180
    delay = 0.5
    while True:
        try:
            await client.machine.unplug(machine_id, block_name)
            break
        except virtax.Missing:
            return
        except virtax.Conflict as e:
            if isinstance(e.failure, virtax.WrongPhase):
                # Already detached -> verify below.
                break
            if not isinstance(e.failure, virtax.DiskNotLetGo) or loop.time() + delay > deadline:
                raise
            await asyncio.sleep(delay)
            delay = min(delay * 2, 5.0)

    async with asyncio.timeout(120):
        while True:
            m = await client.machine.get(machine_id)
            names = {d.name for d in m.shape.devices if isinstance(d, virtax.BlockDevice)}
            if block_name not in names:
                return
            await asyncio.sleep(0.5)


async def remove_disk_safe(client: virtax.AsyncClient, disk_id: str, *, timeout: float = 300.0) -> bool:
    """Removes only an UNATTACHED disk. Retries DiskNotLetGo. Never touches attached disks."""
    try:
        d_info = await retry_read(lambda: client.disk.get(disk_id), timeout=20)
    except Exception as e:
        if is_missing(e):
            return False
        raise
    if d_info.labels.get(ROLE_LABEL) in PERMANENT_ROLES:
        raise RuntimeError(f"refusing to remove permanent-role disk {disk_id} (role={d_info.labels.get(ROLE_LABEL)})")
    attached = await retry_read(lambda: client.machine.list(disk=disk_id), timeout=30)
    if attached:
        raise RuntimeError(f"refusing to remove disk {disk_id}: attached to machines {[m.id for m in attached]}")

    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    delay = 0.5
    while True:
        try:
            await client.disk.remove(disk_id)
            return True
        except virtax.Missing:
            return False
        except virtax.Conflict as e:
            if not isinstance(e.failure, (virtax.DiskNotLetGo, virtax.DiskInUse)) or loop.time() + delay > deadline:
                raise
            await asyncio.sleep(delay)
            delay = min(delay * 2, 10.0)


async def remove_point_safe(client: virtax.AsyncClient, point_id: str, *, timeout: float = 90.0) -> bool:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    delay = 0.5
    while True:
        try:
            await client.point.remove(point_id)
            return True
        except virtax.Missing:
            return False
        except virtax.Conflict:
            if loop.time() + delay > deadline:
                raise
            await asyncio.sleep(delay)
            delay = min(delay * 1.5, 5.0)


async def stop_mover_vm(client: virtax.AsyncClient, machine_id: str) -> None:
    async with asyncio.timeout(90):
        m = await client.machine.get(machine_id)
        if m.phase == "stopped":
            return
        for force in (False, True):
            try:
                arr = await client.machine.stop(
                    machine_id,
                    force=force,
                    grace=timedelta(seconds=3),
                    wait=True,
                )
                if isinstance(arr, virtax.Arrived):
                    return
                if isinstance(arr, virtax.CalledOff):
                    continue
            except virtax.Conflict as e:
                if isinstance(e.failure, virtax.WrongPhase):
                    return
                if not force:
                    continue
                raise
        # Final check
        m = await client.machine.get(machine_id)
        if m.phase not in ("stopped", "hibernated"):
            await client.machine.stop(machine_id, force=True, wait=True)


async def remove_mover_vm_full(
    client: virtax.AsyncClient,
    machine_id: str,
    tracked_disk_ids: list[str],
    temp_point_ids: list[str] | None = None,
) -> dict:
    """Order: stop temp points (releases holds) -> stop mover VM -> remove VM -> remove unattached disks.
    Never deletes anything attached to another machine."""
    report = {"points_removed": [], "disks_removed": [], "vm_removed": False, "warnings": []}

    for pid in temp_point_ids or []:
        try:
            await client.point.remove(pid)
            report["points_removed"].append(pid)
        except Exception as e:
            if not is_missing(e):
                report["warnings"].append(f"point {pid} remove: {e}")

    try:
        await stop_mover_vm(client, machine_id)
    except Exception as e:
        report["warnings"].append(f"mover stop warning: {e}")

    try:
        m = await retry_read(lambda: client.machine.get(machine_id), timeout=20)
        if m.phase not in ("stopped", "hibernated"):
            await client.machine.stop(machine_id, force=True, wait=True)
    except Exception as e:
        if not is_missing(e):
            report["warnings"].append(f"mover phase check: {e}")

    try:
        await client.machine.remove(machine_id)
        report["vm_removed"] = True
    except Exception as e:
        if is_missing(e):
            report["vm_removed"] = True
        else:
            report["warnings"].append(f"mover remove: {e}")

    for did in tracked_disk_ids:
        try:
            ok = await remove_disk_safe(client, did)
            if ok:
                report["disks_removed"].append(did)
        except Exception as e:
            report["warnings"].append(f"disk {did} remove: {e}")

    return report
