from __future__ import annotations

from datetime import datetime, timezone

import virtax

from .lifecycle import (
    BASE_LABEL,
    PERMANENT_ROLES,
    ROLE_LABEL,
    remove_disk_safe,
    remove_mover_vm_full,
    remove_point_safe,
)

__all__ = ["doctor", "reconcile", "remove_point_safe"]


async def doctor(client: virtax.AsyncClient) -> dict:
    ver = await client.cluster.version()
    pool = await client.cluster.pool()
    machines = await client.machine.list(labels={BASE_LABEL: "true"})
    disks = await client.disk.list(labels={BASE_LABEL: "true"})
    points = await client.point.list(labels={BASE_LABEL: "true"})
    return {
        "cluster_version": getattr(ver, "version", None) or getattr(ver, "build", str(ver)),
        "managed_machines": len(machines),
        "managed_disks": len(disks),
        "managed_points": len(points),
        "pool": str(pool)[:300],
    }


async def reconcile(
    client: virtax.AsyncClient,
    *,
    op_id: str | None = None,
    apply: bool = False,
    min_age_minutes: int = 15,
) -> dict:
    """Finds orphaned temporary OpenVault resources and cleans them safely.
    Never touches PERMANENT_ROLES (warm points, base image, restored VMs/disks) or attached disks."""
    now = datetime.now(timezone.utc)
    report = {"dry_run": not apply, "mover_vms": [], "copy_disks": [], "temp_points": [], "warnings": [], "skipped_attached": []}

    q = {BASE_LABEL: "true"}
    if op_id:
        q["openvault.io/op"] = op_id

    def age_of(obj) -> float:
        return (now - obj.made).total_seconds() / 60.0 if obj.made else 9999.0

    def in_age_scope(obj) -> bool:
        return bool(op_id) or age_of(obj) >= min_age_minutes

    def is_temp_mover(m) -> bool:
        role = m.labels.get(ROLE_LABEL, "")
        return role not in PERMANENT_ROLES and role != "restored-vm"

    def is_temp_point(p) -> bool:
        role = p.labels.get(ROLE_LABEL, "")
        return role not in PERMANENT_ROLES and role != "warm-point"

    def is_temp_disk(d) -> bool:
        return d.labels.get(ROLE_LABEL, "") in ("copy", "mover-boot", "target-disk")

    machines = await client.machine.list(labels=q)
    disks = await client.disk.list(labels=q)
    points = await client.point.list(labels=q)

    for m in machines:
        if not is_temp_mover(m) or not in_age_scope(m):
            continue
        report["mover_vms"].append({"id": m.id, "role": m.labels.get(ROLE_LABEL), "phase": m.phase, "age_min": round(age_of(m), 1)})
        if apply:
            res = await remove_mover_vm_full(client, m.id, [], [])
            report["warnings"].extend(res.get("warnings", []))

    for p in points:
        if not is_temp_point(p) or not in_age_scope(p):
            continue
        report["temp_points"].append({"id": p.id, "role": p.labels.get(ROLE_LABEL)})
        if apply:
            try:
                await remove_point_safe(client, p.id)
            except Exception as e:
                report["warnings"].append(f"point {p.id} remove failed: {e}")

    for d in disks:
        if not is_temp_disk(d) or not in_age_scope(d):
            continue
        attached = await client.machine.list(disk=d.id)
        if attached:
            report["skipped_attached"].append(d.id)
            continue
        report["copy_disks"].append({"id": d.id, "role": d.labels.get(ROLE_LABEL)})
        if apply:
            try:
                await remove_disk_safe(client, d.id)
            except Exception as e:
                report["warnings"].append(f"disk {d.id} remove failed: {e}")

    if apply:
        # Final verification from cluster state, using the exact same scope rules as cleanup.
        remaining_d = []
        for d in await client.disk.list(labels=q):
            if not is_temp_disk(d) or not in_age_scope(d):
                continue
            holders = await client.machine.list(disk=d.id)
            if not holders:
                remaining_d.append(d.id)
        remaining_m = [m.id for m in await client.machine.list(labels=q) if is_temp_mover(m) and in_age_scope(m)]
        remaining_p = [p.id for p in await client.point.list(labels=q) if is_temp_point(p) and in_age_scope(p)]
        report["remaining_after_cleanup"] = {"disks": remaining_d, "machines": remaining_m, "points": remaining_p}

    return report
