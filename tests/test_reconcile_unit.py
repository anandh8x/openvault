from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
import virtax

from openvault.lifecycle import labels_for
from openvault.reconcile import reconcile
from openvault.wire import TunnelPool


def make_obj(oid: str, labels: dict[str, str], age_min: float = 60.0, phase: str = "running", name: str = "x"):
    return SimpleNamespace(
        id=oid,
        name=name,
        labels=dict(labels),
        made=datetime.now(timezone.utc) - timedelta(minutes=age_min),
        phase=phase,
    )


class FakeMachineAPI:
    def __init__(self, machines, attachments):
        self.machines = {m.id: m for m in machines}
        self.attachments = attachments  # disk_id -> set of machine_ids
        self.removed = []

    async def list(self, labels=None, disk=None):
        if disk is not None:
            mids = self.attachments.get(disk, set())
            return [self.machines[m] for m in mids if m in self.machines]
        out = []
        for m in self.machines.values():
            if labels and any(m.labels.get(k) != v for k, v in labels.items()):
                continue
            out.append(m)
        return out

    async def get(self, mid):
        if mid not in self.machines:
            raise virtax.Missing(failure=virtax.NoSuchMachine(machine=mid), reason="missing")
        return self.machines[mid]

    async def stop(self, mid, **kw):
        self.machines[mid].phase = "stopped"
        return virtax.Arrived()

    async def remove(self, mid):
        for did, s in list(self.attachments.items()):
            s.discard(mid)
        del self.machines[mid]
        self.removed.append(mid)


class FakeDiskAPI:
    def __init__(self, disks):
        self.disks = {d.id: d for d in disks}
        self.removed = []

    async def list(self, labels=None):
        out = []
        for d in self.disks.values():
            if labels and any(d.labels.get(k) != v for k, v in labels.items()):
                continue
            out.append(d)
        return out

    async def get(self, did):
        if did not in self.disks:
            raise virtax.Missing(failure=virtax.NoSuchDisk(disk=did), reason="missing")
        return self.disks[did]

    async def remove(self, did):
        if did not in self.disks:
            raise virtax.Missing(failure=virtax.NoSuchDisk(disk=did), reason="missing")
        del self.disks[did]
        self.removed.append(did)


class FakePointAPI:
    def __init__(self, points):
        self.points = {p.id: p for p in points}
        self.removed = []

    async def list(self, labels=None):
        out = []
        for p in self.points.values():
            if labels and any(p.labels.get(k) != v for k, v in labels.items()):
                continue
            out.append(p)
        return out

    async def remove(self, pid):
        if pid not in self.points:
            raise virtax.Missing(failure=virtax.NoSuchPoint(point=pid), reason="missing")
        del self.points[pid]
        self.removed.append(pid)


class FakeClient:
    def __init__(self, machines, disks, points, attachments):
        self.machine = FakeMachineAPI(machines, attachments)
        self.disk = FakeDiskAPI(disks)
        self.point = FakePointAPI(points)
        self.cluster = SimpleNamespace(version=lambda: None, pool=lambda: None)


@pytest.mark.asyncio
async def test_reconcile_skips_permanent_and_attached_and_dry_run_preserves():
    disks = [
        make_obj("d_copy", labels_for("op1", "copy", "vb0")),
        make_obj("d_boot", labels_for("op1", "mover-boot", "m")),
        make_obj("d_poolboot", labels_for("pool", "mover-pool-boot", "pool0")),
        make_obj("d_poolvm", labels_for("pool", "mover-pool", "pool0")),
        make_obj("d_restored", labels_for("rs", "restored-disk", "vb0")),
        make_obj("d_attached_tgt", labels_for("op2", "target-disk", "vb0"), age_min=120),
    ]
    machines = [
        make_obj("m_mv", labels_for("op1", "mover-vm", "m")),
        make_obj("m_pool", labels_for("pool", "mover-pool", "pool0")),
        make_obj("m_rs", labels_for("rs", "restored-vm", "0")),
        make_obj("m_attacher", {"role": "user-vm"}),
    ]
    attachments = {"d_attached_tgt": {"m_attacher"}, "d_boot": set()}
    points = [
        make_obj("p_point", labels_for("op1", "point", "p0")),
        make_obj("p_warm", labels_for("w", "warm-point", "p0")),
    ]
    c = FakeClient(machines, disks, points, attachments)

    # Dry run: nothing deleted.
    dry = await reconcile(c, apply=False, min_age_minutes=15)
    assert dry["dry_run"] is True
    assert len(c.disk.disks) == 6 and len(c.machine.machines) == 4 and len(c.point.points) == 2

    # Apply with min_age_minutes=15 (all our temp objects are 60 min old).
    rep = await reconcile(c, apply=True, min_age_minutes=15)
    assert rep["remaining_after_cleanup"] == {"disks": [], "machines": [], "points": []}
    # Only pool infra, restored-vm, restored-disk, attached target-disk, and unattached mover_boot?
    # Note: d_boot attached to nothing in attachments, so removed. Attached d_attached_tgt skipped.
    assert set(c.disk.disks) == {"d_poolboot", "d_poolvm", "d_restored", "d_attached_tgt"}
    assert set(c.machine.machines) == {"m_pool", "m_rs", "m_attacher"}
    assert set(c.point.points) == {"p_warm"}


@pytest.mark.asyncio
async def test_reconcile_min_age_protects_young_temp_resources():
    disks = [make_obj("d_young_copy", labels_for("opY", "copy", "vb0"), age_min=0.2)]
    machines = [make_obj("m_young_mv", labels_for("opY", "mover-vm", "m"), age_min=0.2)]
    points = [make_obj("p_young_pt", labels_for("opY", "point", "p0"), age_min=0.2)]
    c = FakeClient(machines, disks, points, {})

    rep = await reconcile(c, apply=True, min_age_minutes=15)
    assert rep["mover_vms"] == [] and rep["copy_disks"] == [] and rep["temp_points"] == []
    assert len(c.disk.disks) == 1 and len(c.machine.machines) == 1 and len(c.point.points) == 1

    # With min_age_minutes=0 it cleans them (post-crash recovery).
    rep2 = await reconcile(c, apply=True, min_age_minutes=0)
    assert rep2["remaining_after_cleanup"] == {"disks": [], "machines": [], "points": []}
    assert len(c.disk.disks) == 0 and len(c.machine.machines) == 0 and len(c.point.points) == 0


@pytest.mark.asyncio
async def test_tunnel_pool_map_workers_cancels_siblings_on_error():
    mcs = [SimpleNamespace(idx=i) for i in range(4)]
    pool = TunnelPool(mcs)
    started = 0
    cleaned = 0

    async def worker(mc, job):
        nonlocal started, cleaned
        started += 1
        if job == 0:
            await asyncio.sleep(0.01)
            raise OSError(5, "simulated wire failure")
        try:
            await asyncio.sleep(30)
        except asyncio.CancelledError:
            cleaned += 1
            raise

    with pytest.raises(OSError, match="simulated wire failure"):
        await pool.map_workers(list(range(20)), worker)
    # Other in-flight jobs must have been cancelled & awaited (not running detached).
    assert cleaned >= 1
    assert started <= 4


@pytest.mark.asyncio
async def test_remove_point_safe_import_and_behavior(monkeypatch):
    from openvault.lifecycle import remove_point_safe as rps_lc
    from openvault.reconcile import remove_point_safe as rps_rec
    assert rps_lc is rps_rec

    class FakePtMissing:
        async def remove(self, pid):
            raise virtax.Missing(failure=virtax.NoSuchPoint(point=pid), reason="gone")

    assert await rps_lc(SimpleNamespace(point=FakePtMissing()), "p_missing") is False

    class FakePtConflict:
        def __init__(self):
            self.calls = 0
        async def remove(self, pid):
            self.calls += 1
            if self.calls < 3:
                raise virtax.Conflict(failure=virtax.DiskNotLetGo(disk="dsk_1", worker="w0"), reason="busy")

    import openvault.lifecycle as lc_mod
    async def no_sleep(_):
        return None
    monkeypatch.setattr(lc_mod.asyncio, "sleep", no_sleep)
    fp = FakePtConflict()
    assert await rps_lc(SimpleNamespace(point=fp), "p_busy") is True
    assert fp.calls == 3
