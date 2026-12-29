import pytest
import virtax

from openvault import vault_pb2 as pb
from openvault.crypto import CHUNK_SIZE
from openvault.lifecycle import create_idempotent, labels_for
from openvault.repository import Repository
from openvault.spec import build_restore_create_kwargs
from openvault.transfer import backup_disk_stream, hash_mover_disk, restore_disk_stream, sha_matches


class FakeMoverMC:
    def __init__(self, storage: bytearray):
        self.storage = storage
        self.discarded_requests = []
        self.writes = []

    async def call(self, op, **fields):
        if op == pb.READ:
            off, ln = fields["offset"], fields["length"]
            piece = bytes(self.storage[off : off + ln])
            assert len(piece) == ln
            if piece == b"\x00" * len(piece):
                return pb.Reply(zero=True, length=ln)
            return pb.Reply(zero=False, data=piece, length=ln)
        if op == pb.WRITE:
            data = fields["data"]
            off = fields["offset"]
            self.storage[off : off + len(data)] = data
            self.writes.append((off, len(data)))
            return pb.Reply(size=len(data))
        if op == pb.ZERO:
            off, ln = fields["offset"], fields["length"]
            self.storage[off : off + ln] = b"\x00" * ln
            self.discarded_requests.append((off, ln))
            return pb.Reply(method="discard", size=ln)
        if op == pb.SCAN:
            off = fields["offset"]
            span = min(fields["length"], len(self.storage) - off)
            out = []
            for idx_off in range(0, span, 262144):
                piece = bytes(self.storage[off + idx_off : off + idx_off + min(262144, span - idx_off)])
                if piece and piece != b"\x00" * len(piece):
                    out.append(pb.SparseChunk(index=(off + idx_off) // 262144, raw_len=len(piece), data=piece))
            return pb.Reply(size=span, chunks=out)
        if op == pb.HASH:
            import hashlib
            sz = min(len(self.storage), fields.get("expected_size") or len(self.storage))
            return pb.Reply(data=hashlib.sha256(bytes(self.storage[:sz])).digest(), size=sz)
        if op == pb.SYNC:
            return pb.Reply()
        raise ValueError(op)


@pytest.mark.asyncio
async def test_full_backup_restore_hash_cycle_in_memory(tmp_path):
    size = 3 * CHUNK_SIZE * 4 + 12345
    src = bytearray(size)
    src[100:500] = b"A" * 400
    off = CHUNK_SIZE
    src[off : off + 100] = b"B" * 100
    span_bytes = (bytes(range(256)) * 19)[:4700]
    src[2 * 1024 * 1024 + 300 : 2 * 1024 * 1024 + 5000] = span_bytes
    assert len(src) == size

    tgt = bytearray(b"\xEE" * size)  # Simulate preformatted Disk/Create ext4 garbage
    mc_src = FakeMoverMC(src)
    mc_tgt = FakeMoverMC(tgt)

    repo = Repository.create(tmp_path / "repo", "pw-engine-test")

    entry, st1 = await backup_disk_stream(mc_src, "h1", size, repo, set())
    assert entry["size"] == size and st1["chunks_uploaded_new"] > 0

    # Re-backup with a warm verified known set skips uploads
    known = {c for c in entry["chunks"] if c is not None}
    _, st2 = await backup_disk_stream(mc_src, "h1", size, repo, known)
    assert st2["chunks_uploaded_new"] == 0

    repo.commit_snapshot(
        {
            "snapshot_id": "snap-test-1",
            "created_at": "2026-12-27T23:00:00+00:00",
            "source": {"machine_name": "t", "kind": "oci"},
            "disks": [entry],
            "stats": st1,
        }
    )

    await restore_disk_stream(mc_tgt, "h2", size, entry, repo)
    assert mc_tgt.discarded_requests, "expected zero spans discarded via mover"
    got_sha = await hash_mover_disk(mc_tgt, "h3", size)
    assert sha_matches(got_sha, entry["sha256"])
    assert bytes(mc_tgt.storage) == bytes(src)


@pytest.mark.asyncio
async def test_create_idempotent_outcome_unknown_adopts_existing_without_duplicate():
    labels = labels_for("op-abc", "copy", slot="boot")
    store: list = []
    create_calls = 0

    async def fake_list(q):
        return [x for x in store if all(x["labels"].get(k) == v for k, v in q.items())]

    async def create_but_response_lost():
        nonlocal create_calls
        create_calls += 1
        store.append({"id": "dsk_created_once", "labels": dict(labels), "size": 4096})
        raise virtax.Unavailable(virtax.OutcomeUnknown("leader majority lost mid-reply"), "unavailable")

    res = await create_idempotent(fake_list, create_but_response_lost, labels)
    assert res["id"] == "dsk_created_once"
    assert create_calls == 1, "must adopt via labels rather than issuing a duplicate create"
    assert len(store) == 1


@pytest.mark.asyncio
async def test_create_idempotent_outcome_unknown_creates_when_absent():
    labels = labels_for("op-def", "target-disk", slot="boot")
    store: list = []
    create_calls = 0

    async def fake_list(q):
        return [x for x in store if all(x["labels"].get(k) == v for k, v in q.items())]

    async def fail_first_then_create():
        nonlocal create_calls
        create_calls += 1
        if create_calls == 1:
            raise virtax.Unavailable(virtax.OutcomeUnknown("not applied"), "unavailable")
        obj = {"id": "dsk_ok", "labels": dict(labels), "size": 4096}
        store.append(obj)
        return obj

    res = await create_idempotent(fake_list, fail_first_then_create, labels)
    assert res["id"] == "dsk_ok"
    assert create_calls == 2  # failed attempt + one retry after label list proved absent
    assert len(store) == 1


def test_restore_kwargs_oci_and_efi_and_keywords():
    src = {
        "kind": "oci",
        "cpus": 2,
        "memory": 1073741824,
        "machine_name": "app",
        "run": {"command": ["/usr/bin/python3"], "args": ["-m", "app"], "workdir": "/srv"},
        "env_plain": {"APP_ENV": "prod"},
        "env_secret_refs": {},
        "secret_files": [],
        "env_from": [],
        "networks": [{"device_name": "eth0", "network_id": "net_1", "egress": True}],
        "blocks": {"boot": {"name": "boot", "mount_at": None}, "data": {"name": "data", "mount_at": "/data"}},
        "user_labels": {},
        "tags": [],
    }
    start, kw = build_restore_create_kwargs(
        src, {"boot": "dsk_newboot", "data": "dsk_newdata"}, name_override="restored", block_order=["boot", "data"]
    )
    assert isinstance(start, virtax.FromOci)
    assert kw["command"] == ["/usr/bin/python3"]
    names = [d.name for d in kw["devices"]]
    assert "data" in names and "eth0" not in names

    src_efi = dict(src, kind="efi", run={})
    estart, ekw = build_restore_create_kwargs(src_efi, {"boot": "dsk_efi"}, name_override="efi-restored")
    assert isinstance(estart, virtax.FromEfi)
    assert "command" not in ekw and "env" not in ekw

    u = virtax.UsesService(service="vbackup", config={"role": "x"})
    assert u.service == "vbackup"
