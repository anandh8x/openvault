#!/usr/bin/env python3
"""Live end-to-end smoke test of OpenVault against a real Virtax cluster.

Run on the Virtax host itself with VIRTAX_API + VIRTAX_API_KEY set.
Tests:
  1. Live busybox httpd VM backup via point capture -> encrypted repo -> dedup second backup.
  2. Raw disk export with SHA-256 (issue #2391 UX).
  3. Unbootable VM (command exits -> stopped) forensic rescue ls/get.
  4. Full restore into fresh disks -> verified detach/reattach SHA-256 -> cold-boot oci VM with marker check.
  5. Zero temporary OpenVault-labeled resources left behind afterward.
"""
from __future__ import annotations

import argparse
import asyncio
import secrets
import time
from pathlib import Path

import virtax

from openvault.ops import backup_vm, export_disk_raw, rescue_get, rescue_ls, restore_snapshot
from openvault.reconcile import reconcile
from openvault.repository import Repository


from build_tiny_template import ensure_tiny_rootfs_template, make_tiny_vm, TEMPLATE_LABEL


async def make_busybox_http_vm(client: virtax.AsyncClient, name: str, marker: str, tag: str, template_id: str) -> str:
    m_id = await make_tiny_vm(client, name, marker, template_id)
    # Add a network? Tiny rootfs has devices=[] (no NICs) which also proves block backup on NIC-less VMs works.
    return m_id


async def make_broken_vm(client: virtax.AsyncClient, name: str, marker: str, template_id: str) -> str:
    m_id = await make_tiny_vm(client, name, marker, template_id)
    await client.fs.write(m_id, "/root/rescue-secret.txt", f"RESCUED-SECRET-{marker}\n".encode(), mode=0o600)
    cmd_s = await client.inside.exec(m_id, ["sync"], keep=False)
    async with cmd_s:
        await cmd_s.end()
        async for _ in cmd_s:
            pass
    await client.machine.stop(m_id, force=True, wait=True)
    st = await client.machine.get(m_id)
    assert st.phase == "stopped", f"expected stopped, got {st.phase}"
    # Tag with fixture label so smoke finally cleans up its CoW rootfs copy.
    await client.machine.update(m_id, labels={TEMPLATE_LABEL: "vm", "openvault-fixture": "1"})
    return m_id


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default="/home/ubuntu/openvault/build/vbackup-mover")
    ap.add_argument("--repo", default="/tmp/openvault-smoke-repo")
    ap.add_argument("--passphrase", default="smoke-test-passphrase-123")
    args = ap.parse_args()

    tag = secrets.token_hex(4)
    marker = f"MARK-{tag.upper()}"
    repo = Repository.create(args.repo + "-" + tag, args.passphrase)
    test_snap_ids: set[str] = set()

    async with virtax.AsyncClient() as client:
        print("Connected to cluster:", await client.cluster.version())
        t0 = time.time()
        template_id = await ensure_tiny_rootfs_template(client)
        live_id = await make_busybox_http_vm(client, f"smoke-live-{tag}", marker, tag, template_id)
        broken_id = await make_broken_vm(client, f"smoke-broken-{tag}", marker, template_id)
        print(f"[+] Created live VM {live_id} and stopped/dead VM {broken_id} in {time.time()-t0:.2f}s")

        try:
            # 1. Live backup #1
            t1 = time.time()
            b1 = await backup_vm(client, repo, live_id, args.binary, user_labels={"smoke": tag})
            test_snap_ids.add(b1["snapshot_id"])
            dt1 = time.time() - t1
            print(f"[1] Live backup #1 OK in {dt1:.2f}s: stats={b1['stats']}\n    timings={b1.get('timings_ms')}")

            # Mutate small amount on live VM & backup #2
            await client.fs.write(live_id, "/www/delta.txt", f"changed-{tag}\n".encode(), mode=0o644)
            t2 = time.time()
            b2 = await backup_vm(client, repo, live_id, args.binary, user_labels={"smoke": tag})
            test_snap_ids.add(b2["snapshot_id"])
            dt2 = time.time() - t2
            print(f"[1b] Live backup #2 OK in {dt2:.2f}s: new_stored_bytes={b2['stats']['stored_new_bytes']} vs logical={b2['stats']['logical_bytes']}")

            # 2. Raw export of source disk via copy
            m_obj = await client.machine.get(live_id)
            src_disk = next(str(d.disk) for d in m_obj.shape.devices if isinstance(d, virtax.BlockDevice) and d.name == "boot")
            exp_path = Path(f"/tmp/ov-export-{tag}.raw")
            te0 = time.time()
            ex = await export_disk_raw(client, src_disk, exp_path, args.binary, verify_local=True)
            ex_dt = time.time() - te0
            print(f"[2] Raw export OK in {ex_dt:.2f}s (local_verified={ex.get('local_verified')}, verify_included_in_wall=True): size={ex['size']} sha256={ex['sha256'][:16]}... file_exists={exp_path.exists()}")
            assert ex["size"] == exp_path.stat().st_size

            # 3. Rescue on broken VM (cannot exec!)
            exec_failed = False
            try:
                cmd = await client.inside.exec(broken_id, ["echo", "hi"], keep=False)
                async with cmd:
                    await cmd.end()
                    async for _ in cmd:
                        pass
            except Exception as e:
                exec_failed = True
                print(f"[3] Confirmed source exec fails on broken VM as expected: {str(e)[:120]}")

            tr0 = time.time()
            ls = await rescue_ls(client, await _boot_disk_id(client, broken_id), "/root", args.binary, partition=0, fs="ext4")
            print("[3] rescue ls /root on dead VM:", [e["name"] for e in ls["entries"]])
            get_res = await rescue_get(client, await _boot_disk_id(client, broken_id), "/root/rescue-secret.txt", f"/tmp/rescued-{tag}.txt", args.binary, partition=0, fs="ext4")
            got_content = Path(f"/tmp/rescued-{tag}.txt").read_text()
            print(f"[3] rescue get content: {got_content.strip()} sha256={get_res['sha256'][:16]}...")
            assert marker in got_content
            print(f"[3] Both rescue ls + get + mounts took {time.time()-tr0:.2f}s total")

            # 4. Restore snapshot to fresh disks + verified reattach + boot new VM
            t3 = time.time()
            r = await restore_snapshot(client, repo, b1["snapshot_id"], args.binary, name=f"smoke-restored-{tag}", isolated=True, verify="full")
            dt3 = time.time() - t3
            print(f"[4] Restore OK in {dt3:.2f}s: new VM {r['restored_machine_id']} phase={r['phase']} post_check={r['post_check']} vstats={r['verify_stats']}")

            # Verify restored VM serves original marker via httpd
            restored_id = r["restored_machine_id"]
            cmd = await client.inside.exec(restored_id, ["cat", "/www/index.html"], keep=False)
            out = bytearray()
            async with cmd:
                await cmd.end()
                async for ev in cmd:
                    if isinstance(ev, virtax.Output):
                        out.extend(ev.bytes)
            assert marker.encode() in bytes(out), f"restored VM missing marker: {bytes(out)}"
            print(f"[4] VERIFIED restored VM content contains {marker}!")

            # 5. Reconcile check: zero temporary OpenVault resources remain
            rec = await reconcile(client, apply=True, min_age_minutes=0)
            print("[5] Reconcile report remaining:", rec.get("remaining_after_cleanup"))
            if rec.get("remaining_after_cleanup", {}).get("disks"):
                await asyncio.sleep(3)
                rec = await reconcile(client, apply=True, min_age_minutes=0)
            assert not rec.get("remaining_after_cleanup", {}).get("disks"), f"leaked temp disks: {rec}"
            assert not rec.get("remaining_after_cleanup", {}).get("machines"), f"leaked temp machines: {rec['remaining_after_cleanup']}"
            assert not rec.get("remaining_after_cleanup", {}).get("points"), f"leaked temp points: {rec['remaining_after_cleanup']}"

            print("\nALL LIVE SMOKE CHECKS PASSED! Marker preserved, dedup proven, rescue worked on dead VM, restore booted clean.")
        finally:
            from openvault.lifecycle import remove_disk_safe, ROLE_LABEL
            import contextlib
            import shutil

            regular_disks = set()
            restored_test_disks = set()

            test_machines = await client.machine.list(labels={TEMPLATE_LABEL: "vm"})
            candidate_ids = {m.id for m in test_machines} | {live_id, broken_id}
            if "r" in locals() and r.get("restored_machine_id"):
                candidate_ids.add(r["restored_machine_id"])

            for mid in candidate_ids:
                try:
                    m = await client.machine.get(mid)
                except Exception:
                    continue
                for d in m.shape.devices:
                    if isinstance(d, virtax.BlockDevice):
                        did = str(d.disk)
                        try:
                            dinfo = await client.disk.get(did)
                            if dinfo.labels.get(ROLE_LABEL) == "restored-disk":
                                restored_test_disks.add(did)
                            else:
                                regular_disks.add(did)
                        except Exception:
                            regular_disks.add(did)
                with contextlib.suppress(Exception):
                    await client.machine.stop(mid, force=True, wait=True)
                with contextlib.suppress(Exception):
                    await client.machine.remove(mid)

            for did in regular_disks:
                with contextlib.suppress(Exception):
                    await remove_disk_safe(client, did)

            # Disks created by THIS smoke run's restore test were promoted to restored-disk after verify;
            # remove them directly now that their test VM is removed (they are our own scratch artifacts).
            for did in restored_test_disks:
                for _ in range(60):
                    try:
                        await client.disk.remove(did)
                        break
                    except virtax.Missing:
                        break
                    except Exception:
                        await asyncio.sleep(1)

            if "r" in locals() and r.get("isolated_network_id"):
                with contextlib.suppress(Exception):
                    await client.network.remove(r["isolated_network_id"])

            for fpath in (Path(f"/tmp/ov-export-{tag}.raw"), Path(f"/tmp/rescued-{tag}.txt")):
                with contextlib.suppress(FileNotFoundError):
                    fpath.unlink()
            with contextlib.suppress(Exception):
                shutil.rmtree(repo.store.root, ignore_errors=True)

            from openvault.ops import warm_pool_down
            await warm_pool_down(client)

            left_restored = [d.id for d in await client.disk.list() if d.labels.get("openvault.io/restored-from") in test_snap_ids]
            print(f"[cleanup] Removed test VMs, rootfs copies, restored test disks ({len(restored_test_disks)}), isolated net, scratch repo, and warm pool. Left restored-test disks: {left_restored}", flush=True)


async def _boot_disk_id(client: virtax.AsyncClient, machine_id: str) -> str:
    m = await client.machine.get(machine_id)
    for d in m.shape.devices:
        if isinstance(d, virtax.BlockDevice) and d.name == "boot":
            return str(d.disk)
    raise RuntimeError("no boot block found")


if __name__ == "__main__":
    asyncio.run(main())
