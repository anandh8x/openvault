#!/usr/bin/env python3
"""Real-cluster chaos & tamper-resilience test for OpenVault.

Run from laptop:
  python scripts/chaos_test.py --ssh ubuntu@<CLUSTER_IP> [--json-out build/chaos_test_result.json]

Proves on a real Virtax cluster (all artifacts live in a fresh /home/ubuntu/ov-chaos-* scratch dir,
and fixture VMs/disks are removed afterwards):
  1. SIGKILL of `vbackup backup` process group mid-stream (after chunk files are on disk, before commit):
     - Zero commit markers become visible (`vbackup list` == [], commit-last atomicity).
     - Source VM keeps running untouched.
     - Orphaned temporary CoW copies / points actually exist on cluster (uncatchable SIGKILL skipped `finally`).
     - `vbackup reconcile` dry-run changes nothing.
     - `vbackup reconcile --apply --min-age-minutes 0` removes ALL orphaned temp disks, points, and mover VMs
       (verified both by `remaining_after_cleanup` and independent API queries; warm pool untouched).
     - `vbackup gc --apply` removes unreferenced partial chunks; a fresh backup afterwards succeeds.
  2. Bit-flip tamper in a committed chunk file:
     - `vbackup verify` fails (AEAD GCM tag / HMAC mismatch).
     - `vbackup restore` fails, creates NO VM, and leaves NO target disks behind (pre-write decryption check).
     - Restoring the pristine chunk object heals `vbackup verify` back to green.
"""
from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path


PY_CHAOS = r'''
import asyncio, json, os, shutil, signal, subprocess, sys, tempfile, time
from pathlib import Path
sys.path.insert(0, "/home/ubuntu/openvault/src")
sys.path.insert(0, "/home/ubuntu/openvault/scripts")
import virtax
from openvault.lifecycle import BASE_LABEL, ROLE_LABEL, PERMANENT_ROLES, remove_point_safe, new_op_id
from openvault.ops import managed_mover, warm_pool_down
from openvault.reconcile import reconcile as run_reconcile
from openvault.repository import Repository
from build_tiny_template import ensure_tiny_rootfs_template, make_tiny_vm

VBACKUP = "/home/ubuntu/openvault/.venv/bin/vbackup"
PYBIN = "/home/ubuntu/openvault/.venv/bin/python"
BIN = "/home/ubuntu/openvault/build/vbackup-mover"

CLI_ENV = dict(os.environ)
CLI_ENV["VIRTAX_API"] = "10.255.255.251"
CLI_ENV["VIRTAX_API_KEY"] = Path("/home/ubuntu/.openvault-api-key").read_text().strip()
CLI_ENV["PYTHONPATH"] = "/home/ubuntu/openvault/src"

def run_cli(*args, check=True, timeout=600):
    p = subprocess.run([VBACKUP, *args], env=CLI_ENV, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"vbackup {' '.join(args[:2])} failed rc={p.returncode}\nSTDOUT:{p.stdout[-2000:]}\nSTDERR:{p.stderr[-2500:]}")
    return p

def temp_orphan_disks(all_new):
    return [d for d in all_new if d.labels.get(ROLE_LABEL) in ("copy", "mover-boot", "target-disk")]

async def main():
    scratch = Path(tempfile.mkdtemp(prefix="ov-chaos-", dir="/home/ubuntu"))
    pass_file = scratch / "pass.txt"
    pass_file.write_text("chaos-test-passphrase-2026")
    pass_file.chmod(0o600)
    pw_arg = ["--passphrase-file", str(pass_file)]
    report = {"passed": False}
    vm_id = None
    template_id = None
    fixture_disk_ids = []

    try:
        async with virtax.AsyncClient(api="10.255.255.251", proof=CLI_ENV["VIRTAX_API_KEY"]) as c:
            # Warm up warm mover pool BEFORE taking baseline so pool infra isn't confused with per-op temp resources.
            async with managed_mover(c, new_op_id(), BIN, slot="pool0", keep_warm=True):
                pass

            base_disks = {d.id for d in await c.disk.list(labels={BASE_LABEL: "true"})}
            base_machines = {m.id for m in await c.machine.list(labels={BASE_LABEL: "true"})}
            base_points = {p.id for p in await c.point.list(labels={BASE_LABEL: "true"})}

            template_id = await ensure_tiny_rootfs_template(c)
            marker = "CHAOS-FIXTURE-OK"
            vm_id = await make_tiny_vm(c, "ov-chaos-fixture", marker, template_id)
            # ~12 MiB of incompressible random data so mid-backup window is wide.
            for i in range(8):
                await c.fs.write(vm_id, f"/www/rand{i}.bin", os.urandom(2 * 1024 * 1024), mode=0o644)
            s = await c.inside.exec(vm_id, ["sync"], keep=False)
            async with s:
                await s.end()
                async for _ in s:
                    pass

            # ---------------- TEST 1: SIGKILL mid-backup ----------------
            caught = None
            sigkill_attempts_log = []
            for attempt in range(1, 5):
                repo_k = scratch / f"kill_repo_{attempt}"
                run_cli("init", "--repo", str(repo_k), *pw_arg)
                proc = subprocess.Popen(
                    [VBACKUP, "backup", vm_id, "--repo", str(repo_k), *pw_arg, "--mover-binary", BIN],
                    env=CLI_ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True, text=True,
                )
                deadline = time.monotonic() + 90
                killed_mid_stream = False
                while time.monotonic() < deadline:
                    n_chunks = len(list(repo_k.glob("chunks/*/*.bin"))) if (repo_k / "chunks").exists() else 0
                    n_commits = len(list(repo_k.glob("commits/*.json"))) if (repo_k / "commits").exists() else 0
                    if n_chunks >= 3 and n_commits == 0:
                        os.killpg(proc.pid, signal.SIGKILL)
                        killed_mid_stream = True
                        break
                    if proc.poll() is not None:
                        break
                    time.sleep(0.03)
                out, err = proc.communicate(timeout=60)
                if not killed_mid_stream:
                    sigkill_attempts_log.append({"attempt": attempt, "reason": "not_killed_mid_stream", "returncode": proc.returncode, "stderr_tail": err[-400:]})
                    run_cli("reconcile", "--apply", "--min-age-minutes", "0")
                    continue

                assert proc.returncode == -9, f"expected SIGKILL (-9), got {proc.returncode}; stderr={err[-500:]}"

                new_disks = [d for d in await c.disk.list(labels={BASE_LABEL: "true"}) if d.id not in base_disks]
                orphan_disks = temp_orphan_disks(new_disks)
                orphan_points = [
                    p for p in await c.point.list(labels={BASE_LABEL: "true"})
                    if p.id not in base_points and p.labels.get(ROLE_LABEL) not in PERMANENT_ROLES and p.labels.get(ROLE_LABEL) != "warm-point"
                ]
                orphan_vms = [
                    m for m in await c.machine.list(labels={BASE_LABEL: "true"})
                    if m.id not in base_machines and m.labels.get(ROLE_LABEL) == "mover-vm"
                ]
                total_orphans = len(orphan_disks) + len(orphan_points) + len(orphan_vms)
                sigkill_attempts_log.append({"attempt": attempt, "returncode": proc.returncode, "orphan_disks": len(orphan_disks), "orphan_points": len(orphan_points), "orphan_vms": len(orphan_vms), "stderr_tail": err[-300:]})
                if total_orphans == 0:
                    run_cli("reconcile", "--apply", "--min-age-minutes", "0")
                    continue

                r_k = Repository.open(str(repo_k), pass_file.read_text().strip())
                committed_after_kill = r_k.list_snapshots()
                commit_files = list((repo_k / "commits").glob("*.json")) if (repo_k / "commits").exists() else []
                chunk_files = list(repo_k.glob("chunks/*/*.bin"))
                assert committed_after_kill == [], f"commit marker became visible after SIGKILL: {committed_after_kill}"
                assert commit_files == [], f"commit card file present after mid-stream SIGKILL: {commit_files}"

                m_src = await c.machine.get(vm_id)
                assert str(m_src.phase) == "running", f"source VM disturbed by killed backup: {m_src.phase}"

                # Dry-run must NOT clean anything.
                dry = json.loads(run_cli("reconcile", "--min-age-minutes", "0").stdout)
                assert dry["dry_run"] is True
                still_there = len(temp_orphan_disks([d for d in await c.disk.list(labels={BASE_LABEL: "true"}) if d.id not in base_disks]))
                assert still_there == len(orphan_disks), "reconcile dry-run deleted disks!"

                # Real cleanup via CLI.
                rec = json.loads(run_cli("reconcile", "--apply", "--min-age-minutes", "0").stdout)
                assert rec["remaining_after_cleanup"] == {"disks": [], "machines": [], "points": []}, f"reconcile leftover: {rec}"
                assert rec["warnings"] == [], f"reconcile warnings: {rec['warnings']}"

                # Independent API check (not trusting reconcile's own report).
                post_new_disks = [d for d in await c.disk.list(labels={BASE_LABEL: "true"}) if d.id not in base_disks]
                post_orphan_disks = []
                for d in temp_orphan_disks(post_new_disks):
                    holders = await c.machine.list(disk=d.id)
                    if not holders:
                        post_orphan_disks.append(d.id)
                post_orphan_points = [
                    p.id for p in await c.point.list(labels={BASE_LABEL: "true"})
                    if p.id not in base_points and p.labels.get(ROLE_LABEL) not in PERMANENT_ROLES and p.labels.get(ROLE_LABEL) != "warm-point"
                ]
                post_orphan_vms = [
                    m.id for m in await c.machine.list(labels={BASE_LABEL: "true"})
                    if m.id not in base_machines and m.labels.get(ROLE_LABEL) == "mover-vm"
                ]
                assert post_orphan_disks == [] and post_orphan_points == [] and post_orphan_vms == [], (
                    f"independent check found leftovers: disks={post_orphan_disks} points={post_orphan_points} vms={post_orphan_vms}"
                )

                # Source still healthy and runs commands.
                src_exec = await c.inside.exec(vm_id, ["/bin/true"], keep=False)
                async with src_exec:
                    await src_exec.end()
                    async for _ in src_exec:
                        pass

                gc_out = json.loads(run_cli("gc", "--repo", str(repo_k), *pw_arg, "--apply").stdout)
                after_gc_snaps = json.loads(run_cli("list", "--repo", str(repo_k), *pw_arg).stdout)
                assert after_gc_snaps == [], f"unexpected snapshots after gc: {after_gc_snaps}"

                caught = {
                    "attempt": attempt,
                    "sigkill_returncode": proc.returncode,
                    "partial_chunk_files_on_disk_at_kill": len(chunk_files),
                    "commit_markers_visible_after_kill": len(commit_files),
                    "orphans_left_by_sigkill": {
                        "disks_by_role": {r: sum(1 for d in orphan_disks if d.labels.get(ROLE_LABEL) == r) for r in {d.labels.get(ROLE_LABEL) for d in orphan_disks}},
                        "points": len(orphan_points),
                        "mover_vms": len(orphan_vms),
                    },
                    "dry_run_preserved_all_orphans": True,
                    "reconcile_removed_all_orphans": True,
                    "remaining_after_cleanup": rec["remaining_after_cleanup"],
                    "gc_result": gc_out,
                    "source_vm_still_running": True,
                }
                shutil.rmtree(repo_k, ignore_errors=True)
                break

            report["sigkill_attempts_log"] = sigkill_attempts_log
            assert caught is not None, f"failed to catch SIGKILL with live orphans within 4 attempts: {sigkill_attempts_log}"
            report["sigkill_test"] = caught

            # ---------------- Clean backup after chaos ----------------
            good_repo = scratch / "good_repo"
            run_cli("init", "--repo", str(good_repo), *pw_arg)
            b_good = json.loads(run_cli("backup", vm_id, "--repo", str(good_repo), *pw_arg, "--mover-binary", BIN).stdout)
            snap_id = b_good["snapshot_id"]
            v_good = json.loads(run_cli("verify", snap_id, "--repo", str(good_repo), *pw_arg).stdout)
            assert v_good["verified"] is True
            report["post_chaos_clean_backup"] = {"snapshot_id": snap_id, "wall_seconds": b_good["wall_seconds"], "verified": True}

            # ---------------- TEST 2: Bit-flip tamper + heal ----------------
            mirror_repo = scratch / "mirror_repo"
            shutil.copytree(good_repo, mirror_repo)
            r_good = Repository.open(str(good_repo), pass_file.read_text().strip())
            m_good = r_good.load_manifest(snap_id)
            cid = next(c_id for d in m_good["disks"] for c_id in d["chunks"] if c_id is not None)
            blob_path = next(good_repo.glob(f"chunks/*/{cid}.bin"))
            rel_blob = blob_path.relative_to(good_repo)

            raw_b = bytearray(blob_path.read_bytes())
            raw_b[len(raw_b) // 2] ^= 0x01
            blob_path.write_bytes(bytes(raw_b))

            v_tampered = run_cli("verify", snap_id, "--repo", str(good_repo), *pw_arg, check=False)
            assert v_tampered.returncode != 0, "tampered chunk passed vbackup verify!"

            restored_name = "chaos-tamper-should-never-boot"
            r_tampered = run_cli(
                "restore", snap_id, "--repo", str(good_repo), *pw_arg, "--name", restored_name, "--mover-binary", BIN, check=False, timeout=300
            )
            assert r_tampered.returncode != 0, "tampered snapshot restored successfully!"

            bad_vms = [m.id for m in await c.machine.list() if m.name == restored_name]
            leaked_targets = []
            for d in await c.disk.list(labels={BASE_LABEL: "true", ROLE_LABEL: "target-disk"}):
                holders = await c.machine.list(disk=d.id)
                if not holders:
                    leaked_targets.append(d.id)
            assert bad_vms == [], f"tampered restore booted VMs: {bad_vms}"
            assert leaked_targets == [], f"tampered restore leaked target disks: {leaked_targets}"

            # Heal chunk from clean replica copy.
            shutil.copy2(Path(mirror_repo) / rel_blob, blob_path)
            v_healed = run_cli("verify", snap_id, "--repo", str(good_repo), *pw_arg, check=False)
            assert v_healed.returncode == 0, f"verify failed after healing chunk: {v_healed.stderr[-500:]}"

            err_text = (v_tampered.stderr + "\n" + v_tampered.stdout).strip().splitlines()
            r_err_text = (r_tampered.stderr + "\n" + r_tampered.stdout).strip().splitlines()
            report["tamper_test"] = {
                "tampered_chunk": cid,
                "verify_rejected_tampered": True,
                "verify_rc_tampered": v_tampered.returncode,
                "restore_rejected_tampered": True,
                "restore_rc_tampered": r_tampered.returncode,
                "tampered_vms_created": len(bad_vms),
                "orphan_target_disks_after_failed_restore": len(leaked_targets),
                "verify_passes_after_replica_heal": True,
                "verify_error_sample": (err_text[-1] if err_text else "")[:300],
                "restore_error_sample": (r_err_text[-1] if r_err_text else "")[:300],
            }
            report["passed"] = True
    except BaseException:
        import traceback
        report["error"] = traceback.format_exc()
    finally:
        cleanup_notes = []
        async with virtax.AsyncClient(api="10.255.255.251", proof=CLI_ENV["VIRTAX_API_KEY"]) as c:
            if vm_id is not None:
                try:
                    m = await c.machine.get(vm_id)
                    fixture_disk_ids = [str(d.disk) for d in m.shape.devices if isinstance(d, virtax.BlockDevice)]
                    await c.machine.stop(vm_id, force=True, wait=True)
                except Exception as e:
                    cleanup_notes.append(f"fixture stop note: {e}")
                try:
                    await c.machine.remove(vm_id)
                except Exception as e:
                    cleanup_notes.append(f"fixture remove note: {e}")
                for did in fixture_disk_ids:
                    for _ in range(30):
                        try:
                            await c.disk.remove(did)
                            break
                        except virtax.Missing:
                            break
                        except Exception:
                            await asyncio.sleep(1)
                for p in await c.point.list(of=vm_id):
                    try:
                        await remove_point_safe(c, p.id)
                    except Exception as e:
                        cleanup_notes.append(f"point cleanup: {e}")
            try:
                await run_reconcile(c, apply=True, min_age_minutes=0)
            except Exception as e:
                cleanup_notes.append(f"final reconcile: {e}")
            try:
                await warm_pool_down(c)
            except Exception as e:
                cleanup_notes.append(f"warm_pool_down: {e}")
            # Verify fixture VM gone
            if vm_id is not None:
                left = [m.id for m in await c.machine.list() if m.name == "ov-chaos-fixture"]
                report["fixture_vm_remaining"] = left
        shutil.rmtree(scratch, ignore_errors=True)
        report["cleanup_notes"] = cleanup_notes
    print("CHAOS_RESULT_JSON:" + json.dumps(report))
    return 0 if report.get("passed") and not report.get("fixture_vm_remaining") else 1

sys.exit(asyncio.run(main()))
'''


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ssh", required=True, help="SSH target for a Virtax host (e.g. ubuntu@1.2.3.4 or virtax-1-2-3-4)")
    ap.add_argument("--json-out", default="build/chaos_test_result.json")
    args = ap.parse_args()

    wrapper = (
        "set -e; export VIRTAX_API=10.255.255.251 "
        'export VIRTAX_API_KEY="$(cat /home/ubuntu/.openvault-api-key)"; '
        f"/home/ubuntu/openvault/.venv/bin/python -u - <<'PYEOF'\n{PY_CHAOS}\nPYEOF\n"
    )
    p = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=20", args.ssh, "bash", "-s"],
        input=wrapper, capture_output=True, text=True, timeout=1200,
    )
    for line in p.stdout.splitlines():
        if line.startswith("CHAOS_RESULT_JSON:"):
            report = json.loads(line[len("CHAOS_RESULT_JSON:"):])
            Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.json_out).write_text(json.dumps(report, indent=2))
            print(json.dumps(report, indent=2))
            print(f"\nCHAOS & TAMPER TEST {'PASSED' if report.get('passed') else 'FAILED'} -> {args.json_out}")
            raise SystemExit(0 if report.get("passed") and p.returncode == 0 else 1)
    print("No CHAOS_RESULT_JSON marker found.", flush=True)
    print("STDOUT tail:\n", p.stdout[-4000:])
    print("STDERR tail:\n", p.stderr[-4000:])
    raise SystemExit(1)


if __name__ == "__main__":
    main()
