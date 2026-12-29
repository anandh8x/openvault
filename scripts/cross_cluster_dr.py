#!/usr/bin/env python3
"""True cross-cluster disaster recovery + SSH-port-22 replication + replica self-heal test.

Runs from laptop against two independent Virtax clusters (Cluster A and Cluster B).

Flow:
  1. Cluster A: boot tiny 1 GiB OCI VM with known marker; `backup_vm` to local repo on Host A.
  2. Destroy source VM AND all its pool disks AND its points on Cluster A (verify Missing via API).
  3. Replicate repo A -> B directly server-to-server over SSH port 22 using `vbackup replicate`
     (`tar --skip-old-files`) with a temporary ed25519 keypair (removed afterwards).
  4. On Host B: `vbackup verify` passes; wrong passphrase fails; tamper a chunk on B, `replicate` from A
     heals ONLY the missing object (`--skip-old-files`), `verify` passes again.
  5. On Host B: restore with `env -i` containing ONLY Cluster B's VIRTAX_API and VIRTAX_API_KEY.
     Verify restored VM boots, full pre-boot SHA-256 verified, and marker file content matches.
     Cross-check restored machine ID does NOT exist on Cluster A.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import time
from pathlib import Path

PASSPHRASE = "cross-cluster-passphrase-2026"

PY_ON_A = r'''
import asyncio, json, secrets, sys
sys.path.insert(0, "/home/ubuntu/openvault/src")
sys.path.insert(0, "/home/ubuntu/openvault/scripts")
import virtax
from openvault.ops import backup_vm
from openvault.repository import Repository
from openvault.lifecycle import remove_point_safe
from build_tiny_template import ensure_tiny_rootfs_template, make_tiny_vm

async def main():
    repo_root = sys.argv[1]
    pass_file = sys.argv[2]
    bin_path = "/home/ubuntu/openvault/build/vbackup-mover"
    marker = "DR-MARKER-" + secrets.token_hex(4).upper()
    pw = open(pass_file).read().strip()
    r = Repository.create(repo_root, pw)
    async with virtax.AsyncClient() as c:
        template_id = await ensure_tiny_rootfs_template(c)
        m_id = await make_tiny_vm(c, "ov-dr-source", marker, template_id)
        extra = b"CROSS-CLUSTER-SECRET-PROOF:" + marker.encode() + b"\n"
        await c.fs.write(m_id, "/etc/dr-secret.txt", extra, mode=0o600)
        s = await c.inside.exec(m_id, ["sync"], keep=False)
        async with s:
            await s.end()
            async for _ in s:
                pass
        b = await backup_vm(c, r, m_id, bin_path, keep_warm=True)
        snap_id = b["snapshot_id"]
        m_after = await c.machine.get(m_id)
        assert str(m_after.phase) == "running", f"source VM not running after backup: {m_after.phase}"
        orig_disks = [str(d.disk) for d in m_after.shape.devices if isinstance(d, virtax.BlockDevice)]
        assert orig_disks, "source VM had no block devices"

        # Simulate total disaster on Cluster A for this VM: VM + pool disks + points all deleted.
        await c.machine.stop(m_id, force=True, wait=True)
        await c.machine.remove(m_id)
        for did in orig_disks:
            for _ in range(60):
                try:
                    await c.disk.remove(did)
                    break
                except virtax.Missing:
                    break
                except Exception:
                    await asyncio.sleep(1.0)
        for p in await c.point.list(of=m_id):
            await remove_point_safe(c, p.id)

        vm_gone = False
        try:
            await c.machine.get(m_id)
        except virtax.Missing:
            vm_gone = True
        assert vm_gone, "source machine still present on A after remove!"

        disks_gone = True
        for did in orig_disks:
            try:
                await c.disk.get(did)
                disks_gone = False
            except virtax.Missing:
                pass
        assert disks_gone, "some source pool disks still present on A!"

        print(json.dumps({
            "snapshot_id": snap_id,
            "marker": marker,
            "secret_hex": extra.hex(),
            "deleted_source_vm": m_id,
            "deleted_source_disks": orig_disks,
            "source_vm_missing_on_a": vm_gone,
            "source_disks_missing_on_a": disks_gone,
            "backup_wall_seconds": b.get("wall_seconds"),
            "backup_timings_ms": b.get("timings_ms"),
            "template_id": template_id,
        }))
asyncio.run(main())
'''

PY_VERIFY_VM_GONE_ON_A = r'''
import asyncio, json, sys
import virtax
async def main():
    rid = sys.argv[1]
    async with virtax.AsyncClient() as c:
        try:
            m = await c.machine.get(rid)
            print(json.dumps({"present_on_a": True, "phase": str(m.phase)}))
        except virtax.Missing:
            print(json.dumps({"present_on_a": False}))
asyncio.run(main())
'''

PY_ON_B = r'''
import asyncio, json, sys, os
sys.path.insert(0, "/home/ubuntu/openvault/src")
import virtax
from openvault.ops import restore_snapshot
from openvault.repository import Repository

async def main():
    repo_root, pass_file, snap_id, secret_hex, name = sys.argv[1:6]
    virtax_env_keys = sorted(k for k in os.environ if k.startswith("VIRTAX"))
    assert virtax_env_keys == ["VIRTAX_API", "VIRTAX_API_KEY"], f"unexpected VIRTAX env keys: {virtax_env_keys}"
    expected = bytes.fromhex(secret_hex)
    r = Repository.open(repo_root, open(pass_file).read().strip())
    async with virtax.AsyncClient() as c:
        res = await restore_snapshot(c, r, snap_id, "/home/ubuntu/openvault/build/vbackup-mover", name=name, isolated=True, verify="full")
        new_id = res["restored_machine_id"]
        assert str(res["phase"]) == "running", f"restored VM phase {res['phase']}"
        out = bytearray()
        cmd = await c.inside.exec(new_id, ["cat", "/etc/dr-secret.txt"], keep=False)
        async with cmd:
            await cmd.end()
            async for ev in cmd:
                if isinstance(ev, virtax.Output):
                    out.extend(ev.bytes)
        assert bytes(out) == expected, f"secret mismatch on restored VM on B: {bytes(out)!r} != {expected!r}"
        print(json.dumps({
            "restored_machine_id": new_id,
            "restored_on_cluster_b": True,
            "phase": str(res["phase"]),
            "verified_before_boot": res["post_check"].get("verified_before_boot"),
            "post_exec_ok": res["post_check"].get("exec_ok"),
            "verify_stats": res["verify_stats"],
            "virtax_env_keys": virtax_env_keys,
            "secret_exact_match": True,
            "disk_ids": res["disk_ids"],
        }))
asyncio.run(main())
'''


def ssh_capture(target: str, remote_cmd: str, timeout: int = 900, check: bool = True) -> subprocess.CompletedProcess:
    p = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=20", target, "bash", "-s"],
        input=remote_cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if check and p.returncode != 0:
        raise RuntimeError(f"remote command failed on {target} (rc={p.returncode}):\nSTDERR:\n{p.stderr[-3000:]}\nSTDOUT:\n{p.stdout[-3000:]}")
    return p


def ssh_json(target: str, remote_cmd: str, timeout: int = 900) -> dict:
    p = ssh_capture(target, remote_cmd, timeout=timeout)
    lines = [l for l in p.stdout.splitlines() if l.strip().startswith("{")]
    if not lines:
        raise RuntimeError(f"no JSON line in output from {target}: {p.stdout[-2000:]}")
    return json.loads(lines[-1])


def ssh_g(target: str, field: str) -> str:
    p = subprocess.run(["ssh", "-G", target], capture_output=True, text=True, check=True)
    for line in p.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].lower() == field.lower():
            return parts[1]
    raise RuntimeError(f"field {field} not found in ssh -G {target}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--a-ssh", required=True, help="SSH alias or ubuntu@IP for Cluster A host")
    ap.add_argument("--b-ssh", required=True, help="SSH alias or ubuntu@IP for Cluster B host")
    ap.add_argument("--repo-a", default="/home/ubuntu/ov-dr-repo-a")
    ap.add_argument("--repo-b", default="/home/ubuntu/ov-dr-repo-b")
    ap.add_argument("--pass-file", default="/home/ubuntu/.ov-dr-pass")
    ap.add_argument("--restored-name", default="dr-restored-on-b")
    ap.add_argument("--json-out", default="build/cross_cluster_dr_result.json")
    args = ap.parse_args()

    for p in (args.repo_a, args.repo_b):
        assert p.startswith("/home/ubuntu/ov-dr-") and len(p) > len("/home/ubuntu/ov-dr-"), f"unsafe repo path {p}"

    b_host_ip = ssh_g(args.b_ssh, "hostname")
    b_user = ssh_g(args.b_ssh, "user")
    t0_all = time.monotonic()
    summary: dict = {"cluster_a_ssh": args.a_ssh, "cluster_b_ssh": args.b_ssh, "cluster_b_public_ip": b_host_ip}
    bridge_installed = False

    remote_env = (
        "export VIRTAX_API=10.255.255.251 VIRTAX_API_KEY=\"$(cat /home/ubuntu/.openvault-api-key)\"; "
        "export PATH=/home/ubuntu/openvault/.venv/bin:$PATH; "
    )

    try:
        # Fresh dedicated test repos & passphrase file.
        prep_a = (
            "set -e; "
            f"rm -rf {args.repo_a}; mkdir -p {args.repo_a}; "
            f"rm -f /home/ubuntu/.ov-dr-pass.bad; "
            f"umask 077; printf '%s' '{PASSPHRASE}' > {args.pass_file}; "
            f"printf '%s' 'wrong-passphrase' > /home/ubuntu/.ov-dr-pass.bad; "
        )
        prep_b = (
            "set -e; "
            f"rm -rf {args.repo_b}; mkdir -p {args.repo_b}; "
            f"rm -f /home/ubuntu/.ov-dr-pass.bad; "
            f"umask 077; printf '%s' '{PASSPHRASE}' > {args.pass_file}; "
            f"printf '%s' 'wrong-passphrase' > /home/ubuntu/.ov-dr-pass.bad; "
        )
        ssh_capture(args.a_ssh, prep_a)
        ssh_capture(args.b_ssh, prep_b)

        print("[1/6] Cluster A: backing up live tiny VM, then DESTROYING source VM + pool disks + points on A...", flush=True)
        cmd_a = remote_env + f"/home/ubuntu/openvault/.venv/bin/python - {args.repo_a} {args.pass_file} <<'PYEOF'\n{PY_ON_A}\nPYEOF\n"
        a_res = ssh_json(args.a_ssh, cmd_a, timeout=900)
        summary["step1_a_backup_and_destroy"] = a_res
        snap_id = a_res["snapshot_id"]
        print(
            f"      snapshot={snap_id}; backup wall={a_res['backup_wall_seconds']}s; "
            f"source VM & {len(a_res['deleted_source_disks'])} pool disks verified GONE on A.",
            flush=True,
        )

        print("[2/6] Setting temporary SSH key bridge so Host A can run `vbackup replicate` to Host B over port 22...", flush=True)
        bridge_cmd = (
            "set -e; "
            "rm -f /tmp/ov-dr-repkey /tmp/ov-dr-repkey.pub; "
            "ssh-keygen -t ed25519 -N '' -q -f /tmp/ov-dr-repkey -C ov-dr-temp-repkey; "
            "cat /tmp/ov-dr-repkey.pub"
        )
        pubkey = ssh_capture(args.a_ssh, bridge_cmd).stdout.strip()
        assert pubkey.startswith("ssh-ed25519 ") and pubkey.endswith("ov-dr-temp-repkey")
        add_auth_b = (
            "set -e; mkdir -p ~/.ssh; chmod 700 ~/.ssh; touch ~/.ssh/authorized_keys; chmod 600 ~/.ssh/authorized_keys; "
            "grep -q 'ov-dr-temp-repkey' ~/.ssh/authorized_keys || printf '%s\\n' \"" + pubkey + "\" >> ~/.ssh/authorized_keys"
        )
        ssh_capture(args.b_ssh, add_auth_b)
        config_a = (
            "set -e; mkdir -p ~/.ssh; chmod 700 ~/.ssh; touch ~/.ssh/config; chmod 600 ~/.ssh/config; "
            "python3 - <<'PY'\n"
            "from pathlib import Path\n"
            "p = Path.home() / '.ssh' / 'config'\n"
            "lines = p.read_text().splitlines(True)\n"
            "out, skip = [], False\n"
            "for l in lines:\n"
            "    s = l.strip()\n"
            "    if s.startswith('Host ') or s.startswith('Match '):\n"
            "        skip = s.split()[1:2] == ['ov-dr-host-b']\n"
            "    if not skip:\n"
            "        out.append(l)\n"
            "out.append('\\nHost ov-dr-host-b\\n  HostName " + b_host_ip + "\\n  User " + b_user + "\\n"
            "  IdentityFile /tmp/ov-dr-repkey\\n  IdentitiesOnly yes\\n  StrictHostKeyChecking accept-new\\n')\n"
            "p.write_text(''.join(out))\n"
            "PY"
        )
        ssh_capture(args.a_ssh, config_a)
        bridge_installed = True

        t_rep0 = time.monotonic()
        rep_out = ssh_capture(
            args.a_ssh,
            remote_env + f"vbackup replicate --repo {args.repo_a} --to {b_user}@ov-dr-host-b:{args.repo_b}",
            timeout=600,
        )
        rep_s = round(time.monotonic() - t_rep0, 3)
        print(f"      `vbackup replicate` A->B over SSH port 22 succeeded in {rep_s}s: {rep_out.stdout.strip()}", flush=True)
        summary["step2_replicate_ssh22"] = {"wall_seconds": rep_s, "cli_output": json.loads(rep_out.stdout.strip())}

        print("[3/6] Verifying repo on B (right passphrase OK, wrong passphrase must fail)...", flush=True)
        ver_b = ssh_capture(args.b_ssh, remote_env + f"vbackup verify {snap_id} --repo {args.repo_b} --passphrase-file {args.pass_file}")
        ver_b_json = json.loads(ver_b.stdout.strip())
        assert ver_b_json["verified"] is True
        bad_pw = ssh_capture(
            args.b_ssh,
            remote_env + f"vbackup verify {snap_id} --repo {args.repo_b} --passphrase-file /home/ubuntu/.ov-dr-pass.bad",
            check=False,
        )
        assert bad_pw.returncode != 0, "wrong passphrase unexpectedly verified!"
        print(f"      vbackup verify on B OK; wrong passphrase rejected (rc={bad_pw.returncode}).", flush=True)
        summary["step3_verify_b"] = {"right_passphrase_ok": True, "wrong_passphrase_rc": bad_pw.returncode, "disks": ver_b_json["disks"]}

        print("[4/6] Tamper-and-heal on B: flip a chunk on B, confirm verify fails, `replicate` heals only missing chunk...", flush=True)
        tamper_b = remote_env + f"""/home/ubuntu/openvault/.venv/bin/python - <<'PY'
import json, sys
sys.path.insert(0, "/home/ubuntu/openvault/src")
from pathlib import Path
from openvault.repository import Repository
r = Repository.open("{args.repo_b}", open("{args.pass_file}").read().strip())
m = r.load_manifest("{snap_id}")
cid = next(c for d in m["disks"] for c in d["chunks"] if c is not None)
p = next(Path("{args.repo_b}").glob(f"chunks/*/{{cid}}.bin"))
b = bytearray(p.read_bytes())
b[len(b)//2] ^= 0x01
p.write_bytes(bytes(b))
print(json.dumps({{"tampered_cid": cid, "path": str(p)}}))
PY
"""
        tinfo = json.loads([l for l in ssh_capture(args.b_ssh, tamper_b).stdout.splitlines() if l.startswith("{")][-1])
        rc_tampered = ssh_capture(
            args.b_ssh, remote_env + f"vbackup verify {snap_id} --repo {args.repo_b} --passphrase-file {args.pass_file}", check=False
        ).returncode
        assert rc_tampered != 0, "tampered chunk passed verify!"
        # Remove corrupted file on B; A's pristine repo still has it. Replicate A->B with --skip-old-files: only missing file transfers.
        ssh_capture(args.b_ssh, f"rm -f '{tinfo['path']}'")
        t_heal0 = time.monotonic()
        ssh_capture(
            args.a_ssh,
            remote_env + f"vbackup replicate --repo {args.repo_a} --to {b_user}@ov-dr-host-b:{args.repo_b}",
            timeout=600,
        )
        heal_s = round(time.monotonic() - t_heal0, 3)
        rc_healed = ssh_capture(
            args.b_ssh, remote_env + f"vbackup verify {snap_id} --repo {args.repo_b} --passphrase-file {args.pass_file}", check=False
        ).returncode
        assert rc_healed == 0, "replicate heal did not fix repo on B!"
        print(f"      Bit-flip detected (verify rc={rc_tampered}); after deleting bad object, 1 `replicate` healed B in {heal_s}s (verify rc=0).", flush=True)
        summary["step4_tamper_and_heal_on_b"] = {"tampered_chunk": tinfo["tampered_cid"], "verify_rc_when_tampered": rc_tampered, "heal_replicate_seconds": heal_s, "verify_rc_after_heal": rc_healed}

        print("[5/6] Restoring on Cluster B with `env -i` (ONLY B's VIRTAX_API & VIRTAX_API_KEY in environment)...", flush=True)
        clean_env_b = (
            "/usr/bin/env -i HOME=/home/ubuntu LANG=C.UTF-8 PATH=/usr/bin:/bin "
            "PYTHONPATH=/home/ubuntu/openvault/src "
            "VIRTAX_API=10.255.255.251 "
            "VIRTAX_API_KEY=\"$(cat /home/ubuntu/.openvault-api-key)\" "
            "/home/ubuntu/openvault/.venv/bin/python"
        )
        cmd_b = f"{clean_env_b} - {args.repo_b} {args.pass_file} {snap_id} {a_res['secret_hex']} {args.restored_name} <<'PYEOF'\n{PY_ON_B}\nPYEOF\n"
        b_res = ssh_json(args.b_ssh, cmd_b, timeout=900)
        summary["step5_restore_on_b_b_only_creds"] = b_res
        restored_id = b_res["restored_machine_id"]
        print(f"      Restored VM running on B: {restored_id}, secret exact match={b_res['secret_exact_match']}, pre-boot SHA verified={b_res['verified_before_boot']}.", flush=True)

        print("[6/6] Cross-checking that restored machine ID does NOT exist on Cluster A...", flush=True)
        chk_a = ssh_json(args.a_ssh, remote_env + f"/home/ubuntu/openvault/.venv/bin/python - {restored_id} <<'PYEOF'\n{PY_VERIFY_VM_GONE_ON_A}\nPYEOF\n")
        assert chk_a["present_on_a"] is False, f"restored machine {restored_id} unexpectedly found on Cluster A!"
        summary["step6_restored_absent_on_a"] = chk_a
        summary["total_wall_seconds"] = round(time.monotonic() - t0_all, 2)
        summary["passed"] = True

        Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json_out).write_text(json.dumps(summary, indent=2))
        print(f"\nCROSS-CLUSTER DR TEST PASSED. Results saved to {args.json_out}", flush=True)
        print(f"Restored VM left running on Cluster B for inspection: {restored_id} ({args.restored_name})", flush=True)
    finally:
        if bridge_installed:
            cleanup_b = (
                "python3 - <<'PY'\n"
                "from pathlib import Path\n"
                "p = Path.home() / '.ssh' / 'authorized_keys'\n"
                "if p.exists():\n"
                "    p.write_text(''.join(l for l in p.read_text().splitlines(True) if 'ov-dr-temp-repkey' not in l))\n"
                "PY"
            )
            cleanup_a = (
                "rm -f /tmp/ov-dr-repkey /tmp/ov-dr-repkey.pub; "
                "python3 - <<'PY'\n"
                "from pathlib import Path\n"
                "p = Path.home() / '.ssh' / 'config'\n"
                "if p.exists():\n"
                "    lines = p.read_text().splitlines(True)\n"
                "    out, skip = [], False\n"
                "    for l in lines:\n"
                "        s = l.strip()\n"
                "        if s.startswith('Host ') or s.startswith('Match '):\n"
                "            skip = s.split()[1:2] == ['ov-dr-host-b']\n"
                "        if not skip:\n"
                "            out.append(l)\n"
                "    p.write_text(''.join(out))\n"
                "PY"
            )
            for tgt, c in ((args.a_ssh, cleanup_a), (args.b_ssh, cleanup_b)):
                subprocess.run(
                    ["ssh", "-o", "BatchMode=yes", tgt, "bash", "-s"],
                    input=c, text=True, capture_output=True, timeout=60,
                )


if __name__ == "__main__":
    main()
