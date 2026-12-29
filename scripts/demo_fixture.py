#!/usr/bin/env python3
"""Deterministic on-camera / reproducible demo fixture for OpenVault.

Subcommands (run on the Virtax host with VIRTAX_API and VIRTAX_API_KEY set):
  python scripts/demo_fixture.py setup
      Creates a fresh 1 GiB tiny BusyBox VM `openvault-demo-vm` with a known secret file
      (/etc/demo-secret.txt) and ~8 MiB data file, initializes a clean repository on Host A,
      and writes `~/ov-demo-vars.sh` with VM_ID / DISK_ID exports for short CLI commands.

  python scripts/demo_fixture.py destroy
      Simulates disaster on Cluster A: stops & removes the fixture VM, removes its pool disks
      and any points, and verifies via API (`Missing`) that they are GONE.

  python scripts/demo_fixture.py verify-restored MACHINE_ID
      Runs inside a restored VM via Inside/exec and checks /etc/demo-secret.txt byte-for-byte.
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import os
import secrets
import shutil
from pathlib import Path

import virtax

from openvault.lifecycle import remove_point_safe, remove_disk_safe
from openvault.repository import Repository

TEMPLATE_LABEL = "openvault-demo-template"
FIXTURE_LABEL = "openvault-demo-fixture"
DEMO_SECRET = "DEMO-SECRET-KEY-42: OpenVault recovered this exact file after total Cluster A loss.\n"
VARS_FILE = Path("/home/ubuntu/ov-demo-vars.sh")
PASS_FILE = Path("/home/ubuntu/.ov-dr-pass")


async def client() -> virtax.AsyncClient:
    api_key = os.environ.get("VIRTAX_API_KEY") or (Path.home() / ".openvault-api-key").read_text().strip()
    return virtax.AsyncClient(api=os.environ.get("VIRTAX_API", "10.255.255.251"), proof=api_key)


async def sh_exec(c: virtax.AsyncClient, mid: str, argv: list[str]) -> str:
    cmd = await c.inside.exec(mid, argv, keep=False)
    out = bytearray()
    async with cmd:
        await cmd.end()
        async for ev in cmd:
            if isinstance(ev, virtax.Output):
                out.extend(ev.bytes)
    return out.decode(errors="replace")


def ensure_passphrase() -> None:
    if not PASS_FILE.exists():
        PASS_FILE.write_text("ov-demo-" + secrets.token_hex(16))
        PASS_FILE.chmod(0o600)


async def cleanup_previous_fixtures(c: virtax.AsyncClient) -> None:
    for m in await c.machine.list(labels={FIXTURE_LABEL: "1"}):
        dids = [str(d.disk) for d in m.shape.devices if isinstance(d, virtax.BlockDevice)]
        with contextlib.suppress(Exception):
            await c.machine.stop(m.id, force=True, wait=True)
        with contextlib.suppress(Exception):
            await c.machine.remove(m.id)
        for did in dids:
            with contextlib.suppress(Exception):
                await remove_disk_safe(c, did)
        for p in await c.point.list(of=m.id):
            with contextlib.suppress(Exception):
                await remove_point_safe(c, p.id)


async def cmd_setup() -> None:
    import build_tiny_template as bt

    ensure_passphrase()
    pw = PASS_FILE.read_text().strip()
    repo_a = "/home/ubuntu/ov-demo-repo-a"
    repo_b = "/home/ubuntu/ov-demo-repo-b"
    async with await client() as c:
        await cleanup_previous_fixtures(c)
        tid = await bt.ensure_tiny_rootfs_template(c)
        marker = "OPENVAULT-DEMO-" + secrets.token_hex(3).upper()
        mid = await bt.make_tiny_vm(c, "openvault-demo-vm", marker, tid)
        # Label fixture for clean lifecycle targeting (make_tiny_vm sets template label).
        await c.machine.update(mid, labels={FIXTURE_LABEL: "1", TEMPLATE_LABEL: "vm", "openvault-fixture": "1"})
        await c.fs.write(mid, "/etc/demo-secret.txt", DEMO_SECRET.encode(), mode=0o600)
        await c.fs.write(mid, "/www/app-data.bin", (marker.encode() * 600000), mode=0o644)
        await sh_exec(c, mid, ["sync"])
        m = await c.machine.get(mid)
        did = next(str(d.disk) for d in m.shape.devices if isinstance(d, virtax.BlockDevice) and d.name == "boot")

        shutil.rmtree(repo_a, ignore_errors=True)
        Repository.create(repo_a, pw)

        VARS_FILE.write_text(
            f"export VM_ID={mid}\n"
            f"export DISK_ID={did}\n"
            f"export REPO_A={repo_a}\n"
            f"export REPO_B={repo_b}\n"
            f"export PASS_FILE={PASS_FILE}\n"
        )
        print(f"Fixture VM running on Cluster A: {mid}")
        print(f"Boot disk ID: {did}")
        print(f"Secret file: /etc/demo-secret.txt -> {DEMO_SECRET.strip()}")
        print(f"Fresh repo initialized: {repo_a} (passphrase file: {PASS_FILE})")
        print(f"Saved shell vars to {VARS_FILE} — run: source {VARS_FILE}")


async def cmd_destroy() -> None:
    async with await client() as c:
        targets = await c.machine.list(labels={FIXTURE_LABEL: "1"})
        if not targets and VARS_FILE.exists():
            for line in VARS_FILE.read_text().splitlines():
                if line.startswith("export VM_ID="):
                    with contextlib.suppress(Exception):
                        targets = [await c.machine.get(line.split("=", 1)[1])]
        assert targets, "no fixture VM found — run `demo_fixture.py setup` first"
        removed_vms, removed_disks = [], []
        for m in targets:
            dids = [str(d.disk) for d in m.shape.devices if isinstance(d, virtax.BlockDevice)]
            await c.machine.stop(m.id, force=True, wait=True)
            await c.machine.remove(m.id)
            removed_vms.append(m.id)
            for p in await c.point.list(of=m.id):
                await remove_point_safe(c, p.id)
            for did in dids:
                await remove_disk_safe(c, did, timeout=120)
                removed_disks.append(did)

        for mid in removed_vms:
            gone = False
            try:
                await c.machine.get(mid)
            except virtax.Missing:
                gone = True
            assert gone, f"{mid} still present!"

        left_disks = []
        for did in removed_disks:
            try:
                await c.disk.get(did)
            except virtax.Missing:
                continue
            left_disks.append(did)
        assert not left_disks, f"pool disks still present: {left_disks}"
        pts_left = await c.point.list()
        print("=" * 70)
        print(f"DISASTER ON CLUSTER A VERIFIED: {len(removed_vms)} source VM(s) DELETED, {len(removed_disks)} pool disk(s) DELETED.")
        print(f"Cluster A points remaining (all sources): {len(pts_left)}")
        print("=" * 70)


async def cmd_verify_restored(mid: str) -> None:
    async with await client() as c:
        text = await sh_exec(c, mid, ["cat", "/etc/demo-secret.txt"])
        assert text == DEMO_SECRET, f"secret mismatch! got {text!r}"
        print(f"File read from restored VM {mid} on Cluster B via Inside/exec:")
        print("  " + text.strip())
        print("BYTE-EXACT MATCH: True")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["setup", "destroy", "verify-restored"])
    ap.add_argument("machine_id", nargs="?")
    args = ap.parse_args()
    if args.action == "setup":
        asyncio.run(cmd_setup())
    elif args.action == "destroy":
        asyncio.run(cmd_destroy())
    else:
        assert args.machine_id, "verify-restored requires MACHINE_ID"
        asyncio.run(cmd_verify_restored(args.machine_id))


if __name__ == "__main__":
    main()
