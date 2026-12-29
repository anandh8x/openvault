from __future__ import annotations

import asyncio
import getpass
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

import typer
import virtax
from rich.console import Console

from .crypto import CHUNK_SIZE
from .ops import (
    backup_vm,
    export_disk_raw,
    rescue_get,
    rescue_inspect,
    rescue_ls,
    restore_snapshot,
    warm_pool_down,
)
from .reconcile import doctor as run_doctor
from .reconcile import reconcile as run_reconcile
from .repository import Repository, chunk_key, raw_chunk_len

app = typer.Typer(name="vbackup", help="Off-cluster encrypted backups, cross-cluster DR, and dead-VM rescue for Virtax.")
rescue_app = typer.Typer(help="Forensic read-only inspection and file recovery from VM disks.")
app.add_typer(rescue_app, name="rescue")

console = Console(stderr=True)


def _default_mover_binary() -> str:
    env = os.environ.get("VBACKUP_MOVER_BIN")
    if env:
        return env
    found = shutil.which("vbackup-mover")
    if found:
        return found
    return str(Path.cwd() / "build" / "vbackup-mover")


def _passphrase(pass_file: str | None = None, env_name: str = "VBACKUP_PASSPHRASE") -> str:
    if pass_file:
        return Path(pass_file).read_text().strip()
    env_val = os.environ.get(env_name) or os.environ.get("VBACKUP_PASSPHRASE_FILE")
    if env_val and os.path.exists(env_val):
        return Path(env_val).read_text().strip()
    if os.environ.get(env_name):
        return os.environ[env_name]
    if sys.stdin.isatty():
        return getpass.getpass("Repository passphrase: ")
    raise typer.BadParameter("Passphrase required via --passphrase-file or VBACKUP_PASSPHRASE env")


def _open_repo(repo: str, pass_file: str | None) -> Repository:
    path = repo[7:] if repo.startswith("file://") else repo
    return Repository.open(path, _passphrase(pass_file))


def _emit(obj: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(obj, indent=2, default=str))
    else:
        print(json.dumps(obj, indent=2, default=str))


def _client(api: str | None, api_key: str | None) -> virtax.AsyncClient:
    kw = {}
    if api:
        kw["api"] = api
    if api_key:
        kw["proof"] = api_key
    return virtax.AsyncClient(**kw)


async def _resolve_disk_id(client: virtax.AsyncClient, disk_id: str | None, vm_id: str | None, block: str) -> str:
    if disk_id:
        return disk_id
    if vm_id:
        m = await client.machine.get(vm_id)
        for d in m.shape.devices:
            if isinstance(d, virtax.BlockDevice) and d.name == block:
                return str(d.disk)
        raise typer.BadParameter(f"machine {vm_id} has no block device named {block!r}")
    raise typer.BadParameter("provide DISK_ID argument or --vm MACHINE_ID")


# ---------------------------------------------------------------------------
# Top-level commands
# ---------------------------------------------------------------------------


@app.command("doctor")
def doctor_cmd(
    api: str | None = typer.Option(None, "--api"),
    api_key: str | None = typer.Option(None, "--api-key"),
    as_json: bool = typer.Option(False, "--json"),
):
    """Checks Virtax connectivity, version, and OpenVault-managed resource counts."""
    async def go():
        c = _client(api, api_key)
        async with c:
            return await run_doctor(c)

    _emit(asyncio.run(go()), as_json)


@app.command("init")
def init_cmd(
    repo: str = typer.Option(..., "--repo", help="Local repository directory (e.g. /var/lib/openvault/repo1 or file:///...)"),
    passphrase_file: str | None = typer.Option(None, "--passphrase-file"),
    api: str | None = typer.Option(None, "--api"),
    api_key: str | None = typer.Option(None, "--api-key"),
    as_json: bool = typer.Option(True, "--json/--pretty"),
):
    """Initializes a repository on local/NFS storage and verifies cluster connectivity."""
    path = repo[7:] if repo.startswith("file://") else repo
    r = Repository.create(path, _passphrase(passphrase_file))
    info = {"repo_root": str(r.store.root), "repo_id": r.crypto.repo_id, "chunk_size": CHUNK_SIZE}

    async def check():
        c = _client(api, api_key)
        async with c:
            return await run_doctor(c)

    info["cluster"] = asyncio.run(check())
    _emit(info, as_json)


@app.command("backup")
def backup_cmd(
    machine_id: str = typer.Argument(..., help="Source machine ID (mch_...)"),
    repo: str = typer.Option(..., "--repo"),
    passphrase_file: str | None = typer.Option(None, "--passphrase-file"),
    mode: str = typer.Option("auto", "--mode", help="auto | capture | copy"),
    sync_before: bool = typer.Option(True, "--sync-before/--no-sync-before"),
    keep_point: bool = typer.Option(False, "--keep-point", help="Retain warm in-pool point for local RAM fork"),
    label: list[str] = typer.Option([], "--label", help="User label k=v (repeatable)"),
    tag: list[str] = typer.Option([], "--tag", help="Tag (repeatable)"),
    mover_binary: str = typer.Option(None, "--mover-binary"),
    api: str | None = typer.Option(None, "--api"),
    api_key: str | None = typer.Option(None, "--api-key"),
):
    """Backs up a VM (live point capture or stopped CoW copy) to encrypted deduplicated repo."""
    labels = dict(kv.split("=", 1) for kv in label if "=" in kv)
    r = _open_repo(repo, passphrase_file)
    bin_path = mover_binary or _default_mover_binary()
    t0 = time.time()

    async def go():
        c = _client(api, api_key)
        async with c:
            return await backup_vm(
                c, r, machine_id, bin_path, mode=mode, sync_before=sync_before, keep_point=keep_point, user_labels=labels, tags=tag
            )

    res = asyncio.run(go())
    res["wall_seconds"] = round(time.time() - t0, 3)
    print(json.dumps(res, indent=2))


@app.command("list")
def list_cmd(
    repo: str = typer.Option(..., "--repo"),
    passphrase_file: str | None = typer.Option(None, "--passphrase-file"),
):
    """Lists committed snapshots."""
    r = _open_repo(repo, passphrase_file)
    print(json.dumps(r.list_snapshots(), indent=2))


@app.command("verify")
def verify_cmd(
    snap_id: str = typer.Argument(...),
    repo: str = typer.Option(..., "--repo"),
    passphrase_file: str | None = typer.Option(None, "--passphrase-file"),
):
    """Cryptographically verifies every chunk and full-disk SHA-256 from repo without touching a VM."""
    import hashlib

    r = _open_repo(repo, passphrase_file)
    m = r.load_manifest(snap_id)
    disks_report = []
    for d in m["disks"]:
        hasher = hashlib.sha256()
        size = d["size"]
        for i, cid in enumerate(d["chunks"]):
            rlen = raw_chunk_len(size, i)
            if cid is None:
                hasher.update(b"\x00" * rlen)
            else:
                blob = r.store.get(chunk_key(cid))
                if blob is None:
                    raise typer.Exit(code=1)
                raw = r.crypto.open_chunk(cid, blob, rlen)
                hasher.update(raw)
        ok = hasher.hexdigest() == d["sha256"]
        disks_report.append({"block_name": d["block_name"], "size": size, "sha256_ok": ok, "sha256": d["sha256"]})
        if not ok:
            raise typer.Exit(code=1)
    print(json.dumps({"snapshot_id": snap_id, "verified": True, "disks": disks_report}, indent=2))


@app.command("export")
def export_cmd(
    disk_id: str | None = typer.Argument(None, help="Disk ID (dsk_...) — or pass --vm"),
    output: str = typer.Option(..., "--output", "-o"),
    vm: str | None = typer.Option(None, "--vm", help="Source VM ID to export a block from"),
    block: str = typer.Option("boot", "--block", help="Block name on VM when using --vm"),
    verify_local: bool = typer.Option(True, "--verify-local/--no-verify-local", help="Also verify SHA-256 on the local exported file"),
    mover_binary: str = typer.Option(None, "--mover-binary"),
    api: str | None = typer.Option(None, "--api"),
    api_key: str | None = typer.Option(None, "--api-key"),
):
    """Streams byte-exact raw image out of a disk CoW copy with size + SHA-256 (solves #2391 export)."""
    bin_path = mover_binary or _default_mover_binary()

    async def go():
        c = _client(api, api_key)
        async with c:
            did = await _resolve_disk_id(c, disk_id, vm, block)
            return await export_disk_raw(c, did, output, bin_path, verify_local=verify_local)

    t0 = time.time()
    res = asyncio.run(go())
    res["wall_seconds"] = round(time.time() - t0, 3)
    print(json.dumps(res, indent=2))


@rescue_app.command("parts")
def rescue_parts_cmd(
    disk_id: str | None = typer.Argument(None),
    vm: str | None = typer.Option(None, "--vm"),
    block: str = typer.Option("boot", "--block"),
    mover_binary: str = typer.Option(None, "--mover-binary"),
    api: str | None = typer.Option(None, "--api"),
    api_key: str | None = typer.Option(None, "--api-key"),
):
    """Lists partitions on a VM or disk CoW copy without booting the source VM."""
    bin_path = mover_binary or _default_mover_binary()

    async def go():
        c = _client(api, api_key)
        async with c:
            did = await _resolve_disk_id(c, disk_id, vm, block)
            return await rescue_inspect(c, did, bin_path)

    print(json.dumps(asyncio.run(go()), indent=2))


@rescue_app.command("ls")
def rescue_ls_cmd(
    disk_id: str | None = typer.Argument(None),
    vm: str | None = typer.Option(None, "--vm"),
    block: str = typer.Option("boot", "--block"),
    path: str = typer.Option("/", "--path"),
    partition: int = typer.Option(0, "--partition"),
    fs: str = typer.Option("ext4", "--fs"),
    mover_binary: str = typer.Option(None, "--mover-binary"),
    api: str | None = typer.Option(None, "--api"),
    api_key: str | None = typer.Option(None, "--api-key"),
):
    """Lists a directory inside a disk's ext4/vfat CoW copy mounted read-only (ro,noload)."""
    bin_path = mover_binary or _default_mover_binary()

    async def go():
        c = _client(api, api_key)
        async with c:
            did = await _resolve_disk_id(c, disk_id, vm, block)
            return await rescue_ls(c, did, path, bin_path, partition=partition, fs=fs)

    print(json.dumps(asyncio.run(go()), indent=2))


@rescue_app.command("get")
def rescue_get_cmd(
    disk_id: str | None = typer.Argument(None),
    remote_path: str = typer.Option(..., "--path"),
    output: str = typer.Option(..., "--output", "-o"),
    vm: str | None = typer.Option(None, "--vm"),
    block: str = typer.Option("boot", "--block"),
    partition: int = typer.Option(0, "--partition"),
    fs: str = typer.Option("ext4", "--fs"),
    mover_binary: str = typer.Option(None, "--mover-binary"),
    api: str | None = typer.Option(None, "--api"),
    api_key: str | None = typer.Option(None, "--api-key"),
):
    """Downloads a file from an unbootable VM's disk CoW copy without booting the VM."""
    bin_path = mover_binary or _default_mover_binary()

    async def go():
        c = _client(api, api_key)
        async with c:
            did = await _resolve_disk_id(c, disk_id, vm, block)
            return await rescue_get(c, did, remote_path, output, bin_path, partition=partition, fs=fs)

    print(json.dumps(asyncio.run(go()), indent=2))


@app.command("restore")
def restore_cmd(
    snap_id: str = typer.Argument(...),
    repo: str = typer.Option(..., "--repo"),
    passphrase_file: str | None = typer.Option(None, "--passphrase-file"),
    name: str | None = typer.Option(None, "--name"),
    isolated: bool = typer.Option(True, "--isolated/--no-isolated"),
    verify: str = typer.Option("full", "--verify"),
    mover_binary: str = typer.Option(None, "--mover-binary"),
    api: str | None = typer.Option(None, "--api"),
    api_key: str | None = typer.Option(None, "--api-key"),
):
    """Restores a snapshot from repository to fresh disks (SHA-256 verified) and boots a new VM."""
    r = _open_repo(repo, passphrase_file)
    bin_path = mover_binary or _default_mover_binary()
    t0 = time.time()

    async def go():
        c = _client(api, api_key)
        async with c:
            return await restore_snapshot(
                c, r, snap_id, bin_path, name=name, isolated=isolated, verify=verify
            )

    res = asyncio.run(go())
    res["wall_seconds"] = round(time.time() - t0, 3)
    print(json.dumps(res, indent=2))


@app.command("replicate")
def replicate_cmd(
    repo: str = typer.Option(..., "--repo"),
    to: str = typer.Option(..., "--to", help="SSH destination user@host:/absolute/path (uses SSH port 22)"),
):
    """Replicates immutable repository objects to another server over SSH using tar --skip-old-files.

    Never overwrites existing objects (content-addressed chunks are immutable).
    """
    src_root = repo[7:] if repo.startswith("file://") else repo
    if "@" not in to or ":" not in to:
        raise typer.BadParameter("--to must be user@host:/absolute/path")
    userhost, dest_path = to.split(":", 1)
    if not dest_path.startswith("/") or " " in dest_path or "'" in dest_path or "$" in dest_path:
        raise typer.BadParameter("destination path must be absolute without shell metacharacters")
    user, host = userhost.split("@", 1)
    if not all(ch.isalnum() or ch in "._-/" for ch in user + host):
        raise typer.BadParameter("invalid SSH user or host characters")

    dest_q = shlex.quote(dest_path)
    remote_cmd = f"mkdir -p {dest_q} && tar -C {dest_q} --skip-old-files -xpf -"
    pipe_cmd = (
        f"set -o pipefail; tar -C {shlex.quote(src_root)} --exclude=./locks -cf - . | "
        f"ssh -o BatchMode=yes -o ConnectTimeout=15 {shlex.quote(userhost)} {shlex.quote(remote_cmd)}"
    )
    res = subprocess.run(["bash", "-c", pipe_cmd], capture_output=True, text=True)
    if res.returncode != 0:
        raise typer.Exit(code=res.returncode or 1)
    print(json.dumps({"replicated": True, "from": str(src_root), "to": to}, indent=2))


@app.command("forget")
def forget_cmd(
    snap_id: str = typer.Argument(...),
    repo: str = typer.Option(..., "--repo"),
    passphrase_file: str | None = typer.Option(None, "--passphrase-file"),
    apply: bool = typer.Option(False, "--apply", help="Actually delete (default dry-run)"),
):
    r = _open_repo(repo, passphrase_file)
    print(json.dumps(r.forget(snap_id, apply=apply), indent=2))


@app.command("gc")
def gc_cmd(
    repo: str = typer.Option(..., "--repo"),
    passphrase_file: str | None = typer.Option(None, "--passphrase-file"),
    apply: bool = typer.Option(False, "--apply", help="Actually delete unreferenced old chunks (default dry-run)"),
):
    r = _open_repo(repo, passphrase_file)
    print(json.dumps(r.gc(apply=apply), indent=2))


@app.command("reconcile")
def reconcile_cmd(
    op: str | None = typer.Option(None, "--op", help="Clean specific operation ID"),
    apply: bool = typer.Option(False, "--apply", help="Actually remove orphaned temp resources"),
    min_age_minutes: int = typer.Option(15, "--min-age-minutes", help="Skip resources younger than this unless --op given"),
    api: str | None = typer.Option(None, "--api"),
    api_key: str | None = typer.Option(None, "--api-key"),
):
    """Finds and cleans orphaned temporary mover VMs, points, and CoW copies by label."""
    async def go():
        c = _client(api, api_key)
        async with c:
            return await run_reconcile(c, op_id=op, apply=apply, min_age_minutes=min_age_minutes)

    print(json.dumps(asyncio.run(go()), indent=2))


@app.command("mover-down")
def mover_down_cmd(
    api: str | None = typer.Option(None, "--api"),
    api_key: str | None = typer.Option(None, "--api-key"),
):
    """Stops and removes warm OpenVault mover pool VMs and their temporary boot copies."""
    async def go():
        c = _client(api, api_key)
        async with c:
            return await warm_pool_down(c)

    print(json.dumps(asyncio.run(go()), indent=2))


def main():
    app()


if __name__ == "__main__":
    main()
