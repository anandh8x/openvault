# OpenVault

<p align="center">
  Off-cluster backups, cross-cluster disaster recovery, and disk rescue for Virtax.<br>
  Encrypted and deduplicated on storage you own, replicated over SSH. No S3 bucket, no registry, no cluster configuration changes.
</p>

<p align="center">
  <a href="#why"><b>Why</b></a> ·
  <a href="#what-it-does">What it does</a> ·
  <a href="#how-to-run-it">How to run it</a> ·
  <a href="#measured-on-virtax-0126">Performance</a> ·
  <a href="#what-is-new">What is new</a> ·
  <a href="#license">License</a>
</p>

![OpenVault architecture](docs/architecture.svg)

## Why

Virtax `Point`s and `Disk.Copy` copies live in the cluster's own storage pool. Losing the pool or the host loses them too. Virtax also has no built-in way to download a disk's bytes off the cluster, or to read files from a disk without booting a machine from it. Operators have asked for both in [boxd-sh/virtax#2391](https://github.com/boxd-sh/virtax/issues/2391). In that issue, the maintainers suggested building backups and exports as an external plug-in that talks to the cluster API.

OpenVault is that plug-in. It is a Python package with a CLI (`vbackup`) and a small static Go binary (`vbackup-mover`) that the CLI uploads into disposable microVMs when it needs to read or write block devices.

Backups are written to ordinary files (`file://` on local disk or NFS) and replicated with `vbackup replicate` over SSH on port 22. If one cluster is lost, a second cluster restores the machines using only its own API key.

## What it does

### Backup (`vbackup backup`)

- Captures a running machine with `machine.capture` (one instant across all disks) or copies a stopped machine's disks directly. CoW copies are made from the frozen point disks so the source keeps running.
- Runs a mover inside a microVM with no network devices (`devices=[]`). The mover listens on `127.0.0.1:17770` and is reached over `client.inside.tunnel` through Virtax's control channel, not over IP.
- Scans disks in parallel over 8 tunnels, skips zero blocks before encryption, deduplicates 256 KiB chunks by keyed HMAC-SHA-256, compresses with zstd and encrypts with AES-256-GCM.
- Stores each snapshot as a full list of chunk IDs plus the machine's run configuration (`kind`, CPU, memory, command, args, block mounts, environment, secret store references).
- Writes objects atomically (`os.link` after `fsync`, then directory `fsync`) and writes the commit record `commits/<id>.json` last. A process killed mid-backup leaves no visible snapshot.

### Restore and cross-cluster replication (`vbackup restore`, `vbackup replicate`)

- `vbackup replicate --repo <dir> --to user@host:/path` pipes `tar --skip-old-files` over SSH port 22. Chunks are immutable and content-addressed, so replication transfers only missing objects. Deleting a damaged chunk on a replica and running `replicate` from a healthy peer restores that chunk.
- `restore` writes into fresh `Disk.Create` disks, sends zero runs to the `BLKDISCARD` ioctl, syncs, detaches and re-attaches the disks, and hashes every byte to compare with the manifest's SHA-256 before creating a VM.
- Restored machines boot cold from `FromOci` or `FromEfi`. By default they join a separate network with `egress=False`, a fresh address (`address=None`) and no DNS names (`names=()`).
- Virtax secret values are write-only, so OpenVault never reads them out. Manifests record secret store IDs. Restore checks that every referenced secret store and secret name exists on the target cluster before allocating disks.

### Rescue and export (`vbackup rescue`, `vbackup export`)

- `rescue ls` and `rescue get` copy the disk and mount the copy inside the network-less mover read-only (`ro,noload,nodev,nosuid,noexec`) — never on the host and never writing to the original disk.
- File reads use `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS` and reject non-regular files, so a hostile disk cannot use symlinks or device nodes to read files inside the mover.
- `export` streams a sparse raw image from a CoW copy and checks SHA-256 on both the mover and the local file.

| Operation | Supported filesystems |
|---|---|
| `backup`, `restore`, `verify` | All (block level) |
| `export` (raw image) | All (block level, sparse output) |
| `rescue ls`, `rescue get` | `ext4` and `vfat` (whole disk or GPT/MBR partition; the Virtax guest kernel provides these two filesystems) |

### Consistency

Backups of running machines are point-instant and crash-consistent across all disks, like an instant power-loss snapshot after a best-effort guest `sync`. OpenVault does not run database-specific flush hooks. RAM pages are not stored off-cluster; restore creates fresh disks and boots a new VM from them. Stopped machines are backed up from clean disk state.

### Maintenance (`vbackup reconcile`, `gc`, `forget`, `doctor`)

Every temporary VM, disk and point OpenVault creates is labelled with `openvault.io/op`, `openvault.io/role` and `openvault.io/slot`. If the controller is killed, `vbackup reconcile` finds leftover temporary mover VMs, points and CoW copies by label and removes them.

By default `reconcile` is a dry run and skips objects younger than 15 minutes, so it can run while backups are in progress. `reconcile --apply` never touches permanent roles (restored VMs/disks, base images, warm pool movers) or attached disks, and re-queries the cluster afterwards to confirm nothing targeted remains. `gc` is offline mark-and-sweep with a 24-hour minimum age and stops without deleting anything if a committed manifest fails authentication.

## How to run it

### Requirements

- A Linux x86-64 KVM host running Virtax `0.1.26` (cluster rules 14; `version = "0.1.26"` in `cluster.toml`). Virtax rules only move forward, so start fresh clusters on `0.1.26` rather than downgrading.
- Python 3.12 or 3.13 for the controller. Go 1.26+ only if you build the mover binary yourself (takes about 3 seconds).
- Inbound TCP/22 open to the host is enough. Run `vbackup` on the Virtax host itself with `VIRTAX_API=10.255.255.251` (no port suffix; the SDK adds `:7400`). Then no extra firewall rules and no open guest ports are needed.

### Install

```bash
git clone https://github.com/anandh8x/openvault.git
cd openvault

make build                                  # CGO_ENABLED=0 go build ... -o build/vbackup-mover ./cmd/vbackup-mover
python3.12 -m venv .venv
.venv/bin/pip install -e .
```

Or on a Virtax host with files copied to `/home/ubuntu/openvault`, run `bash scripts/install_server_env.sh` to create the Python 3.12 venv and `vbackup` entry point. `scripts/morning_cluster_a.sh <SERVER_IP>` installs Virtax `0.1.26` on a fresh Ubuntu 24.04 KVM host and then runs the OpenVault install.

Set these in the shell where you run `vbackup` (or pass `--repo`, `--passphrase-file`, `--api`, `--api-key`, `--mover-binary` explicitly):

```bash
export VIRTAX_API=10.255.255.251
export VIRTAX_API_KEY="$(cat /path/to/.virtax-state/api-key)"
export VBACKUP_MOVER_BIN="$PWD/build/vbackup-mover"
export VBACKUP_PASSPHRASE='a-long-random-passphrase'

export REPO=/var/lib/openvault/repo
vbackup doctor
vbackup init --repo "$REPO"
```

### Back up, list, verify

```bash
vbackup backup <mch_id> --repo "$REPO" --label app=web
vbackup list --repo "$REPO"
vbackup verify <snapshot_id> --repo "$REPO"
```

Real output from a second backup of a 1 GiB VM after writing one small file, and from listing the repository (`jq` selects summary fields):

```text
$ vbackup backup $VM_ID --repo $REPO_A | jq '{snapshot_id, wall_seconds, stats: {logical_bytes: .stats.logical_bytes, stored_new_bytes: .stats.stored_new_bytes, chunks_total: .stats.chunks_total, chunks_reused: .stats.chunks_reused, chunks_uploaded_new: .stats.chunks_uploaded_new}}'
{
  "snapshot_id": "9b067285a0a3461caa4d9eabfb77147e",
  "wall_seconds": 5.913,
  "stats": {
    "logical_bytes": 1073741824,
    "stored_new_bytes": 6564,
    "chunks_total": 4096,
    "chunks_reused": 80,
    "chunks_uploaded_new": 6
  }
}
```

`vbackup backup` also returns `timings_ms` broken down by point capture and copy, mover startup, streaming and scan, local hashing/storage and cleanup.

### Replicate to another server and restore there

On Cluster A's host:

```bash
vbackup replicate --repo /var/lib/openvault/repo --to ubuntu@server-b:/srv/openvault/repo
```

On Cluster B's host, with Cluster B's `VIRTAX_API`, `VIRTAX_API_KEY`, `VBACKUP_MOVER_BIN` and `VBACKUP_PASSPHRASE` exported:

```bash
vbackup verify <snapshot_id> --repo /srv/openvault/repo
vbackup restore <snapshot_id> --repo /srv/openvault/repo --name web-restored --isolated
```

Real restore summary from our two-cluster run (snapshot `9b067...` restored from a replicated repo; `restored_machine_id` is assigned by Virtax):

```text
$ vbackup restore $SNAP --repo $REPO_B --name demo-restored-live --isolated | jq '{snapshot_id, restored_machine_id, phase, verify_stats, wall_seconds}'
{
  "snapshot_id": "9b067285a0a3461caa4d9eabfb77147e",
  "restored_machine_id": "mch_0fb36376d370e60e409f",
  "phase": "running",
  "verify_stats": {
    "zero_discarded_bytes": 1051197440,
    "zero_written_bytes": 0,
    "restored_nonzero_bytes": 22544384,
    "verified_bytes": 1073741824
  },
  "wall_seconds": 21.644
}
```

If the source used Virtax secret stores on another cluster, map them before restore with the Python API: `restore_snapshot(client, repo, snap_id, mover_bin, mapped_store_ids={old_store_id: new_store_id})`.

### Rescue files or export a disk

Pass a disk ID (`dsk_...`), or pass `--vm <mch_id> --block <block_name>` to look up the disk on a VM. `DISK_ID` is copied first, so this also works on a disk attached to a running VM (per-disk CoW consistency for that copy).

```bash
vbackup rescue parts <dsk_id>
vbackup rescue ls <dsk_id> --path /etc
vbackup rescue get <dsk_id> --path /etc/nginx/nginx.conf -o ./nginx.conf
vbackup export <dsk_id> -o ./disk.raw
```

Example `rescue get` on a 1 GiB bare-ext4 disk that is not attached to any running VM:

```text
$ vbackup rescue get $DISK_ID --path /ROOTFS_ID -o /tmp/recovered.txt && cat /tmp/recovered.txt
{
  "disk_id": "dsk_369ecae361fc6579b9e4",
  "path": "/ROOTFS_ID",
  "size": 15,
  "sha256": "63c3618d49cb169ae0fe3be686b340a1d66a197cda6861b966346c20de07d476",
  "output": "/tmp/recovered.txt"
}
tiny-rootfs-ok
```

### Retention, garbage collection and orphan cleanup

```bash
vbackup forget <snapshot_id> --repo "$REPO" --apply
vbackup gc --repo "$REPO"                # dry run; add --apply to delete unreferenced chunks older than 24h
vbackup reconcile                        # dry run; add --apply to remove old orphaned temp resources
vbackup mover-down                       # stop and remove warm pool mover microVMs
```

## How it works

### Mover delivery without a registry

For each mover microVM, OpenVault makes a CoW copy of a cached `busybox:1.37` disk, starts a machine with `command=["/bin/sleep"]` and `devices=[]`, writes `build/vbackup-mover` to `/tmp/openvault-mover` with `client.fs.write(mode=0o755)` and starts it with `client.inside.exec(keep=True)`.

At connection setup, the mover sends `openvault-wire/1` and the SHA-256 of its running `/proc/self/exe`. Before reusing a warm pool mover, the controller compares that hash with the local mover binary and checks that no stray blocks are plugged in. Failed or dirty runs tear their mover down.

### Block I/O, sparse scanning and `BLKDISCARD`

Virtax hotplug updates `shape.devices` before the guest kernel enumerates the PCI device. The mover therefore matches blocks by their sysfs serial (`/sys/block/<dev>/serial` equals the Virtax block name, up to 20 characters) and polls for up to 30 seconds until exactly one block device matches. OpenVault names mover-side attachments `vb0`, `vb1`, and refuses `boot` (the mover's own root disk), names containing `/` or NUL, and names longer than 20 bytes.

`Disk.Create` disks come pre-formatted with ext4. Writing zeros for sparse regions with ordinary `pwrite` would store zero bytes into pool layers and could leave pre-formatted bytes outside the write range. OpenVault issues `BLKDISCARD` (`0x1277`, 4 KiB aligned spans up to 32 MiB, zero `pwrite` for alignment edges) for zero ranges. Virtax maps discard to pool zero-extents, which overwrite lower CoW layers while storing no payload bytes. Zero runs after restore accounted for `zero_discarded_bytes` of ~1 GiB with `zero_written_bytes: 0`.

`SCAN` reads 4 MiB spans inside 64 MiB logical windows on the mover and returns non-zero 256 KiB blocks with their absolute block indices, capped at about 2.5 MB of data per reply. When the budget is reached the reply reports how many logical bytes were covered and the caller continues from there. Eight parallel tunnels scan independent logical spans, and `TunnelPool` uses `asyncio.TaskGroup` so one failed request cancels and joins the other workers.

### Storage and encryption

Each chunk is 256 KiB (fixed size; simple exact indexing and parallel restore, with the trade-off that large mid-file insertions shift chunk boundaries). Its ID is `HMAC-SHA-256(dedup_key, raw_chunk)`, so repository filenames do not reveal hashes of guessable files to someone without the passphrase.

The master key comes from `scrypt` (`N=32768, r=8, p=1`, parameters bounded on load). Object keys are derived per object with `HKDF-SHA256` from a random 32-byte salt and the object type and ID. Plaintext is zstd-compressed (or stored raw when compression does not shrink it) and sealed with AES-256-GCM using a fresh random 12-byte nonce and AAD `openvault-aad-v1|<repo_id>|<kind>|<obj_id>|1`.

On read, `open_chunk` verifies the GCM tag, the exact uncompressed length and `HMAC-SHA-256` match against the chunk ID. `vbackup verify` checks every chunk and recomputes full-disk SHA-256 without touching a VM. Before any write RPC is sent during `restore`, the whole restore plan is decrypted and authenticated.

### Failure handling and cleanup safety

Ambiguous creation errors (`Unavailable` wrapping `OutcomeUnknown`, and connection errors) are resolved by listing resources with the exact creation labels before deciding to retry. Non-mutating refusals (`Conflict` with `DiskNotLetGo` or `NotReady`) are retried with a deadline.

Target disks for a restore are labelled `target-disk` while they are written. Only after detach, re-attach and full SHA-256 verification are they updated to permanent role `restored-disk` — and only then is `machine.create` called. A failed restore before VM creation deletes its target disks; once VM creation has started, attached disks are never deleted by cleanup code.

## Measured on Virtax 0.1.26

Measured on December 29, 2026 on two separate Linux KVM hosts (14 CPU cores each, `/dev/kvm`, kernel `7.0.0-56-generic` from `linux-generic-hwe-24.04`, only TCP/22 reachable from outside). Both clusters ran Virtax `0.1.26`, build `8879778c328afbbf`, rules 14. Test machines were 1 GiB bare-ext4 BusyBox rootfs VMs; the mover pool ran one network-less `2 vCPU / 2 GiB` microVM using 8 tunnels.

### Single cluster (`scripts/live_smoke.py`)

| Operation | Wall time | What was verified |
|---|---:|---|
| Full 1 GiB backup (cold CoW copy) | 26.50 s | 99.15% of blocks were zero; 35 of 4,096 chunks (2.27 MB) stored new |
| Incremental backup after small write | 2.67 s | 5,778 bytes stored new out of 1.07 GB logical |
| Raw export (1 GiB, sparse) | 3.35 s | `local_verified=true`, mover and local SHA-256 match |
| `rescue ls` + `rescue get` on a stopped VM | 1.64 s | Source `exec` confirmed failing; exact file content recovered |
| Verified restore and cold boot | 15.66 s | `verified_before_boot=true`, `zero_written_bytes=0`, marker file found |

### Two clusters (`scripts/cross_cluster_dr.py`)

Full run: 150.21 s. Raw report: [`results/cross-cluster-dr.json`](results/cross-cluster-dr.json).

| Step | Result |
|---|---|
| Backup on Cluster A | 24.47 s wall (`backup_vm`); source VM stayed `running` |
| Source deleted on Cluster A | Source VM, its pool disk and its points removed; `machine.get` and `disk.get` returned `Missing` |
| `vbackup replicate` A → B | 6.76 s over SSH port 22, run on Host A connecting directly to Host B with a temporary key |
| Verify on B | Passes with correct passphrase; wrong passphrase exits with code 1 |
| Bit-flip on B, then `replicate` heal | `verify` fails with code 1 after tamper; one `replicate` heals missing object in 6.15 s (`verify` then code 0) |
| Restore on B with `env -i` (only B's `VIRTAX_API` and `VIRTAX_API_KEY`) | VM `running`, pre-boot SHA-256 verified, `/etc/dr-secret.txt` matched byte-for-byte; restored machine ID not found on Cluster A |

### Crash and tamper test (`scripts/chaos_test.py`)

Raw report: [`results/chaos-test.json`](results/chaos-test.json).

| Test | Result |
|---|---|
| `SIGKILL` to `vbackup backup` mid-stream | 6 partial chunk files on disk, 0 commit records visible; 1 orphaned `copy` disk and 1 orphaned `point` left on cluster |
| Source VM during and after `SIGKILL` | Stayed `running` and executed commands |
| `reconcile` dry run | Removed nothing (checked by independent API queries) |
| `reconcile --apply --min-age-minutes 0` | All orphans removed (`remaining_after_cleanup` empty for disks, machines and points); warm pool untouched |
| `gc --apply` immediately after crash | 0 chunks deleted, 6 young partial chunks skipped by 24-hour guard |
| Bit-flip in a committed chunk | `vbackup verify` and `vbackup restore` both exit 1 with `CryptoError: chunk authentication tag invalid`; 0 VMs created, 0 leaked `target-disk`s; passes `verify` again after restoring the chunk from a clean copy |

## What is new

All code in this repository was written during the hackathon (December 27–29, 2026, within the December 21, 2026 – January 2, 2027 entry window). No code written before the hackathon is included. Unmodified third-party packages are used under their own licenses:

| Package | Use | License |
|---|---|---|
| `virtax==0.1.26` | Python SDK for Machines, Disks, Points, Networks, `Inside` and `fs` | Apache-2.0 |
| `cryptography` | AES-256-GCM and HKDF | Apache-2.0 OR BSD-3-Clause |
| `zstandard` | Chunk compression | BSD-3-Clause |
| `protobuf` / `google.golang.org/protobuf` | Wire framing between controller and mover | BSD-3-Clause |
| `typer`, `rich` | CLI and terminal output | MIT |
| `golang.org/x/sys` | `BLKDISCARD`, `openat2`, mount syscalls in the mover | BSD-3-Clause |

Compared with Virtax's built-in `Point` and `Disk.Copy`:

| | Virtax `Point` / `Disk.Copy` | OpenVault |
|---|---|---|
| Where state lives | Cluster's storage pool | `file://` disk or NFS you choose, plus SSH replicas |
| Survives loss of host pool / cluster | No | Yes |
| Restore into a different cluster | Not from a pool snapshot alone | Yes, with target cluster credentials |
| Off-cluster AES-256-GCM encryption and deduplication | No | Yes |
| File-level read of a disk without booting it | No built-in CLI flow | `vbackup rescue` on CoW copies |

## Tests and layout

Unit and wire tests (17 Python tests plus Go tests; the wire test runs the real mover binary over local TCP):

```bash
make test
```

Scripts for running checks on real clusters (`VIRTAX_API` and `VIRTAX_API_KEY` set on the server, or `--ssh` for laptop wrappers):

- `python scripts/live_smoke.py` — backup, dedup, export, rescue on a stopped VM, verified restore and cleanup on one cluster.
- `python scripts/cross_cluster_dr.py --a-ssh ubuntu@<IP_A> --b-ssh ubuntu@<IP_B>` — backup and source deletion on A, `vbackup replicate` over SSH 22, tamper/heal on B, restore on B with B-only environment, cross-check on A.
- `python scripts/chaos_test.py --ssh ubuntu@<IP_A>` — `SIGKILL` mid-backup, reconcile dry-run/apply, `gc` guard, post-crash backup, bit-flip rejection and heal.
- `python scripts/demo_fixture.py setup|destroy|verify-restored` — fixture helpers for a short guided walkthrough (used to produce the demo video).

| Directory | Contents |
|---|---|
| `cmd/vbackup-mover`, `internal/mover/` | Go mover binary (block I/O, `SCAN`/`HASH`, `ro,noload` mounts, `openat2` reads) |
| `proto/vbackup/v1/`, `internal/gen/`, `src/openvault/vault_pb2.py` | Protobuf schema and generated bindings (`scripts/gen_proto.py` regenerates) |
| `src/openvault/` | `cli.py`, `ops.py`, `transfer.py`, `lifecycle.py`, `spec.py`, `wire.py`, `crypto.py`, `repository.py`, `stores.py`, `reconcile.py` |
| `tests/` | Python unit and local wire tests |
| `scripts/` | Install helpers, proto codegen, tiny rootfs builder, live test scripts |
| `results/` | Raw JSON reports from the measured cross-cluster and chaos runs above |

## License

MIT, see [LICENSE](LICENSE). Third-party packages remain under their own licenses listed above. Virtax SDKs are Apache-2.0; code calling them is yours.
