from __future__ import annotations

from typing import Any

import virtax


def _egress_to_json(eg: Any) -> Any:
    if eg is None or isinstance(eg, bool):
        return eg
    return "rules"


async def capture_source_spec(
    client: virtax.AsyncClient,
    shape: virtax.Shape,
    inside: virtax.MachineInside | None,
    kind: str,
    *,
    machine_name: str | None,
    machine_id: str,
    labels: dict[str, str] | None = None,
    tags: tuple[str, ...] = (),
) -> dict:
    blocks = {}
    nets = []
    for d in shape.devices:
        if isinstance(d, virtax.BlockDevice):
            blocks[d.name] = {"name": d.name, "mount_at": d.mount_at}
        elif isinstance(d, virtax.NetDevice):
            net_name = None
            try:
                net_obj = await client.network.get(d.network)
                net_name = net_obj.name
            except Exception:
                pass
            nets.append(
                {
                    "device_name": d.name,
                    "network_id": str(d.network),
                    "network_name": net_name,
                    "egress": _egress_to_json(d.egress) if kind == "oci" else None,
                }
            )

    run = {
        "command": list(inside.command) if inside and inside.command else [],
        "args": list(inside.args) if inside and inside.args else [],
        "workdir": inside.workdir if inside else None,
        "user": inside.user if inside else None,
        "stop_signal": inside.stop_signal if inside else None,
        "when_it_ends": inside.when_it_ends if inside else None,
    }

    env_plain: dict[str, str] = {}
    env_secret_refs: dict[str, dict] = {}
    secret_files: list[dict] = []
    env_from: list[dict] = []

    if inside is not None:
        for k, v in (inside.env or {}).items():
            if isinstance(v, str):
                env_plain[k] = v
            elif isinstance(v, virtax.SecretRef):
                store_name = None
                try:
                    store_obj = await client.secret.get_store(v.store)
                    store_name = store_obj.name
                except Exception:
                    pass
                env_secret_refs[k] = {"store_id": str(v.store), "store_name": store_name, "secret_name": str(v.name)}
        for sf in inside.files or ():
            store_id = sf.secret.store
            store_name = None
            try:
                store_obj = await client.secret.get_store(store_id)
                store_name = store_obj.name
            except Exception:
                pass
            secret_files.append(
                {
                    "path": sf.path,
                    "store_id": str(store_id),
                    "store_name": store_name,
                    "secret_name": str(sf.secret.name),
                    "mode": sf.mode,
                    "user": sf.user,
                }
            )
        for sid in inside.env_from or ():
            store_name = None
            try:
                store_obj = await client.secret.get_store(sid)
                store_name = store_obj.name
            except Exception:
                pass
            env_from.append({"store_id": str(sid), "store_name": store_name})

    most = None
    if shape.most is not None:
        most = {"cpus": shape.most.cpus, "memory": shape.most.memory}

    user_labels = {k: v for k, v in (labels or {}).items() if not k.startswith("openvault.io/")}

    return {
        "machine_id": machine_id,
        "machine_name": machine_name or "",
        "kind": kind,
        "cpus": shape.cpus,
        "memory": shape.memory,
        "most": most,
        "user_labels": user_labels,
        "tags": list(tags or ()),
        "blocks": blocks,
        "networks": nets,
        "run": run,
        "env_plain": env_plain,
        "env_secret_refs": env_secret_refs,
        "secret_files": secret_files,
        "env_from": env_from,
    }


def build_restore_create_kwargs(
    spec: dict,
    disk_id_by_block: dict[str, str],
    *,
    boot_block: str = "boot",
    net_mapping: dict[str, str] | None = None,
    isolated_network_id: str | None = None,
    egress_isolated: bool = True,
    mapped_secret_store_ids: dict[str, str] | None = None,
    target_guest_services: set[str] | None = None,
    name_override: str | None = None,
    restore_labels: dict[str, str] | None = None,
    block_order: list[str] | None = None,
) -> tuple[Any, dict]:
    """Reconstructs (start, kwargs) for client.machine.create from captured manifest spec.

    Cross-cluster / disk-only restore rules:
    - FromPoint is NEVER used here (cold boot from restored raw disks).
    - FromOci needs explicit command/args because Disk.Create disks have says=None.
    - FromEfi accepts no command/env/files/services.
    """
    kind = spec["kind"]
    boot_disk_id = disk_id_by_block.get(boot_block)
    if boot_disk_id is None:
        raise ValueError(f"manifest is missing expected boot block {boot_block!r}")

    net_mapping = net_mapping or {}
    mapped_store = mapped_secret_store_ids or {}
    block_order = block_order or list(disk_id_by_block.keys())

    devices = []
    for b in block_order:
        bname = b
        if bname == boot_block:
            continue
        if bname not in disk_id_by_block:
            continue
        mount_at = spec.get("blocks", {}).get(bname, {}).get("mount_at") if isinstance(spec.get("blocks"), dict) else None
        devices.append(
            virtax.BlockDevice(
                disk=disk_id_by_block[bname],
                name=bname,
                mount_at=mount_at if kind == "oci" else None,
            )
        )

    for n in spec.get("networks", []):
        src_net_id = n.get("network_id")
        if isolated_network_id is not None:
            target_net = isolated_network_id
        elif src_net_id in net_mapping:
            target_net = net_mapping[src_net_id]
        else:
            # Leave out NICs whose network was not explicitly mapped rather than guessing.
            continue
        egress: Any = False if egress_isolated else n.get("egress")
        devices.append(
            virtax.NetDevice(
                network=target_net,
                name=n.get("device_name") or None,
                address=None,  # Always fresh address so we never trigger AddressTaken.
                egress=egress,
                names=(),  # Do not collide DNS round-robin names with running source.
            )
        )

    common_labels = dict(spec.get("user_labels") or {})
    if restore_labels:
        common_labels.update(restore_labels)
    common_labels = {k[:63]: v[:255] for k, v in list(common_labels.items())[:60]}

    most = None
    if spec.get("most"):
        most = virtax.MostGiven(cpus=spec["most"].get("cpus"), memory=spec["most"].get("memory"))

    name = name_override or f"{spec.get('machine_name') or 'vm'}-restored"

    if kind == "efi":
        return virtax.FromEfi(disk=boot_disk_id, architecture="x86-64"), {
            "cpus": spec["cpus"],
            "memory": spec["memory"],
            "most": most,
            "devices": devices,
            "name": name,
            "labels": common_labels,
            "tags": spec.get("tags") or None,
        }

    if kind != "oci":
        raise ValueError(f"unsupported machine kind {kind!r}")

    run = spec.get("run", {})
    command = list(run.get("command") or [])
    args = list(run.get("args") or [])
    if not command and not args:
        raise ValueError("manifest has empty command and args; FromOci would fail with NothingToRun")

    env: dict[str, Any] = dict(spec.get("env_plain") or {})
    for k, ref in (spec.get("env_secret_refs") or {}).items():
        store_id = mapped_store.get(ref.get("store_id") or "")
        if store_id is not None:
            env[k] = virtax.SecretRef(store=store_id, name=ref["secret_name"])
        else:
            raise ValueError(f"secret env {k} references unmapped store {ref.get('store_name')}; provide secret mapping")

    files = []
    for sf in spec.get("secret_files") or []:
        store_id = mapped_store.get(sf.get("store_id") or "")
        if store_id is None:
            raise ValueError(f"secret file {sf.get('path')} references unmapped store {sf.get('store_name')}")
        files.append(
            virtax.SecretFile(
                path=sf["path"],
                secret=virtax.SecretRef(store=store_id, name=sf["secret_name"]),
                mode=sf.get("mode"),
                user=sf.get("user"),
            )
        )

    env_from = [mapped_store[s["store_id"]] for s in (spec.get("env_from") or []) if s.get("store_id") in mapped_store]

    kw: dict[str, Any] = {
        "cpus": spec["cpus"],
        "memory": spec["memory"],
        "most": most,
        "command": command or None,
        "args": args or None,
        "workdir": run.get("workdir"),
        "user": run.get("user"),
        "stop_signal": run.get("stop_signal"),
        "when_it_ends": run.get("when_it_ends"),
        "env": env or None,
        "devices": devices,
        "name": name,
        "labels": common_labels,
        "tags": spec.get("tags") or None,
    }
    if files:
        kw["files"] = files
    if env_from:
        kw["env_from"] = env_from
    return virtax.FromOci(disk=boot_disk_id), kw
