#!/usr/bin/env python3
"""Builds a compact 1 GiB bare-ext4 BusyBox rootfs template disk on Virtax for fast live demos.

Virtax oci machines boot Virtax's own kernel and init and mount the boot block's bare ext4
filesystem on /, running `command` from it. A rootfs containing BusyBox binaries works identically
to a 10 GiB FromImage BusyBox disk, just 10x faster to scan cold from pool on nested KVM.
"""
from __future__ import annotations

import asyncio
import contextlib

import virtax

from openvault.lifecycle import create_idempotent, remove_disk_safe, unplug_and_wait, wait_disk_ready

TEMPLATE_LABEL = "openvault-demo-template"


async def ensure_tiny_rootfs_template(client: virtax.AsyncClient, size_bytes: int = 1 * 1024**3, rebuild: bool = False) -> str:
    existing = await client.disk.list(labels={TEMPLATE_LABEL: "1"})
    if rebuild:
        for d in existing:
            attached = await client.machine.list(disk=d.id)
            if not attached:
                with contextlib.suppress(Exception):
                    await client.disk.remove(d.id)
        existing = []
    for d in existing:
        if d.ready and not d.failed and d.size >= size_bytes:
            return d.id

    builder_base = await client.disk.from_image("docker.io/library/busybox:1.37", name="tiny-builder-base", wait=False)
    while True:
        b = await client.disk.ready(builder_base.id)
        if b.failed:
            raise RuntimeError("builder base failed")
        if b.ready:
            break
        await asyncio.sleep(0.5)

    tiny = await client.disk.create(size_bytes, name="openvault-tiny-rootfs-1g", labels={TEMPLATE_LABEL: "1"}, wait=False)
    tiny = await wait_disk_ready(client, tiny.id)

    nets = await client.network.list(name="smoke-net")
    devs = [virtax.BlockDevice(disk=tiny.id, name="rootfs", mount_at="/mnt")]
    if nets:
        devs.append(virtax.NetDevice(network=nets[0].id, name="eth0"))

    builder = await client.machine.create(
        virtax.FromOci(disk=builder_base.id),
        cpus=1,
        memory=512 * virtax.MiB,
        command=["/bin/sleep"],
        args=["600"],
        devices=devs,
        name="tiny-rootfs-builder",
        labels={"openvault-demo-builder": "1"},
        wait=False,
    )
    await client.machine.until(builder.id, "running")

    async def sh(cmdline: str) -> str:
        from datetime import timedelta

        c = await client.inside.exec(builder.id, ["/bin/sh", "-c", cmdline], timeout=timedelta(seconds=120), keep=False)
        out = bytearray()
        err = bytearray()
        code = None
        async with c:
            await c.end()
            async for ev in c:
                if isinstance(ev, virtax.Output):
                    out.extend(ev.bytes)
                elif isinstance(ev, virtax.Errors):
                    err.extend(ev.bytes)
                elif isinstance(ev, virtax.Exited):
                    code = ev.code
        if code != 0:
            raise RuntimeError(f"builder cmd failed ({code}): {cmdline}\nSTDOUT:{out.decode(errors='replace')}\nSTDERR:{err.decode(errors='replace')}")
        return out.decode(errors="replace")

    try:
        listing = await sh("ls /")
        print("Builder root dirs:", listing.strip().replace("\n", " "), flush=True)
        await sh(
            "set -e; "
            "for d in bin sbin usr lib lib64 etc; do [ -e /$d ] && cp -a /$d /mnt/ || true; done; "
            "mkdir -p /mnt/dev /mnt/proc /mnt/sys /mnt/tmp /mnt/run /mnt/root /mnt/home /mnt/www /mnt/var /mnt/srv; "
            "echo tiny-rootfs-ok > /mnt/ROOTFS_ID; "
            "sync"
        )
        # Unmount cleanly via exec before unplugging via Virtax.
        await sh("umount /mnt && sync")
        await unplug_and_wait(client, builder.id, "rootfs")
    finally:
        try:
            await client.machine.stop(builder.id, force=True, wait=True)
        except Exception:
            pass
        try:
            await client.machine.remove(builder.id)
        except Exception:
            pass
        with contextlib.suppress(Exception):
            await remove_disk_safe(client, builder_base.id)

    print(f"Built tiny 1 GiB rootfs template disk {tiny.id}", flush=True)
    return tiny.id


async def make_tiny_vm(client: virtax.AsyncClient, name: str, marker: str, template_id: str) -> str:
    tlabels = {TEMPLATE_LABEL: "vm", "openvault-fixture": "1"}
    cp = await create_idempotent(lambda l: client.disk.list(labels=l), lambda: client.disk.copy(template_id, name=f"{name}-rootfs", labels=tlabels, wait=False), tlabels)
    cp = await wait_disk_ready(client, cp.id)
    m = await client.machine.create(
        virtax.FromOci(disk=cp.id),
        cpus=1,
        memory=256 * virtax.MiB,
        command=["/bin/sleep"],
        args=["86400"],
        devices=[],
        name=name,
        labels=tlabels,
        wait=False,
    )
    async with asyncio.timeout(120):
        await client.machine.until(m.id, "running")
    await client.fs.write(m.id, "/www/index.html", f"<html><body><h1>{marker}</h1></body></html>\n".encode(), mode=0o644)
    await client.fs.write(m.id, "/www/dataset.bin", (marker.encode() * 40000), mode=0o644)  # ~20 MB compressible data
    s = await client.inside.exec(m.id, ["sync"], keep=False)
    async with s:
        await s.end()
        async for _ in s:
            pass
    return m.id


if __name__ == "__main__":
    async def main():
        async with virtax.AsyncClient() as c:
            tid = await ensure_tiny_rootfs_template(c)
            print("Template ID:", tid)
            vm_id = await make_tiny_vm(c, "tiny-probe-vm", "PROBE-OK", tid)
            print("Tiny VM running:", vm_id)
            await c.machine.stop(vm_id, force=True, wait=True)
            await c.machine.remove(vm_id)
            disks = [d.id for d in await c.disk.list(labels={TEMPLATE_LABEL: "vm"})]
            for did in disks:
                with contextlib.suppress(Exception):
                    await c.disk.remove(did)
            print("Probe verified tiny VM boots and cleaned up!")

    asyncio.run(main())
