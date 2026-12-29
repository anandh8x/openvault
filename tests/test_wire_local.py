import asyncio
import json
import os
import pathlib
import socket

import pytest

from openvault.wire import MoverClient, open_tcp_stream, pb

ROOT = pathlib.Path(__file__).resolve().parent.parent
BINARY = ROOT / "build" / "vbackup-mover"


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.mark.asyncio
async def test_python_client_against_real_go_binary(tmp_path):
    assert BINARY.exists(), "build Go binary first: go build -o build/vbackup-mover ./cmd/vbackup-mover"
    img = tmp_path / "disk.img"
    size = 4 * 1024 * 1024
    raw = bytearray(size)
    raw[0:32] = b"OPEN-VAULT-HEADER-MARKER-123456"
    raw[2 * 1024 * 1024 : 2 * 1024 * 1024 + 12] = b"SECOND-MiB-PG"
    img.write_bytes(raw)

    port = free_port()
    env = dict(os.environ, OPENVAULT_TEST_BLOCK_MAP=json.dumps({"vb0": str(img)}))
    proc = await asyncio.create_subprocess_exec(
        str(BINARY), "listen", str(port), "0",
        env=env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        # Wait for port listening
        for _ in range(50):
            try:
                c = MoverClient(await open_tcp_stream("127.0.0.1", port))
                await c.connect(timeout=0.5)
                break
            except Exception:
                await asyncio.sleep(0.1)
        else:
            raise RuntimeError("mover did not start listening")

        rep = await c.call(pb.PROBE)
        assert "openvault-wire/1" in rep.info

        opened = await c.call(pb.OPEN_RO, block="vb0", expected_size=size)
        assert opened.size == size
        handle = opened.handle

        w0 = await c.call(pb.READ, handle=handle, offset=0, length=1 << 20)
        assert not w0.zero and w0.data[:32] == raw[:32]

        w1 = await c.call(pb.READ, handle=handle, offset=1 << 20, length=1 << 20)
        assert w1.zero and len(w1.data) == 0

        # Parallel reads across 4 independent connections sharing the handle
        async def read_window(i: int) -> bytes:
            mc = MoverClient(await open_tcp_stream("127.0.0.1", port))
            await mc.connect()
            try:
                r = await mc.call(pb.READ, handle=handle, offset=i * (1 << 20), length=1 << 20)
                return b"\x00" * (1 << 20) if r.zero else r.data
            finally:
                await mc.close()

        parts = await asyncio.gather(*(read_window(i) for i in range(4)))
        assert b"".join(parts) == bytes(raw)
        await c.call(pb.CLOSE, handle=handle)

        # Write + zero operations
        rw = await c.call(pb.OPEN_RW, block="vb0", expected_size=size)
        payload = os.urandom(4096)
        await c.call(pb.WRITE, handle=rw.handle, offset=4096, data=payload, length=len(payload))
        z = await c.call(pb.ZERO, handle=rw.handle, offset=0, length=65536)
        assert z.method in ("discard", "write", "mixed")
        await c.call(pb.SYNC, handle=rw.handle)
        await c.call(pb.CLOSE, handle=rw.handle)

        on_disk = img.read_bytes()
        assert on_disk[:65536] == b"\x00" * 65536, "zero op must clear pre-existing bytes"
        assert on_disk[4096 : 4096 + len(payload)] == b"\x00" * len(payload)
        assert on_disk[65536 : 65536 + 32] == raw[65536 : 65536 + 32]

        closed = await c.call(pb.CLOSE_ALL)
        assert closed is not None
        await c.close()
    finally:
        proc.terminate()
        try:
            await asyncio.wait_for(proc.wait(), timeout=5)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
