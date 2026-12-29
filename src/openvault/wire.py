from __future__ import annotations

import asyncio
import struct
from typing import Protocol

import virtax

from . import vault_pb2 as pb

MAX_FRAME = 8 * 1024 * 1024
MAGIC = "openvault-wire/1"


class ByteStream(Protocol):
    async def send_bytes(self, data: bytes) -> None: ...
    async def recv_chunk(self) -> bytes: ...
    async def close(self) -> None: ...


class VirtaxTunnelStream:
    def __init__(self, tunnel) -> None:
        self._t = tunnel

    async def send_bytes(self, data: bytes) -> None:
        await self._t.send(virtax.Chunk(bytes=data))

    async def recv_chunk(self) -> bytes:
        try:
            item = await self._t.__anext__()
        except StopAsyncIteration:
            return b""
        if item is None or len(item.bytes) == 0:
            # Empty chunk on a tunnel indicates a cut (end arrives as StopAsyncIteration via _piece=None).
            return b""
        return bytes(item.bytes)

    async def close(self) -> None:
        await self._t.aclose()


class TcpStream:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._r = reader
        self._w = writer

    async def send_bytes(self, data: bytes) -> None:
        self._w.write(data)
        await self._w.drain()

    async def recv_chunk(self) -> bytes:
        chunk = await self._r.read(65536)
        return bytes(chunk)

    async def close(self) -> None:
        self._w.close()
        try:
            await self._w.wait_closed()
        except Exception:
            pass


async def open_tunnel_stream(client: virtax.AsyncClient, machine_id: str, port: int) -> VirtaxTunnelStream:
    t = await client.inside.tunnel(machine_id, port=port)
    return VirtaxTunnelStream(t)


async def open_tcp_stream(host: str, port: int) -> TcpStream:
    r, w = await asyncio.open_connection(host, port)
    return TcpStream(r, w)


class MoverClient:
    """Length-prefixed protobuf client speaking to one mover connection."""

    def __init__(self, stream: ByteStream) -> None:
        self._stream = stream
        self._buf = bytearray()
        self._seq = 0
        self.server_sha = ""

    async def connect(self, timeout: float = 15.0) -> None:
        async with asyncio.timeout(timeout):
            hello = await self._recv_message()
        if hello.seq != 0 or hello.info != MAGIC:
            raise RuntimeError(f"unexpected mover greeting: seq={hello.seq} info={hello.info!r}")
        self.server_sha = hello.data.decode("ascii", "ignore")

    async def call(self, op: int, *, timeout: float = 60.0, **fields) -> pb.Reply:
        self._seq += 1
        req = pb.Request(seq=self._seq, op=op, **fields)
        body = req.SerializeToString()
        if len(body) > MAX_FRAME - 4:
            raise ValueError(f"request frame too large: {len(body)}")
        frame = struct.pack("!I", len(body)) + body
        async with asyncio.timeout(timeout):
            await self._stream.send_bytes(frame)
            rep = await self._recv_message()
        if rep.seq != req.seq:
            raise RuntimeError(f"mover seq mismatch: sent {req.seq}, got {rep.seq}")
        if rep.error:
            raise OSError(rep.errno or 5, f"{rep.error} (errno={rep.errno})")
        return rep

    async def _recv_message(self) -> pb.Reply:
        while len(self._buf) < 4:
            chunk = await self._stream.recv_chunk()
            if not chunk:
                raise ConnectionError("mover stream closed before frame header")
            self._buf.extend(chunk)
        n = struct.unpack("!I", bytes(self._buf[:4]))[0]
        if n == 0 or n > MAX_FRAME:
            raise RuntimeError(f"invalid mover frame length {n}")
        while len(self._buf) < 4 + n:
            chunk = await self._stream.recv_chunk()
            if not chunk:
                raise ConnectionError(f"mover stream closed mid-frame ({len(self._buf)-4}/{n} bytes)")
            self._buf.extend(chunk)
        body = bytes(self._buf[4 : 4 + n])
        del self._buf[: 4 + n]
        rep = pb.Reply()
        rep.ParseFromString(body)
        return rep

    async def close(self) -> None:
        await self._stream.close()

    async def __aenter__(self) -> "MoverClient":
        await self.connect()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()


from collections.abc import Awaitable, Callable
from typing import Any


class SingleClientPool:
    """Adapts one MoverClient-like object to the TunnelPool worker interface (for tests)."""

    def __init__(self, mc: Any) -> None:
        self.mcs = [mc]

    async def map_workers(self, jobs: list[Any], worker: Callable[[Any, Any], Awaitable[Any]]) -> list[Any]:
        results = []
        for j in jobs:
            results.append(await worker(self.mcs[0], j))
        return results


class TunnelPool:
    """N independent MoverClient tunnels over Inside/Tunnel.
    Each worker coroutine exclusively owns one MoverClient at a time -> stream seq never interleaves."""

    def __init__(self, mcs: list[MoverClient]) -> None:
        self.mcs = mcs

    @classmethod
    async def open(cls, client: virtax.AsyncClient, machine_id: str, *, n: int = 8, port: int = 17770) -> "TunnelPool":
        async def open_one() -> MoverClient:
            t = await open_tunnel_stream(client, machine_id, port)
            mc = MoverClient(t)
            await mc.connect(timeout=25)
            return mc

        mcs = list(await asyncio.gather(*(open_one() for _ in range(n))))
        return cls(mcs)

    async def map_workers(self, jobs: list[Any], worker: Callable[[Any, Any], Awaitable[Any]]) -> list[Any]:
        if not jobs:
            return []
        results: list[Any] = [None] * len(jobs)
        next_idx = 0

        async def run_worker(mc: MoverClient) -> None:
            nonlocal next_idx
            while True:
                i = next_idx
                next_idx += 1
                if i >= len(jobs):
                    return
                results[i] = await worker(mc, jobs[i])

        nworkers = min(len(self.mcs), len(jobs))
        try:
            async with asyncio.TaskGroup() as tg:
                for k in range(nworkers):
                    tg.create_task(run_worker(self.mcs[k]))
        except* Exception as eg:
            raise eg.exceptions[0]
        return results

    async def close(self) -> None:
        await asyncio.gather(*(mc.close() for mc in self.mcs), return_exceptions=True)
