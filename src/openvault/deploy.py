from __future__ import annotations

import asyncio
from pathlib import Path

import virtax

from .wire import MoverClient, open_tunnel_stream

REMOTE_MOVER_PATH = Path("/tmp/openvault-mover")


async def deploy_mover(
    client: virtax.AsyncClient,
    rescue_machine_id: str,
    binary_path: str | Path,
    *,
    port: int = 17770,
    keep_name: str = "openvault-mover",
    startup_timeout: float = 60.0,
) -> MoverClient:
    """Uploads static mover binary into a running oci rescue VM via Virtax fs.write
    and launches it with keep=True so it survives caller disconnects."""
    data = Path(binary_path).read_bytes()
    await client.fs.write(rescue_machine_id, str(REMOTE_MOVER_PATH), data, mode=0o755)

    cmd = await client.inside.exec(
        rescue_machine_id,
        [str(REMOTE_MOVER_PATH), "listen", str(port), "0"],
        keep=True,
        as_=keep_name,
    )
    # keep=True leaves the process running when the caller disconnects.
    await cmd.aclose()

    deadline = asyncio.get_running_loop().time() + startup_timeout
    last_err: Exception | None = None
    while asyncio.get_running_loop().time() < deadline:
        tunnel = None
        try:
            tunnel = await open_tunnel_stream(client, rescue_machine_id, port)
            mc = MoverClient(tunnel)
            await mc.connect(timeout=5.0)
            return mc
        except Exception as e:
            last_err = e
            if tunnel is not None:
                try:
                    await tunnel.close()
                except Exception:
                    pass
            await asyncio.sleep(0.5)
    raise TimeoutError(f"mover did not come up on {rescue_machine_id}:{port} within {startup_timeout}s: {last_err}")
