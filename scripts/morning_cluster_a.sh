#!/usr/bin/env bash
# Usage: bash scripts/morning_cluster_a.sh <PUBLIC_IP> [ssh_key_path]
# Works for Cluster A, Cluster B, or any single server (run sequentially across servers,
# not in parallel, because setup-virtax-server.sh manages ~/.ssh/config and port-7400 tunnel units).
#
# Env:
#   VIRTAX_VERSION   Pin written to cluster.toml (default: 0.1.26). Never downgrades a live cluster:
#                    Virtax cluster rules only move forward, so fresh clusters must install target version.
#   SKIP_BASE_SETUP  Set to 1 to skip setup-virtax-server.sh when Virtax is already installed on the host.
set -euo pipefail

IP="${1:?usage: morning_cluster_a.sh <ip> [ssh_key]}"
KEY="${2:-$HOME/.ssh/laptop_key}"
VIRTAX_VERSION="${VIRTAX_VERSION:-0.1.26}"
SETUP="$HOME/virtax-one/setup-virtax-server.sh"
LOG="/tmp/ov-cluster-setup-${IP}.log"

if [ "${SKIP_BASE_SETUP:-0}" != "1" ]; then
  "$SETUP" "ubuntu@$IP" "$KEY" 2>&1 | tee "$LOG"
fi

WORK_DIR=$(awk -F': ' '/Cluster work dir:/{print $2; exit}' "$LOG" | awk '{print $1}' || true)
if [ -z "${WORK_DIR:-}" ] || [ ! -f "$WORK_DIR/cluster.toml" ]; then
  # Fallback for per-server directory convention used by setup-virtax-server.sh
  CAND="$HOME/virtax-one/servers/virtax-${IP//./-}"
  if [ -f "$CAND/cluster.toml" ]; then
    WORK_DIR="$CAND"
  else
    echo "Could not determine work dir from $LOG; check setup output." >&2
    exit 1
  fi
fi

ALIAS="virtax-${IP//./-}"
if ! ssh -G "$ALIAS" 2>/dev/null | awk '$1=="hostname"{print $2}' | grep -qx "$IP"; then
  ALIAS="ubuntu@$IP"
fi

# Pin cluster.toml to VIRTAX_VERSION for future `up` runs. Do NOT blindly run `up` on an older version:
# a cluster that has already agreed to newer rules refuses older releases.
sed -i -E "s/^version = \".*\"$/version = \"${VIRTAX_VERSION}\"/" "$WORK_DIR/cluster.toml"
echo "Pinned $WORK_DIR/cluster.toml to version = \"$VIRTAX_VERSION\"."

tar -C "$(dirname "$0")/.." --exclude=.venv --exclude=.git --exclude=.tools --exclude=.pytest_cache --exclude=__pycache__ --exclude='*.egg-info' -cf - src scripts pyproject.toml build/vbackup-mover \
  | ssh "$ALIAS" 'mkdir -p /home/ubuntu/openvault && tar -C /home/ubuntu/openvault -xf -'
ssh "$ALIAS" 'bash /home/ubuntu/openvault/scripts/install_server_env.sh'

ssh "$ALIAS" 'umask 077; cat > ~/.openvault-api-key' < "$WORK_DIR/.virtax-state/api-key"

# Verify controller on server can talk to local control plane; clean setup-virtax-server.sh smoke-1 VM + its disks.
ssh "$ALIAS" "export VIRTAX_API=10.255.255.251 VIRTAX_API_KEY=\"\$(cat ~/.openvault-api-key)\"; /home/ubuntu/openvault/.venv/bin/python - '$VIRTAX_VERSION'" <<'PY'
import asyncio, sys, virtax
expected_version = sys.argv[1]
async def main():
    async with virtax.AsyncClient() as c:
        v = await c.cluster.version()
        print("Server control-plane build=", getattr(v, "build", None), "rules=", getattr(v, "rules", None))
        if int(getattr(v, "rules", 0)) > 14:
            raise SystemExit(f"Cluster rules {v.rules} newer than tested rules 14 (Virtax {expected_version})")
        for m in await c.machine.list():
            if m.name == "smoke-1":
                print("Removing setup smoke VM:", m.id)
                dids = [str(d.disk) for d in m.shape.devices if isinstance(d, virtax.BlockDevice)]
                try:
                    await c.machine.stop(m.id, force=True, wait=True)
                except Exception:
                    pass
                try:
                    await c.machine.remove(m.id)
                except Exception:
                    pass
                for did in dids:
                    for _ in range(30):
                        try:
                            await c.disk.remove(did)
                            break
                        except Exception:
                            await asyncio.sleep(1)
asyncio.run(main())
PY

# Disable laptop port-7400 tunnel unit so terminating instances later never triggers FUMonitor alerts.
ALIAS_SAFE=$(printf '%s' "$ALIAS" | tr -c 'A-Za-z0-9_-' '-')
systemctl --user disable --now "virtax-api-tunnel-${ALIAS_SAFE}.service" >/dev/null 2>&1 || true

echo ""
echo "Cluster ready on $IP (work dir: $WORK_DIR, ssh alias: $ALIAS)."
echo "Run live smoke on it with:"
echo "  ssh $ALIAS 'export VIRTAX_API=10.255.255.251 VIRTAX_API_KEY=\"\$(cat ~/.openvault-api-key)\"; PYTHONPATH=/home/ubuntu/openvault/src /home/ubuntu/openvault/.venv/bin/python -u /home/ubuntu/openvault/scripts/live_smoke.py'"
