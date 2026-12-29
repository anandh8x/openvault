#!/usr/bin/env python3
import pathlib
import shutil
import sys

from grpc_tools import protoc

ROOT = pathlib.Path(__file__).resolve().parent.parent
PROTO_DIR = ROOT / "proto"
VAULT_DIR = PROTO_DIR / "vbackup" / "v1"
OUT_GO_TMP = ROOT / ".tools" / "gen-go"
OUT_PY = ROOT / "src" / "openvault"
PLUGIN_GO = ROOT / ".tools" / "bin" / "protoc-gen-go"


def main() -> None:
    if not PLUGIN_GO.exists():
        sys.exit(f"Missing {PLUGIN_GO}. Build it with: GOBIN=$PWD/.tools/bin go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.10")

    OUT_GO_TMP.mkdir(parents=True, exist_ok=True)
    OUT_PY.mkdir(parents=True, exist_ok=True)

    args_go = [
        "protoc",
        f"-I{PROTO_DIR}",
        f"--plugin=protoc-gen-go={PLUGIN_GO}",
        f"--go_out=paths=source_relative:{OUT_GO_TMP}",
        "vbackup/v1/vault.proto",
    ]
    rc = protoc.main(args_go)
    if rc != 0:
        sys.exit(f"Go protoc failed with {rc}")

    go_dest = ROOT / "internal" / "gen" / "vault"
    go_dest.mkdir(parents=True, exist_ok=True)
    shutil.copy2(OUT_GO_TMP / "vbackup" / "v1" / "vault.pb.go", go_dest / "vault.pb.go")

    args_py = [
        "protoc",
        f"-I{VAULT_DIR}",
        f"--python_out={OUT_PY}",
        "vault.proto",
    ]
    rc = protoc.main(args_py)
    if rc != 0:
        sys.exit(f"Python protoc failed with {rc}")

    print("Generated internal/gen/vault/vault.pb.go and src/openvault/vault_pb2.py")


if __name__ == "__main__":
    main()
