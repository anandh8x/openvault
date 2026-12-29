from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone

import zstandard
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"OV01"
HEADER_LEN = 4 + 32 + 12
CHUNK_SIZE = 256 * 1024
FORMAT_VERSION = 1


class CryptoError(ValueError):
    pass


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def derive_master_key(passphrase: str, config: dict) -> bytes:
    kdf = config["kdf"]
    if kdf.get("name") != "scrypt":
        raise CryptoError(f"unsupported kdf: {kdf}")
    n, r, p = int(kdf["n"]), int(kdf["r"]), int(kdf["p"])
    # Pin scrypt cost bounds so a malicious config cannot request huge memory/CPU.
    if n < 1024 or n > 131072 or r < 1 or r > 16 or p < 1 or p > 8 or n & (n - 1) != 0:
        raise CryptoError("scrypt parameters out of allowed bounds")
    salt = base64.b64decode(kdf["salt_b64"])
    return hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=32,
        maxmem=256 * 1024 * 1024,
    )


def make_repo_config(passphrase: str, chunk_size: int = CHUNK_SIZE) -> tuple[dict, "RepoCrypto"]:
    salt = secrets.token_bytes(16)
    config = {
        "format": "openvault-repo",
        "version": FORMAT_VERSION,
        "repo_id": secrets.token_hex(16),
        "chunk_size": chunk_size,
        "hash": "hmac-sha256",
        "cipher": "aes-256-gcm",
        "compression": "zstd",
        "kdf": {"name": "scrypt", "n": 32768, "r": 8, "p": 1, "salt_b64": base64.b64encode(salt).decode()},
        "created_at": utc_now_iso(),
    }
    master = derive_master_key(passphrase, config)
    config["key_id"] = hashlib.sha256(master).hexdigest()[:16]
    config["key_check"] = hmac.new(master, b"openvault-key-check-v1", hashlib.sha256).hexdigest()[:16]
    return config, RepoCrypto(master, config)


def load_repo_crypto(config: dict, passphrase: str) -> "RepoCrypto":
    if config.get("format") != "openvault-repo" or config.get("version") != FORMAT_VERSION:
        raise CryptoError("unsupported repository format or version")
    if int(config.get("chunk_size", 0)) != CHUNK_SIZE:
        raise CryptoError(f"unsupported chunk_size: {config.get('chunk_size')}")
    master = derive_master_key(passphrase, config)
    expected_id = hashlib.sha256(master).hexdigest()[:16]
    expected_check = hmac.new(master, b"openvault-key-check-v1", hashlib.sha256).hexdigest()[:16]
    if config.get("key_id") != expected_id or not hmac.compare_digest(config.get("key_check", ""), expected_check):
        raise CryptoError("wrong passphrase or repository config mismatch")
    return RepoCrypto(master, config)


@dataclass
class RepoCrypto:
    master_key: bytes
    config: dict

    def __repr__(self) -> str:
        return f"<RepoCrypto repo_id={self.config.get('repo_id')} (keys redacted)>"

    @property
    def repo_id(self) -> str:
        return self.config["repo_id"]

    def _dedup_key(self) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=base64.b64decode(self.config["kdf"]["salt_b64"]),
            info=b"openvault-dedup-key-v1",
        ).derive(self.master_key)

    def chunk_id(self, raw: bytes) -> str:
        return hmac.new(self._dedup_key(), raw, hashlib.sha256).hexdigest()

    def _object_key(self, kind: bytes, obj_id: bytes, salt: bytes) -> bytes:
        info = b"openvault-obj-key-v1|" + kind + b"|" + obj_id
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(self.master_key)

    def _aad(self, kind: bytes, obj_id: bytes) -> bytes:
        return b"openvault-aad-v1|" + self.repo_id.encode() + b"|" + kind + b"|" + obj_id + b"|1"

    def seal(self, kind: bytes, obj_id: bytes, plaintext: bytes) -> bytes:
        salt = secrets.token_bytes(32)
        nonce = secrets.token_bytes(12)
        key = self._object_key(kind, obj_id, salt)
        ct = AESGCM(key).encrypt(nonce, plaintext, self._aad(kind, obj_id))
        return MAGIC + salt + nonce + ct

    def open_envelope(self, kind: bytes, obj_id: bytes, blob: bytes) -> bytes:
        if len(blob) < HEADER_LEN + 16 or blob[:4] != MAGIC:
            raise CryptoError(f"invalid {kind.decode()} envelope header")
        salt = blob[4:36]
        nonce = blob[36:48]
        ct = blob[48:]
        key = self._object_key(kind, obj_id, salt)
        try:
            return AESGCM(key).decrypt(nonce, ct, self._aad(kind, obj_id))
        except InvalidTag as e:
            raise CryptoError(f"{kind.decode()} authentication tag invalid (tampered or wrong key)") from e

    def encode_chunk_plain(self, raw: bytes) -> tuple[bytes, bool]:
        # flag 0 = raw, flag 1 = zstd
        comp = zstandard.ZstdCompressor(level=3, write_checksum=False).compress(raw)
        if len(comp) < len(raw):
            return b"\x01" + len(raw).to_bytes(4, "big") + comp, True
        return b"\x00" + len(raw).to_bytes(4, "big") + raw, False

    def seal_chunk(self, cid: str, raw: bytes) -> bytes:
        if len(bytes.fromhex(cid)) != 32:
            raise CryptoError("cid must be 32-byte hex")
        plain, _ = self.encode_chunk_plain(raw)
        return self.seal(b"chunk", cid.encode(), plain)

    def open_chunk(self, cid: str, blob: bytes, expected_raw_len: int) -> bytes:
        if len(bytes.fromhex(cid)) != 32:
            raise CryptoError("cid must be 32-byte hex")
        plain = self.open_envelope(b"chunk", cid.encode(), blob)
        if len(plain) < 5:
            raise CryptoError("chunk plaintext too short")
        flag = plain[0]
        raw_len = int.from_bytes(plain[1:5], "big")
        if raw_len != expected_raw_len:
            raise CryptoError(f"chunk raw length mismatch: header {raw_len} vs expected {expected_raw_len}")
        payload = plain[5:]
        if flag == 0:
            raw = payload
        elif flag == 1:
            try:
                with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(payload)) as reader:
                    raw = reader.read(expected_raw_len + 1)
            except zstandard.ZstdError as e:
                raise CryptoError(f"zstd decompression failed: {e}") from e
        else:
            raise CryptoError(f"unknown chunk codec flag {flag}")
        if len(raw) != expected_raw_len:
            raise CryptoError(f"decoded chunk length {len(raw)} != {expected_raw_len}")
        actual_cid = self.chunk_id(raw)
        if not hmac.compare_digest(actual_cid, cid):
            raise CryptoError("chunk content HMAC does not match chunk ID")
        return raw

    def seal_json(self, kind: bytes, obj_id: bytes, obj: dict) -> bytes:
        raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        comp = zstandard.ZstdCompressor(level=3).compress(raw)
        flag = b"\x01" if len(comp) < len(raw) else b"\x00"
        payload = flag + (comp if flag == b"\x01" else raw)
        return self.seal(kind, obj_id, payload)

    def open_json(self, kind: bytes, obj_id: bytes, blob: bytes, max_raw: int = 256 * 1024 * 1024) -> dict:
        plain = self.open_envelope(kind, obj_id, blob)
        if len(plain) < 1:
            raise CryptoError("empty json envelope")
        flag = plain[0]
        if flag == 0:
            raw = plain[1:]
        elif flag == 1:
            try:
                with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(plain[1:])) as reader:
                    raw = reader.read(max_raw + 1)
            except zstandard.ZstdError as e:
                raise CryptoError(f"manifest zstd failed: {e}") from e
        else:
            raise CryptoError(f"unknown manifest codec flag {flag}")
        if len(raw) > max_raw:
            raise CryptoError("decompressed JSON exceeds size limit")
        return json.loads(raw.decode("utf-8"))
