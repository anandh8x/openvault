import os

import pytest

from openvault.crypto import CryptoError, load_repo_crypto, make_repo_config


def test_chunk_roundtrip_compressible_and_random():
    cfg, c = make_repo_config("correct horse battery staple")
    raw_text = b"the quick brown fox jumps over the lazy dog\n" * 20_000
    cid = c.chunk_id(raw_text)
    blob = c.seal_chunk(cid, raw_text)
    assert len(blob) < len(raw_text) // 2
    assert c.open_chunk(cid, blob, len(raw_text)) == raw_text

    rnd = os.urandom(262144)
    cid2 = c.chunk_id(rnd)
    blob2 = c.seal_chunk(cid2, rnd)
    assert len(blob2) >= len(rnd)
    assert c.open_chunk(cid2, blob2, len(rnd)) == rnd


def test_chunk_tamper_and_aad_binding():
    _, c = make_repo_config("passphrase-123")
    raw = b"A" * 262144
    cid = c.chunk_id(raw)
    blob = bytearray(c.seal_chunk(cid, raw))

    # Bit flip in ciphertext fails AEAD
    blob[-5] ^= 0x01
    with pytest.raises(CryptoError):
        c.open_chunk(cid, bytes(blob), len(raw))

    # Valid blob from a different chunk cannot be substituted under cid
    other_raw = b"B" * 262144
    other_blob = c.seal_chunk(c.chunk_id(other_raw), other_raw)
    with pytest.raises(CryptoError):
        c.open_chunk(cid, other_blob, len(other_raw))


def test_random_envelopes_differ_and_key_separation():
    _, c = make_repo_config("pass-xyz")
    raw = b"same plaintext content for chunk" * 5000
    cid = c.chunk_id(raw)
    b1 = c.seal_chunk(cid, raw)
    b2 = c.seal_chunk(cid, raw)
    assert b1 != b2, "random salt+nonce must make each encryption unique"
    assert c.open_chunk(cid, b1, len(raw)) == c.open_chunk(cid, b2, len(raw)) == raw

    # Chunk blob cannot be opened as a manifest, nor cross-snapshot manifest AAD
    m1 = c.seal_json(b"manifest", b"snap1", {"a": 1})
    with pytest.raises(CryptoError):
        c.open_json(b"manifest", b"snap2", m1)
    with pytest.raises(CryptoError):
        c.open_json(b"meta", b"snap1", m1)
    with pytest.raises(CryptoError):
        c.open_chunk(cid, m1, len(raw))


def test_wrong_passphrase_fails_config_load():
    cfg, c = make_repo_config("right-password")
    c2 = load_repo_crypto(cfg, "right-password")
    assert c2.open_json(b"manifest", b"id", c.seal_json(b"manifest", b"id", {"ok": True})) == {"ok": True}
    with pytest.raises(CryptoError):
        load_repo_crypto(cfg, "wrong-password")
