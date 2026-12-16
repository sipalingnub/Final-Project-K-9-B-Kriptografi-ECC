"""Uji fungsional normal dan skenario serangan/gagal."""
import base64
import copy

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from eccsecure import crypto_core as cc


@pytest.fixture
def parties():
    return {n: cc.generate_keypair() for n in ("alice", "bob", "eve")}


def _send(p, msg=b"Halo Bob, ini rahasia.", **kw):
    return cc.encrypt(msg, p["alice"], p["bob"].public_key(), **kw)


def _recv(p, env, guard=None, key="bob", sender="alice", **kw):
    return cc.decrypt(env, p[key], p[sender].public_key(), guard or cc.ReplayGuard(), **kw)


def _flip_b64(s: str, idx: int = 0) -> str:
    b = bytearray(base64.b64decode(s))
    b[idx] ^= 0x01
    return base64.b64encode(bytes(b)).decode()


# ---------------------------------------------------------------- normal
def test_roundtrip_text(parties):
    r = _recv(parties, _send(parties))
    assert r.plaintext == b"Halo Bob, ini rahasia."


def test_roundtrip_binary_file(parties):
    data = bytes(range(256)) * 4000  # ~1 MB data biner
    r = _recv(parties, _send(parties, data, filename="data.bin"))
    assert r.plaintext == data and r.filename == "data.bin"


def test_same_plaintext_different_ciphertext(parties):
    e1, e2 = _send(parties), _send(parties)
    assert e1["ciphertext"] != e2["ciphertext"] and e1["eph_pub"] != e2["eph_pub"]


def test_ciphertext_has_gcm_tag(parties):
    env = _send(parties, b"x" * 100)
    assert len(base64.b64decode(env["ciphertext"])) == 100 + 16


def test_encrypted_private_key_roundtrip(tmp_path, parties):
    path = tmp_path / "k.pem"
    cc.save_private_key(parties["alice"], path, b"pw-kuat")
    with pytest.raises(TypeError):
        cc.load_private_key(path)
    k = cc.load_private_key(path, b"pw-kuat")
    assert k.private_numbers() == parties["alice"].private_numbers()


# ---------------------------------------------------------------- tampering
@pytest.mark.parametrize("field", ["ciphertext", "nonce", "eph_pub"])
def test_tampered_binary_field_rejected(parties, field):
    env = _send(parties)
    env[field] = _flip_b64(env[field], -1 if field != "eph_pub" else 5)
    with pytest.raises(cc.SecurityError):
        _recv(parties, env)


@pytest.mark.parametrize("field,value", [("filename", "virus.exe"), ("timestamp", 1), ("msg_id", "00" * 16)])
def test_tampered_header_rejected(parties, field, value):
    env = _send(parties, filename="laporan.pdf")
    env[field] = value
    with pytest.raises(cc.SignatureInvalid):
        _recv(parties, env)


def test_signature_forged_by_eve_rejected(parties):
    """Eve mengubah isi lalu menandatangani ulang dengan kuncinya sendiri."""
    env = cc.encrypt(b"Transfer ke rekening Eve", parties["eve"], parties["bob"].public_key())
    env["sender_pub"] = _send(parties)["sender_pub"]  # mengaku sebagai Alice
    with pytest.raises(cc.SignatureInvalid):
        _recv(parties, env)


def test_message_from_untrusted_sender_rejected(parties):
    env = cc.encrypt(b"hai", parties["eve"], parties["bob"].public_key())
    with pytest.raises(cc.SignatureInvalid):
        _recv(parties, env)  # Bob hanya mempercayai kunci publik Alice


@pytest.mark.parametrize("field", ["ciphertext", "filename"])
def test_gcm_rejects_tampering_even_with_valid_signature(parties, field):
    """Lapisan kedua: tanda tangan dibuat ulang (valid) setelah modifikasi, sehingga hanya tag GCM yang menahan."""
    env = _send(parties, filename="laporan.pdf")
    env[field] = _flip_b64(env[field]) if field == "ciphertext" else "virus.exe"
    env["signature"] = base64.b64encode(
        parties["alice"].sign(cc._signed_bytes(env), ec.ECDSA(hashes.SHA256()))).decode()
    with pytest.raises(cc.DecryptionFailed):
        _recv(parties, env)


# ---------------------------------------------------------------- wrong key
def test_wrong_recipient_rejected(parties):
    with pytest.raises(cc.WrongRecipient):
        _recv(parties, _send(parties), key="eve")


def test_eve_raw_ecdh_cannot_decrypt(parties):
    """Walau Eve melewati semua pemeriksaan, kunci AES dari d_Eve*E salah -> tag GCM gagal."""
    env = _send(parties)
    eph = cc.pub_from_bytes(base64.b64decode(env["eph_pub"]))
    wrong_shared = parties["eve"].exchange(ec.ECDH(), eph)
    key = cc.derive_key(wrong_shared, bytes.fromhex(env["msg_id"]), base64.b64decode(env["eph_pub"]),
                        base64.b64decode(env["recipient_pub"]))
    with pytest.raises(InvalidTag):
        AESGCM(key).decrypt(base64.b64decode(env["nonce"]), base64.b64decode(env["ciphertext"]),
                            cc._header_bytes(env))


def test_invalid_curve_point_rejected():
    bad = b"\x04" + (1).to_bytes(32, "big") + (1).to_bytes(32, "big")  # (1,1) tidak di P-256
    with pytest.raises(ValueError):
        cc.pub_from_bytes(bad)


# ---------------------------------------------------------------- replay / freshness
def test_replay_rejected(parties):
    env, guard = _send(parties), cc.ReplayGuard()
    _recv(parties, copy.deepcopy(env), guard)
    with pytest.raises(cc.ReplayDetected):
        _recv(parties, env, guard)


def test_replay_guard_persists(tmp_path, parties):
    env, db = _send(parties), tmp_path / "seen.json"
    _recv(parties, env, cc.ReplayGuard(db))
    with pytest.raises(cc.ReplayDetected):
        _recv(parties, env, cc.ReplayGuard(db))  # "restart" aplikasi


def test_expired_message_rejected(parties):
    env = _send(parties, now=1_000_000)
    with pytest.raises(cc.MessageExpired):
        _recv(parties, env, now=1_000_000 + cc.MAX_AGE_SECONDS + 1)


def test_failed_message_not_marked_seen(parties):
    env, guard = _send(parties), cc.ReplayGuard()
    bad = copy.deepcopy(env)
    bad["ciphertext"] = _flip_b64(bad["ciphertext"])
    with pytest.raises(cc.SecurityError):
        _recv(parties, bad, guard)
    assert _recv(parties, env, guard).plaintext  # pesan asli tetap bisa diterima
