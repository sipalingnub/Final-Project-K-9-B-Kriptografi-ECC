"""
Inti kriptografi sistem: pengiriman pesan/file terenkripsi dan bertanda tangan.

Skema (mirip ECIES + tanda tangan pengirim):
  Pengirim A (kunci statik ECDSA: d_A, Q_A)  ->  Penerima B (kunci statik ECDH: d_B, Q_B)
    1. A membuat kunci efemeral (e, E = e*G) untuk SETIAP pesan.
    2. Rahasia bersama  S = e*Q_B = e*d_B*G = d_B*E   (ECDH), ambil koordinat-x.
    3. K = HKDF-SHA256(S, salt=msg_id, info=konteks)  -> kunci AES 256-bit.
    4. C = AES-256-GCM(K, nonce, plaintext, AAD=header)  -> kerahasiaan + integritas.
    5. sig = ECDSA-SHA256(d_A, header || nonce || C)    -> autentikasi + non-repudiation.
  B memverifikasi sig dengan Q_A yang dipercaya, cek kesegaran/replay, lalu dekripsi.

Kurva: NIST P-256 (secp256r1), tingkat keamanan ~128 bit.
"""
from __future__ import annotations

import base64
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CURVE = ec.SECP256R1()
VERSION = 1
ALG = "ECDH-P256+HKDF-SHA256+AES-256-GCM+ECDSA-P256-SHA256"
HKDF_INFO = b"FP-Kripto-ECC v1 | AES-256-GCM key"
MAX_AGE_SECONDS = 300  # pesan lebih tua dari 5 menit ditolak
MAX_CLOCK_SKEW = 60  # toleransi jam pengirim lebih cepat


# ---------------------------------------------------------------- error types
class SecurityError(Exception):
    """Basis semua penolakan keamanan."""


class WrongRecipient(SecurityError):
    pass


class SignatureInvalid(SecurityError):
    pass


class MessageExpired(SecurityError):
    pass


class ReplayDetected(SecurityError):
    pass


class DecryptionFailed(SecurityError):
    pass


# ---------------------------------------------------------------- key management
def generate_keypair() -> ec.EllipticCurvePrivateKey:
    """Kunci privat d diambil acak dari [1, n-1] oleh CSPRNG OS; Q = d*G."""
    return ec.generate_private_key(CURVE)


def pub_bytes(pub: ec.EllipticCurvePublicKey) -> bytes:
    """Encoding titik tak-terkompresi SEC1: 0x04 || X (32B) || Y (32B) = 65 byte."""
    return pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def pub_from_bytes(data: bytes) -> ec.EllipticCurvePublicKey:
    """Library MEMVALIDASI bahwa titik berada pada kurva (mencegah invalid-curve attack)."""
    return ec.EllipticCurvePublicKey.from_encoded_point(CURVE, data)


def fingerprint(pub: ec.EllipticCurvePublicKey) -> str:
    h = hashes.Hash(hashes.SHA256())
    h.update(pub_bytes(pub))
    return h.finalize()[:8].hex(":")


def save_private_key(key: ec.EllipticCurvePrivateKey, path: Path, password: Optional[bytes] = None) -> None:
    enc = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc))


def save_public_key(pub: ec.EllipticCurvePublicKey, path: Path) -> None:
    path.write_bytes(pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))


def load_private_key(path: Path, password: Optional[bytes] = None) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=password)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != CURVE.name:
        raise ValueError("Kunci privat bukan kunci EC P-256")
    return key


def load_public_key(path: Path) -> ec.EllipticCurvePublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != CURVE.name:
        raise ValueError("Kunci publik bukan kunci EC P-256")
    return key


# ---------------------------------------------------------------- helpers
def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _b64d(s: str) -> bytes:
    return base64.b64decode(s, validate=True)


def _canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


HEADER_FIELDS = ("v", "alg", "sender_pub", "recipient_pub", "eph_pub", "msg_id", "timestamp", "filename")


def _header_bytes(env: dict) -> bytes:
    return _canonical({k: env[k] for k in HEADER_FIELDS})


def _signed_bytes(env: dict) -> bytes:
    """Data yang ditandatangani = header || nonce || ciphertext (semua kecuali signature)."""
    return _canonical({k: v for k, v in env.items() if k != "signature"})


def derive_key(shared_secret: bytes, salt: bytes, eph_pub: bytes, recipient_pub: bytes) -> bytes:
    """HKDF-SHA256: ubah koordinat-x hasil ECDH (tidak seragam) menjadi kunci AES 256-bit seragam.
    info mengikat kunci ke konteks protokol dan kedua kunci publik."""
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=salt, info=HKDF_INFO + eph_pub + recipient_pub
    ).derive(shared_secret)


# ---------------------------------------------------------------- replay protection
class ReplayGuard:
    """Menyimpan msg_id yang sudah diterima. Persisten ke file JSON bila path diberikan."""

    def __init__(self, path: Optional[Path] = None):
        self.path = path
        self.seen: set[str] = set()
        if path and path.exists():
            self.seen = set(json.loads(path.read_text()))

    def check(self, msg_id: str) -> None:
        if msg_id in self.seen:
            raise ReplayDetected(f"msg_id {msg_id} sudah pernah diterima (replay attack)")

    def mark(self, msg_id: str) -> None:
        self.seen.add(msg_id)
        if self.path:
            self.path.write_text(json.dumps(sorted(self.seen)))


# ---------------------------------------------------------------- encrypt / decrypt
@dataclass
class Received:
    plaintext: bytes
    filename: Optional[str]
    sender_fingerprint: str
    msg_id: str
    timestamp: int


def encrypt(
    plaintext: bytes,
    sender_priv: ec.EllipticCurvePrivateKey,
    recipient_pub: ec.EllipticCurvePublicKey,
    filename: Optional[str] = None,
    now: Optional[int] = None,
) -> dict:
    eph_priv = ec.generate_private_key(CURVE)  # e, unik per pesan -> forward secrecy sisi pengirim
    eph_pub_b = pub_bytes(eph_priv.public_key())  # E = e*G
    rec_pub_b = pub_bytes(recipient_pub)
    msg_id = os.urandom(16)

    shared = eph_priv.exchange(ec.ECDH(), recipient_pub)  # x-koordinat dari e*Q_B
    key = derive_key(shared, msg_id, eph_pub_b, rec_pub_b)

    env = {
        "v": VERSION,
        "alg": ALG,
        "sender_pub": _b64e(pub_bytes(sender_priv.public_key())),
        "recipient_pub": _b64e(rec_pub_b),
        "eph_pub": _b64e(eph_pub_b),
        "msg_id": msg_id.hex(),
        "timestamp": int(time.time()) if now is None else now,
        "filename": filename,
    }
    nonce = os.urandom(12)  # 96-bit nonce GCM; kunci K unik per pesan sehingga tidak ada reuse
    ct = AESGCM(key).encrypt(nonce, plaintext, _header_bytes(env))
    env["nonce"] = _b64e(nonce)
    env["ciphertext"] = _b64e(ct)
    env["signature"] = _b64e(sender_priv.sign(_signed_bytes(env), ec.ECDSA(hashes.SHA256())))
    return env


def decrypt(
    env: dict,
    recipient_priv: ec.EllipticCurvePrivateKey,
    trusted_sender_pub: ec.EllipticCurvePublicKey,
    replay_guard: ReplayGuard,
    now: Optional[int] = None,
) -> Received:
    if env.get("v") != VERSION or env.get("alg") != ALG:
        raise SecurityError("Versi/algoritma tidak didukung")

    # 1. Pesan memang untuk saya?
    if _b64d(env["recipient_pub"]) != pub_bytes(recipient_priv.public_key()):
        raise WrongRecipient("Pesan tidak ditujukan untuk kunci privat ini")

    # 2. Pengirim = kunci publik yang dipercaya, dan tanda tangan ECDSA valid
    if _b64d(env["sender_pub"]) != pub_bytes(trusted_sender_pub):
        raise SignatureInvalid("Kunci publik pengirim tidak cocok dengan kunci yang dipercaya")
    try:
        trusted_sender_pub.verify(_b64d(env["signature"]), _signed_bytes(env), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise SignatureInvalid("Tanda tangan ECDSA tidak valid (pesan dimodifikasi / bukan dari pengirim)")

    # 3. Kesegaran & replay
    now = int(time.time()) if now is None else now
    age = now - int(env["timestamp"])
    if age > MAX_AGE_SECONDS or age < -MAX_CLOCK_SKEW:
        raise MessageExpired(f"Timestamp di luar jendela waktu (umur {age} detik)")
    replay_guard.check(env["msg_id"])

    # 4. ECDH + HKDF + AES-GCM
    eph_pub_b = _b64d(env["eph_pub"])
    eph_pub = pub_from_bytes(eph_pub_b)
    shared = recipient_priv.exchange(ec.ECDH(), eph_pub)  # x-koordinat dari d_B*E
    key = derive_key(shared, bytes.fromhex(env["msg_id"]), eph_pub_b, pub_bytes(recipient_priv.public_key()))
    try:
        pt = AESGCM(key).decrypt(_b64d(env["nonce"]), _b64d(env["ciphertext"]), _header_bytes(env))
    except InvalidTag:
        raise DecryptionFailed("Tag AES-GCM tidak valid (ciphertext/header dimodifikasi atau kunci salah)")

    replay_guard.mark(env["msg_id"])  # tandai hanya setelah seluruh verifikasi sukses
    return Received(pt, env["filename"], fingerprint(trusted_sender_pub), env["msg_id"], int(env["timestamp"]))
