"""
CLI aplikasi.  Contoh:
  python -m eccsecure.cli keygen  --name alice
  python -m eccsecure.cli keygen  --name bob
  python -m eccsecure.cli encrypt --sender keys/alice.key --recipient keys/bob.pub --in rahasia.pdf --out paket.json
  python -m eccsecure.cli decrypt --key keys/bob.key --sender keys/alice.pub --in paket.json --out-dir inbox
"""
from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

from . import crypto_core as cc


def _load_priv(path: Path):
    try:
        return cc.load_private_key(path)
    except TypeError:  # PEM terenkripsi -> butuh password
        return cc.load_private_key(path, getpass.getpass(f"Password untuk {path}: ").encode())


def cmd_keygen(a):
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    key = cc.generate_keypair()
    pw = getpass.getpass("Password kunci privat: ").encode() if a.protect else None
    cc.save_private_key(key, out / f"{a.name}.key", pw)
    cc.save_public_key(key.public_key(), out / f"{a.name}.pub")
    print(f"[OK] {out / (a.name + '.key')} (privat) dan {out / (a.name + '.pub')} (publik)")
    print(f"     Fingerprint: {cc.fingerprint(key.public_key())}")


def cmd_encrypt(a):
    src = Path(a.inp)
    env = cc.encrypt(src.read_bytes(), _load_priv(Path(a.sender)), cc.load_public_key(Path(a.recipient)), src.name)
    Path(a.out).write_text(json.dumps(env, indent=2))
    print(f"[OK] {src.name} ({src.stat().st_size} B) -> {a.out}  msg_id={env['msg_id']}")


def cmd_decrypt(a):
    env = json.loads(Path(a.inp).read_text())
    guard = cc.ReplayGuard(Path(a.replay_db))
    try:
        r = cc.decrypt(env, _load_priv(Path(a.key)), cc.load_public_key(Path(a.sender)), guard)
    except cc.SecurityError as e:
        print(f"[DITOLAK] {type(e).__name__}: {e}")
        sys.exit(1)
    out_dir = Path(a.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    dest = out_dir / Path(r.filename or "pesan.bin").name  # .name mencegah path traversal
    dest.write_bytes(r.plaintext)
    print(f"[OK] Tanda tangan valid dari {r.sender_fingerprint}; disimpan ke {dest} ({len(r.plaintext)} B)")


def main(argv=None):
    p = argparse.ArgumentParser(prog="eccsecure", description="Pesan/file terenkripsi ECDH+AES-GCM+ECDSA (P-256)")
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="Buat pasangan kunci P-256")
    k.add_argument("--name", required=True)
    k.add_argument("--out-dir", default="keys")
    k.add_argument("--protect", action="store_true", help="Enkripsi kunci privat dengan password")
    k.set_defaults(func=cmd_keygen)

    e = sub.add_parser("encrypt", help="Enkripsi + tanda tangani file")
    e.add_argument("--sender", required=True, help="Kunci privat pengirim (.key)")
    e.add_argument("--recipient", required=True, help="Kunci publik penerima (.pub)")
    e.add_argument("--in", dest="inp", required=True)
    e.add_argument("--out", required=True)
    e.set_defaults(func=cmd_encrypt)

    d = sub.add_parser("decrypt", help="Verifikasi + dekripsi paket")
    d.add_argument("--key", required=True, help="Kunci privat penerima (.key)")
    d.add_argument("--sender", required=True, help="Kunci publik pengirim yang dipercaya (.pub)")
    d.add_argument("--in", dest="inp", required=True)
    d.add_argument("--out-dir", default="inbox")
    d.add_argument("--replay-db", default="seen_ids.json")
    d.set_defaults(func=cmd_decrypt)

    a = p.parse_args(argv)
    a.func(a)


if __name__ == "__main__":
    main()
