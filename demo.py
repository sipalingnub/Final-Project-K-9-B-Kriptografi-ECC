"""
Demo end-to-end untuk rekaman video.
  python demo.py           -> jalan terus
  python demo.py --pause   -> berhenti tiap bagian (tekan Enter), cocok saat merekam
"""
import base64
import copy
import json
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

from eccsecure import crypto_core as cc
from eccsecure.ecc_math import P256, TOY, all_points, brute_force_dlog, scalar_mult

PAUSE = "--pause" in sys.argv
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")


def section(title):
    if PAUSE:
        input("\n[Enter untuk lanjut] ")
    print("\n" + "=" * 72 + f"\n  {title}\n" + "=" * 72)


def short(b: bytes, n=16) -> str:
    h = b.hex()
    return h if len(h) <= 2 * n else f"{h[:n]}...{h[-8:]} ({len(b)} B)"


def attack(label, fn):
    try:
        fn()
        print(f"  [!!] {label}: DITERIMA (seharusnya tidak!)")
    except cc.SecurityError as e:
        print(f"  [DITOLAK] {label}\n            -> {type(e).__name__}: {e}")


# --------------------------------------------------------------------------
section("1. KONSEP: kurva mainan y^2 = x^3 + 2x + 2 (mod 17), G = (5,1)")
pts = all_points(TOY)
print(f"  Jumlah titik = {len(pts)} titik afin + O = {len(pts) + 1} = orde n (prima)")
print("  Kelipatan G : " + ", ".join(f"{k}G={scalar_mult(k, TOY.G, TOY)}" for k in range(1, 6)) + ", ...")
a, b = 3, 9
A, B = scalar_mult(a, TOY.G, TOY), scalar_mult(b, TOY.G, TOY)
print(f"  ECDH mainan : a={a} -> A=aG={A} ; b={b} -> B=bG={B}")
print(f"                a*B = {scalar_mult(a, B, TOY)}  ==  b*A = {scalar_mult(b, A, TOY)}")
print(f"  ECDLP mainan: dari A={A} brute force -> a = {brute_force_dlog(A, TOY)}  (mudah karena n=19)")
print(f"  Pada P-256 n ~ 2^256 -> brute force/Pollard rho butuh ~2^128 operasi (tidak layak)")

# --------------------------------------------------------------------------
section("2. KEY GENERATION P-256 + verifikasi dengan implementasi sendiri")
alice, bob, eve = cc.generate_keypair(), cc.generate_keypair(), cc.generate_keypair()
d = alice.private_numbers().private_value
Q = alice.public_key().public_numbers()
mine = scalar_mult(d, P256.G, P256)
print(f"  Kunci privat Alice d  = {hex(d)[:20]}...  (256 bit acak, 1 <= d < n)")
print(f"  Kunci publik  Q = d*G : x = {hex(Q.x)[:20]}...")
print(f"                          y = {hex(Q.y)[:20]}...")
print(f"  d*G hitungan sendiri (double-and-add) == library?  {mine == (Q.x, Q.y)}")
print(f"  Fingerprint Alice {cc.fingerprint(alice.public_key())} | Bob {cc.fingerprint(bob.public_key())}")

# --------------------------------------------------------------------------
section("3. ALICE -> BOB : enkripsi pesan (ECDH efemeral + HKDF + AES-GCM + ECDSA)")
msg = "Rapat dipindah ke jam 15.00. Kode akses: 7319".encode()
env = cc.encrypt(msg, alice, bob.public_key())
eph_b = base64.b64decode(env["eph_pub"])
eph = cc.pub_from_bytes(eph_b)
print(f"  Plaintext        : {msg.decode()}")
print(f"  Kunci efemeral E : {short(eph_b)}")
s_bob = bob.exchange(ec.ECDH(), eph)
E = eph.public_numbers()
print(f"  ECDH d_B*E (lib) : {short(s_bob)}")
print(f"  ECDH d_B*E (kita): {short(scalar_mult(bob.private_numbers().private_value, (E.x, E.y), P256)[0].to_bytes(32, 'big'))}")
print(f"  Nonce GCM        : {short(base64.b64decode(env['nonce']))}")
print(f"  Ciphertext+tag   : {short(base64.b64decode(env['ciphertext']))}")
print(f"  Signature ECDSA  : {short(base64.b64decode(env['signature']))} (DER r,s)")
print("  Paket JSON (dipotong):")
print("   " + json.dumps({k: (v[:24] + '...' if isinstance(v, str) and len(v) > 27 else v) for k, v in env.items()},
                         indent=1).replace("\n", "\n   "))

# --------------------------------------------------------------------------
section("4. BOB menerima : verifikasi tanda tangan -> cek replay -> dekripsi")
guard = cc.ReplayGuard()
r = cc.decrypt(copy.deepcopy(env), bob, alice.public_key(), guard)
print(f"  [OK] Signature valid dari {r.sender_fingerprint}")
print(f"  [OK] Plaintext: {r.plaintext.decode()}")

section("5. KIRIM FILE (biner)")
with tempfile.TemporaryDirectory() as tmp:
    f = Path(tmp) / "laporan_keuangan.pdf"
    f.write_bytes(b"%PDF-1.7 " + bytes(range(256)) * 400)
    fenv = cc.encrypt(f.read_bytes(), alice, bob.public_key(), f.name)
    fr = cc.decrypt(fenv, bob, alice.public_key(), guard)
    print(f"  {f.name}: {f.stat().st_size} B -> paket {len(json.dumps(fenv))} B -> didekripsi {len(fr.plaintext)} B")
    print(f"  Identik byte-per-byte: {fr.plaintext == f.read_bytes()}")

# --------------------------------------------------------------------------
section("6. SKENARIO SERANGAN")


def tampered(field, flip=True, value=None):
    e = copy.deepcopy(env)
    if flip:
        raw = bytearray(base64.b64decode(e[field]))
        raw[-1] ^= 1
        e[field] = base64.b64encode(bytes(raw)).decode()
    else:
        e[field] = value
    return e


fresh = cc.ReplayGuard
attack("Ciphertext diubah 1 bit", lambda: cc.decrypt(tampered("ciphertext"), bob, alice.public_key(), fresh()))
attack("Nama file diganti 'virus.exe'",
       lambda: cc.decrypt(tampered("filename", False, "virus.exe"), bob, alice.public_key(), fresh()))
attack("Eve membuka paket dengan kunci privatnya", lambda: cc.decrypt(env, eve, alice.public_key(), fresh()))
forged = cc.encrypt(b"Transfer 10 juta ke rek. Eve", eve, bob.public_key())
forged["sender_pub"] = env["sender_pub"]
attack("Eve memalsukan pesan atas nama Alice", lambda: cc.decrypt(forged, bob, alice.public_key(), fresh()))
attack("Replay: paket lama dikirim ulang", lambda: cc.decrypt(copy.deepcopy(env), bob, alice.public_key(), guard))
old = cc.encrypt(b"pesan lama", alice, bob.public_key(), now=1_700_000_000)
attack("Pesan kedaluwarsa (timestamp lama)", lambda: cc.decrypt(old, bob, alice.public_key(), fresh()))
try:
    cc.pub_from_bytes(b"\x04" + (1).to_bytes(32, "big") * 2)
    print("  [!!] Titik invalid diterima")
except ValueError:
    print("  [DITOLAK] Titik efemeral (1,1) bukan di P-256 -> invalid-curve attack dicegah")

print("\nSelesai. Detail ukuran kunci ECC vs RSA: python benchmark.py")
