"""
Perbandingan ECC vs RSA: ukuran kunci, ukuran tanda tangan, dan waktu operasi.
  python benchmark.py
"""
import sys
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

MSG = b"benchmark message" * 10


def timeit(fn, n):
    t = time.perf_counter()
    for _ in range(n):
        out = fn()
    return (time.perf_counter() - t) / n * 1000, out


def der_pub_len(k):
    return len(k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))


print("Tabel 1. Ukuran kunci setara keamanan (NIST SP 800-57 Part 1 Rev. 5)")
print(f"  {'Keamanan':>9} | {'ECC (bit)':>9} | {'RSA (bit)':>9} | Rasio")
for sec, e, r in [(112, 224, 2048), (128, 256, 3072), (192, 384, 7680), (256, 521, 15360)]:
    print(f"  {sec:>9} | {e:>9} | {r:>9} | 1 : {r / e:.0f}")

rows = []
for name, gen, n_gen in [
    ("ECC P-256", lambda: ec.generate_private_key(ec.SECP256R1()), 200),
    ("ECC P-384", lambda: ec.generate_private_key(ec.SECP384R1()), 100),
    ("RSA-2048", lambda: rsa.generate_private_key(65537, 2048), 5),
    ("RSA-3072", lambda: rsa.generate_private_key(65537, 3072), 3),
]:
    t_gen, key = timeit(gen, n_gen)
    if name.startswith("ECC"):
        sign = lambda: key.sign(MSG, ec.ECDSA(hashes.SHA256()))
        t_sign, sig = timeit(sign, 200)
        t_ver, _ = timeit(lambda: key.public_key().verify(sig, MSG, ec.ECDSA(hashes.SHA256())), 200)
    else:
        pad = padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.MAX_LENGTH)
        t_sign, sig = timeit(lambda: key.sign(MSG, pad, hashes.SHA256()), 50)
        t_ver, _ = timeit(lambda: key.public_key().verify(sig, MSG, pad, hashes.SHA256()), 200)
    rows.append((name, der_pub_len(key), len(sig), t_gen, t_sign, t_ver))

print("\nTabel 2. Hasil pengukuran di mesin ini (library cryptography / OpenSSL)")
print(f"  {'Algoritma':<10} | {'PubKey DER':>10} | {'Signature':>9} | {'KeyGen ms':>9} | {'Sign ms':>7} | {'Verify ms':>9}")
for r in rows:
    print(f"  {r[0]:<10} | {r[1]:>8} B | {r[2]:>7} B | {r[3]:>9.3f} | {r[4]:>7.3f} | {r[5]:>9.3f}")
print("\nCatatan: P-256 dan RSA-3072 sama-sama ~128-bit security. ECDSA tanda tangan ~70 B (DER, bervariasi),")
print("RSA verify cepat karena e=65537 kecil, namun keygen & sign RSA jauh lebih lambat dan kuncinya jauh lebih besar.")
