"""
Implementasi EDUKATIF aritmetika kurva eliptik di atas F_p (bentuk Weierstrass
pendek: y^2 = x^3 + a*x + b mod p).

Tujuan modul ini: membuktikan bahwa kita memahami apa yang dilakukan library
`cryptography` secara internal. Modul ini dipakai untuk:
  1. Demo kurva mainan (p = 17) yang bisa dihitung manual.
  2. Membuktikan bahwa d*G yang kita hitung sendiri pada P-256 SAMA dengan
     kunci publik yang dihasilkan library (lihat tests/test_ecc_math.py).

PERINGATAN: scalar_mult di sini TIDAK constant-time (rentan timing side-channel).
Jangan dipakai untuk produksi; operasi kriptografi sesungguhnya memakai library.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

Point = Optional[Tuple[int, int]]  # None = titik di tak hingga (O), elemen identitas
INF: Point = None


@dataclass(frozen=True)
class Curve:
    name: str
    p: int  # modulus finite field F_p (bilangan prima)
    a: int
    b: int
    G: Tuple[int, int]  # titik basis (generator)
    n: int  # orde G: n*G = O
    h: int = 1  # kofaktor


# NIST P-256 / secp256r1 (FIPS 186-4, SEC 2)
P256 = Curve(
    name="P-256 (secp256r1)",
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,  # = p - 3
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    G=(
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    ),
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
)

# Kurva mainan untuk penjelasan manual: y^2 = x^3 + 2x + 2 mod 17, G = (5, 1), orde 19
TOY = Curve(name="Toy y^2=x^3+2x+2 mod 17", p=17, a=2, b=2, G=(5, 1), n=19)


def is_on_curve(P: Point, c: Curve) -> bool:
    if P is INF:
        return True
    x, y = P
    return (y * y - (x * x * x + c.a * x + c.b)) % c.p == 0


def point_neg(P: Point, c: Curve) -> Point:
    if P is INF:
        return INF
    x, y = P
    return (x, (-y) % c.p)


def point_add(P: Point, Q: Point, c: Curve) -> Point:
    """Penjumlahan titik P + Q (termasuk doubling saat P == Q)."""
    if P is INF:
        return Q
    if Q is INF:
        return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2 and (y1 + y2) % c.p == 0:
        return INF  # P + (-P) = O  (juga menangani doubling titik dengan y = 0)
    if P == Q:
        # gradien garis singgung: lambda = (3x^2 + a) / (2y)
        lam = (3 * x1 * x1 + c.a) * pow(2 * y1, -1, c.p) % c.p
    else:
        # gradien garis sekan: lambda = (y2 - y1) / (x2 - x1)
        lam = (y2 - y1) * pow(x2 - x1, -1, c.p) % c.p
    x3 = (lam * lam - x1 - x2) % c.p
    y3 = (lam * (x1 - x3) - y1) % c.p
    return (x3, y3)


def scalar_mult(k: int, P: Point, c: Curve) -> Point:
    """k*P dengan algoritma double-and-add (O(log k) operasi titik)."""
    if k % c.n == 0 or P is INF:
        return INF
    if k < 0:
        return scalar_mult(-k, point_neg(P, c), c)
    result: Point = INF
    addend = P
    while k:
        if k & 1:
            result = point_add(result, addend, c)
        addend = point_add(addend, addend, c)
        k >>= 1
    return result


def brute_force_dlog(Q: Point, c: Curve) -> int:
    """Selesaikan ECDLP (cari k dengan k*G = Q) secara brute force.
    Hanya mungkin pada kurva mainan; pada P-256 butuh ~2^128 operasi."""
    R: Point = INF
    for k in range(c.n):
        if R == Q:
            return k
        R = point_add(R, c.G, c)
    raise ValueError("Q tidak berada di subgrup yang dibangkitkan G")


def all_points(c: Curve) -> list:
    """Daftar semua titik afin pada kurva kecil (untuk demo)."""
    return [(x, y) for x in range(c.p) for y in range(c.p) if is_on_curve((x, y), c)]
