"""Uji implementasi aritmetika kurva edukatif, termasuk kecocokan dengan library."""
from cryptography.hazmat.primitives.asymmetric import ec

from eccsecure.ecc_math import (
    INF, P256, TOY, all_points, brute_force_dlog, is_on_curve, point_add, point_neg, scalar_mult,
)


def test_toy_curve_group():
    pts = all_points(TOY)
    assert len(pts) + 1 == 19  # 18 titik afin + O = 19 (prima, jadi siklik)
    assert scalar_mult(2, TOY.G, TOY) == (6, 3)
    assert scalar_mult(19, TOY.G, TOY) is INF  # n*G = O
    assert point_add(TOY.G, point_neg(TOY.G, TOY), TOY) is INF


def test_group_laws_toy():
    P, Q, R = (scalar_mult(k, TOY.G, TOY) for k in (3, 7, 11))
    assert point_add(P, Q, TOY) == point_add(Q, P, TOY)  # komutatif
    assert point_add(point_add(P, Q, TOY), R, TOY) == point_add(P, point_add(Q, R, TOY), TOY)  # asosiatif
    assert scalar_mult(3 + 7, TOY.G, TOY) == point_add(P, Q, TOY)  # (a+b)G = aG + bG


def test_toy_ecdh_and_ecdlp():
    a, b = 3, 9
    A, B = scalar_mult(a, TOY.G, TOY), scalar_mult(b, TOY.G, TOY)
    assert scalar_mult(a, B, TOY) == scalar_mult(b, A, TOY)  # a(bG) = b(aG)
    assert brute_force_dlog(A, TOY) == a  # ECDLP mudah karena n kecil


def test_p256_params():
    assert P256.a == P256.p - 3
    assert is_on_curve(P256.G, P256)
    assert scalar_mult(P256.n, P256.G, P256) is INF


def test_p256_public_key_matches_library():
    """Q = d*G hasil implementasi sendiri == kunci publik dari OpenSSL."""
    for _ in range(3):
        key = ec.generate_private_key(ec.SECP256R1())
        d = key.private_numbers().private_value
        pub = key.public_key().public_numbers()
        assert scalar_mult(d, P256.G, P256) == (pub.x, pub.y)


def test_p256_ecdh_matches_library():
    a = ec.generate_private_key(ec.SECP256R1())
    b = ec.generate_private_key(ec.SECP256R1())
    lib_shared = a.exchange(ec.ECDH(), b.public_key())
    B = b.public_key().public_numbers()
    x, _ = scalar_mult(a.private_numbers().private_value, (B.x, B.y), P256)
    assert x.to_bytes(32, "big") == lib_shared
