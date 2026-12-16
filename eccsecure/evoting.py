"""
E-voting berbasis ECC ElGamal (varian "exponential"/aditif) pada P-256.

  Kunci pemilu  : Q = x*G, dengan x = x_1 + ... + x_t dibagi ke t trustee (Q = sum Q_i);
                  tiap trustee membuktikan tahu x_i (Schnorr PoK) untuk mencegah rogue-key attack
  Enkripsi suara: Enc(m) = (A, B) = (k*G, m*G + k*Q),   m in {0, 1}
  Homomorfik    : Enc(m1) + Enc(m2) = ((k1+k2)G, (m1+m2)G + (k1+k2)Q) = Enc(m1 + m2)
  Dekripsi total: M = B - sum(x_i * A) = (total)*G, lalu total dicari brute force (kecil, <= jumlah pemilih)

Setiap surat suara (one-hot, satu ciphertext per kandidat) dilengkapi:
  * bukti zero-knowledge disjungtif (Cramer-Damgard-Schoenmakers) bahwa tiap slot berisi 0 ATAU 1,
  * bukti Chaum-Pedersen bahwa jumlah semua slot = 1 (tepat satu pilihan),
  * tanda tangan ECDSA pemilih (pemilih terdaftar, satu orang satu suara).
Bukti dibuat non-interaktif dengan Fiat-Shamir (SHA-256) dan diikat ke election_id + voter_id.

Aritmetika titik memakai ecc_math.py (implementasi sendiri, TIDAK constant-time):
prototipe edukatif, bukan sistem pemilu produksi.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .ecc_math import INF, P256, Point, is_on_curve, point_add, point_neg, scalar_mult

C = P256
G = C.G
n = C.n


class BallotRejected(Exception):
    pass


# ---------------------------------------------------------------- point helpers
def mul(k: int, P: Point) -> Point:
    return scalar_mult(k, P, C)


def add(*pts: Point) -> Point:
    R: Point = INF
    for P in pts:
        R = point_add(R, P, C)
    return R


def sub(P: Point, Q: Point) -> Point:
    return point_add(P, point_neg(Q, C), C)


def enc_point(P: Point) -> str:
    return "00" if P is INF else "04" + P[0].to_bytes(32, "big").hex() + P[1].to_bytes(32, "big").hex()


def dec_point(h: str) -> Point:
    if h == "00":
        return INF
    b = bytes.fromhex(h)
    if len(b) != 65 or b[0] != 4:
        raise BallotRejected("Encoding titik tidak valid")
    P = (int.from_bytes(b[1:33], "big"), int.from_bytes(b[33:], "big"))
    if not (P[0] < C.p and P[1] < C.p and is_on_curve(P, C)):
        raise BallotRejected("Titik tidak berada pada kurva P-256 (invalid-curve)")
    return P


def rand_scalar() -> int:
    return secrets.randbelow(n - 1) + 1


def challenge(ctx: str, *pts: Point) -> int:
    """Fiat-Shamir: c = SHA-256(ctx || titik-titik) mod n."""
    h = hashlib.sha256(ctx.encode())
    for P in pts:
        h.update(bytes.fromhex(enc_point(P)))
    return int.from_bytes(h.digest(), "big") % n


# ---------------------------------------------------------------- ElGamal
@dataclass(frozen=True)
class Ciphertext:
    A: Point  # k*G
    B: Point  # m*G + k*Q

    def __add__(self, other: "Ciphertext") -> "Ciphertext":
        return Ciphertext(add(self.A, other.A), add(self.B, other.B))


ZERO_CT = Ciphertext(INF, INF)


def elgamal_encrypt(m: int, Q: Point, k: int | None = None) -> tuple[Ciphertext, int]:
    k = rand_scalar() if k is None else k
    return Ciphertext(mul(k, G), add(mul(m, G), mul(k, Q))), k


def small_dlog(M: Point, max_value: int) -> int:
    """Cari m dengan m*G = M untuk m kecil (0..max_value). Layak karena total suara kecil."""
    R: Point = INF
    for m in range(max_value + 1):
        if R == M:
            return m
        R = point_add(R, G, C)
    raise ValueError("Total di luar rentang (dekripsi/tally tidak valid)")


# ---------------------------------------------------------------- ZK proofs
def cp_prove(x: int, P1: Point, H1: Point, P2: Point, H2: Point, ctx: str) -> tuple[int, int]:
    """Chaum-Pedersen: buktikan log_P1(H1) = log_P2(H2) = x tanpa membuka x."""
    w = rand_scalar()
    c = challenge(ctx, P1, H1, P2, H2, mul(w, P1), mul(w, P2))
    return c, (w + c * x) % n


def cp_verify(proof, P1: Point, H1: Point, P2: Point, H2: Point, ctx: str) -> bool:
    c, s = proof
    T1 = sub(mul(s, P1), mul(c, H1))  # = w*P1 bila jujur
    T2 = sub(mul(s, P2), mul(c, H2))
    return c == challenge(ctx, P1, H1, P2, H2, T1, T2)


def prove_01(ct: Ciphertext, m: int, k: int, Q: Point, ctx: str) -> tuple[int, int, int, int]:
    """Bukti disjungtif: (A,B) mengenkripsi 0 ATAU 1, tanpa membocorkan yang mana.
    Cabang asli dibuktikan sungguhan, cabang lain disimulasikan. Hanya valid bila m in {0,1}."""
    real = 1 if m else 0
    fake = 1 - real
    c_f, s_f = rand_scalar(), rand_scalar()
    T = [None, None]
    T[fake] = (sub(mul(s_f, G), mul(c_f, ct.A)), sub(mul(s_f, Q), mul(c_f, sub(ct.B, mul(fake, G)))))
    w = rand_scalar()
    T[real] = (mul(w, G), mul(w, Q))
    c = challenge(ctx, ct.A, ct.B, *T[0], *T[1])
    c_r = (c - c_f) % n
    s_r = (w + c_r * k) % n
    cs = {real: (c_r, s_r), fake: (c_f, s_f)}
    return cs[0][0], cs[1][0], cs[0][1], cs[1][1]


def verify_01(ct: Ciphertext, proof, Q: Point, ctx: str) -> bool:
    c0, c1, s0, s1 = proof
    T = [(sub(mul(s, G), mul(c, ct.A)), sub(mul(s, Q), mul(c, sub(ct.B, mul(i, G)))))
         for i, (c, s) in enumerate(((c0, s0), (c1, s1)))]
    return (c0 + c1) % n == challenge(ctx, ct.A, ct.B, *T[0], *T[1])


# ---------------------------------------------------------------- trustees (kunci terbagi)
@dataclass
class Trustee:
    name: str
    x: int = field(default_factory=rand_scalar, repr=False)

    @property
    def Q(self) -> Point:
        return mul(self.x, G)

    def public_info(self) -> dict:
        """Kunci publik Q_i + bukti Schnorr bahwa trustee mengetahui x_i (CP dengan P1 = P2 = G)."""
        c, s = cp_prove(self.x, G, self.Q, G, self.Q, f"keygen|{self.name}")
        return {"name": self.name, "Q": enc_point(self.Q), "proof": [hex(c), hex(s)]}

    def partial_decrypt(self, ct: Ciphertext, ctx: str) -> dict:
        """D_i = x_i * A, plus bukti bahwa log_G(Q_i) = log_A(D_i)."""
        D = mul(self.x, ct.A)
        c, s = cp_prove(self.x, G, self.Q, ct.A, D, ctx)
        return {"trustee": self.name, "D": enc_point(D), "proof": [hex(c), hex(s)]}


def election_key(trustee_pubs: list[Point]) -> Point:
    return add(*trustee_pubs)


# ---------------------------------------------------------------- ballots
def _ctx(election_id: str, voter_id: str, slot) -> str:
    return f"{election_id}|{voter_id}|{slot}"


def _signed_bytes(ballot: dict) -> bytes:
    return json.dumps({k: v for k, v in ballot.items() if k != "signature"}, sort_keys=True,
                      separators=(",", ":")).encode()


def encrypt_ballot(votes: list[int], election_id: str, voter_id: str, Q: Point,
                   voter_priv: ec.EllipticCurvePrivateKey) -> dict:
    """votes: vektor one-hot, mis. [0,1,0] = pilih kandidat ke-2.
    (Vektor curang seperti [0,2,0] atau [1,1,0] tetap dienkripsi, tetapi buktinya akan gagal diverifikasi.)"""
    cts, ks, proofs = [], [], []
    for j, m in enumerate(votes):
        ct, k = elgamal_encrypt(m, Q)
        cts.append(ct)
        ks.append(k)
        proofs.append([hex(v) for v in prove_01(ct, m, k, Q, _ctx(election_id, voter_id, j))])
    total = sum(cts, ZERO_CT)
    K = sum(ks) % n
    c, s = cp_prove(K, G, total.A, Q, sub(total.B, G), _ctx(election_id, voter_id, "sum"))
    ballot = {
        "election_id": election_id,
        "voter_id": voter_id,
        "ciphertexts": [[enc_point(ct.A), enc_point(ct.B)] for ct in cts],
        "proofs01": proofs,
        "proof_sum": [hex(c), hex(s)],
    }
    sig = voter_priv.sign(_signed_bytes(ballot), ec.ECDSA(hashes.SHA256()))
    ballot["signature"] = base64.b64encode(sig).decode()
    return ballot


def make_ballot(choice: int, n_candidates: int, election_id: str, voter_id: str, Q: Point,
                voter_priv: ec.EllipticCurvePrivateKey) -> dict:
    return encrypt_ballot([int(i == choice) for i in range(n_candidates)], election_id, voter_id, Q, voter_priv)


# ---------------------------------------------------------------- bulletin board
class Election:
    """Papan buletin publik: memverifikasi & menyimpan surat suara, menjumlahkan, memverifikasi hasil."""

    def __init__(self, election_id: str, candidates: list[str], trustee_keys: list[dict],
                 voters: dict[str, ec.EllipticCurvePublicKey]):
        self.id = election_id
        self.candidates = candidates
        self.trustee_pubs = []
        for t in trustee_keys:
            Qi = dec_point(t["Q"])
            if not cp_verify([int(v, 16) for v in t["proof"]], G, Qi, G, Qi, f"keygen|{t['name']}"):
                raise ValueError(f"Trustee {t['name']}: bukti kepemilikan x_i tidak valid (rogue-key attack)")
            self.trustee_pubs.append(Qi)
        self.Q = election_key(self.trustee_pubs)
        self.voters = voters  # daftar pemilih terdaftar: voter_id -> kunci publik ECDSA
        self.ballots: dict[str, dict] = {}

    def cast(self, ballot: dict) -> None:
        vid = ballot.get("voter_id")
        if ballot.get("election_id") != self.id:
            raise BallotRejected("Surat suara untuk pemilu lain")
        if vid not in self.voters:
            raise BallotRejected(f"Pemilih '{vid}' tidak terdaftar")
        if vid in self.ballots:
            raise BallotRejected(f"Pemilih '{vid}' sudah memilih (double voting)")
        try:
            self.voters[vid].verify(base64.b64decode(ballot["signature"]), _signed_bytes(ballot),
                                    ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            raise BallotRejected("Tanda tangan ECDSA pemilih tidak valid")
        if len(ballot["ciphertexts"]) != len(self.candidates):
            raise BallotRejected("Jumlah slot tidak sesuai jumlah kandidat")
        if len(ballot["proofs01"]) != len(self.candidates):  # zip() di bawah berhenti diam-diam bila bukti kurang
            raise BallotRejected("Jumlah bukti ZK tidak sesuai jumlah kandidat")
        cts = [Ciphertext(dec_point(a), dec_point(b)) for a, b in ballot["ciphertexts"]]
        for j, (ct, pf) in enumerate(zip(cts, ballot["proofs01"])):
            if not verify_01(ct, [int(v, 16) for v in pf], self.Q, _ctx(self.id, vid, j)):
                raise BallotRejected(f"Bukti ZK slot {j} gagal: isi bukan 0/1")
        total = sum(cts, ZERO_CT)
        if not cp_verify([int(v, 16) for v in ballot["proof_sum"]], G, total.A, self.Q, sub(total.B, G),
                         _ctx(self.id, vid, "sum")):
            raise BallotRejected("Bukti ZK jumlah gagal: bukan tepat satu pilihan")
        self.ballots[vid] = ballot

    def aggregate(self) -> list[Ciphertext]:
        """Penjumlahan homomorfik per kandidat: tidak ada surat suara yang didekripsi."""
        agg = [ZERO_CT] * len(self.candidates)
        for b in self.ballots.values():
            agg = [s + Ciphertext(dec_point(a), dec_point(bb)) for s, (a, bb) in zip(agg, b["ciphertexts"])]
        return agg

    def verify_tally(self, counts: list[int], partials: list[list[dict]]) -> bool:
        """Siapa pun dapat memeriksa hasil: partials[j][i] = dekripsi parsial trustee i untuk kandidat j."""
        if not len(counts) == len(partials) == len(self.candidates):
            return False  # hasil harus mencakup semua kandidat
        for j, (ct, count, parts) in enumerate(zip(self.aggregate(), counts, partials)):
            if len(parts) != len(self.trustee_pubs):
                return False
            Ds = []
            for Qi, p in zip(self.trustee_pubs, parts):
                D = dec_point(p["D"])
                if not cp_verify([int(v, 16) for v in p["proof"]], G, Qi, ct.A, D, f"{self.id}|tally|{j}"):
                    return False
                Ds.append(D)
            if sub(ct.B, add(*Ds)) != mul(count, G):
                return False
        return True


def tally(election: Election, trustees: list[Trustee]) -> tuple[list[int], list[list[dict]]]:
    """Setiap trustee mendekripsi parsial ciphertext AGREGAT saja; hasil = B - sum(D_i) = total*G."""
    counts, partials = [], []
    for j, ct in enumerate(election.aggregate()):
        parts = [t.partial_decrypt(ct, f"{election.id}|tally|{j}") for t in trustees]
        M = sub(ct.B, add(*(dec_point(p["D"]) for p in parts)))
        counts.append(small_dlog(M, len(election.ballots)))
        partials.append(parts)
    return counts, partials
