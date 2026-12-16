"""Uji e-voting ECC ElGamal: kebenaran, homomorfisme, ZK proof, dan skenario curang."""
import base64
import copy

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from eccsecure import evoting as ev

CANDIDATES = ["Ani", "Budi", "Citra"]


@pytest.fixture(scope="module")
def setup():
    trustees = [ev.Trustee(f"T{i}") for i in range(1, 4)]
    voter_keys = {f"v{i}": ec.generate_private_key(ec.SECP256R1()) for i in range(1, 6)}
    return trustees, voter_keys


def new_election(setup):
    trustees, voter_keys = setup
    return ev.Election("pilkahim-2026", CANDIDATES, [t.public_info() for t in trustees],
                       {v: k.public_key() for v, k in voter_keys.items()})


def ballot(el, setup, vid, choice=None, votes=None):
    priv = setup[1][vid]
    if votes is not None:
        return ev.encrypt_ballot(votes, el.id, vid, el.Q, priv)
    return ev.make_ballot(choice, len(CANDIDATES), el.id, vid, el.Q, priv)


# ---------------------------------------------------------------- ElGamal & homomorphism
def test_elgamal_homomorphic_addition():
    x = ev.rand_scalar()
    Q = ev.mul(x, ev.G)
    total = ev.ZERO_CT
    for m in (1, 0, 1, 1):
        total = total + ev.elgamal_encrypt(m, Q)[0]
    M = ev.sub(total.B, ev.mul(x, total.A))
    assert ev.small_dlog(M, 10) == 3


def test_elgamal_probabilistic():
    Q = ev.mul(ev.rand_scalar(), ev.G)
    assert ev.elgamal_encrypt(1, Q)[0] != ev.elgamal_encrypt(1, Q)[0]


def test_distributed_key_equals_sum_of_shares(setup):
    trustees, _ = setup
    x = sum(t.x for t in trustees) % ev.n
    assert ev.election_key([t.Q for t in trustees]) == ev.mul(x, ev.G)


# ---------------------------------------------------------------- full election
def test_full_election_correct_and_verifiable(setup):
    el = new_election(setup)
    for vid, choice in zip(["v1", "v2", "v3", "v4", "v5"], [0, 1, 1, 2, 1]):
        el.cast(ballot(el, setup, vid, choice))
    counts, partials = ev.tally(el, setup[0])
    assert counts == [1, 3, 1]
    assert el.verify_tally(counts, partials)
    assert not el.verify_tally([1, 4, 0], partials)  # hasil dimanipulasi terdeteksi


def test_tally_needs_all_trustees(setup):
    el = new_election(setup)
    el.cast(ballot(el, setup, "v1", 0))
    ct = el.aggregate()[0]
    D = ev.add(*(ev.mul(t.x, ct.A) for t in setup[0][:2]))  # hanya 2 dari 3 trustee
    with pytest.raises(ValueError):
        ev.small_dlog(ev.sub(ct.B, D), 5)


def test_forged_partial_decryption_rejected(setup):
    el = new_election(setup)
    el.cast(ballot(el, setup, "v1", 2))
    counts, partials = ev.tally(el, setup[0])
    fake = ev.Trustee("palsu").partial_decrypt(el.aggregate()[0], f"{el.id}|tally|0")
    partials[0][0] = fake
    assert not el.verify_tally(counts, partials)


# ---------------------------------------------------------------- cheating / attacks
def test_vote_value_two_rejected(setup):
    el = new_election(setup)
    with pytest.raises(ev.BallotRejected, match="slot 1"):
        el.cast(ballot(el, setup, "v1", votes=[0, 2, 0]))


def test_vote_negative_rejected(setup):
    el = new_election(setup)
    with pytest.raises(ev.BallotRejected, match="slot 0"):
        el.cast(ballot(el, setup, "v1", votes=[-1, 1, 1]))


def test_vote_two_candidates_rejected(setup):
    el = new_election(setup)
    with pytest.raises(ev.BallotRejected, match="jumlah"):
        el.cast(ballot(el, setup, "v1", votes=[1, 1, 0]))


def test_empty_vote_rejected(setup):
    el = new_election(setup)
    with pytest.raises(ev.BallotRejected, match="jumlah"):
        el.cast(ballot(el, setup, "v1", votes=[0, 0, 0]))


def test_double_voting_rejected(setup):
    el = new_election(setup)
    el.cast(ballot(el, setup, "v1", 0))
    with pytest.raises(ev.BallotRejected, match="sudah memilih"):
        el.cast(ballot(el, setup, "v1", 1))


def test_unregistered_voter_rejected(setup):
    el = new_election(setup)
    outsider = ec.generate_private_key(ec.SECP256R1())
    b = ev.make_ballot(0, 3, el.id, "mallory", el.Q, outsider)
    with pytest.raises(ev.BallotRejected, match="tidak terdaftar"):
        el.cast(b)


def test_impersonation_rejected(setup):
    """v2 membuat surat suara atas nama v1 (ditandatangani kunci v2)."""
    el = new_election(setup)
    b = ev.make_ballot(0, 3, el.id, "v1", el.Q, setup[1]["v2"])
    with pytest.raises(ev.BallotRejected, match="Tanda tangan"):
        el.cast(b)


def test_tampered_ciphertext_rejected(setup):
    el = new_election(setup)
    b = ballot(el, setup, "v1", 0)
    b["ciphertexts"][0], b["ciphertexts"][1] = b["ciphertexts"][1], b["ciphertexts"][0]
    with pytest.raises(ev.BallotRejected, match="Tanda tangan"):
        el.cast(b)


def test_ballot_copying_rejected(setup):
    """v2 menyalin ciphertext + bukti milik v1 lalu menandatanganinya sendiri -> bukti terikat voter_id."""
    el = new_election(setup)
    b1 = ballot(el, setup, "v1", 2)
    el.cast(b1)
    copied = copy.deepcopy(b1)
    copied["voter_id"] = "v2"
    copied["signature"] = base64.b64encode(
        setup[1]["v2"].sign(ev._signed_bytes(copied), ec.ECDSA(hashes.SHA256()))).decode()
    with pytest.raises(ev.BallotRejected, match="Bukti ZK"):
        el.cast(copied)


def test_invalid_curve_point_rejected():
    with pytest.raises(ev.BallotRejected, match="kurva"):
        ev.dec_point("04" + "00" * 31 + "01" + "00" * 31 + "01")


def test_rogue_key_trustee_rejected(setup):
    """Trustee-3 memilih Q3 = x'G - Q1 - Q2 agar kunci pemilu = x'G (dia sendiri bisa dekripsi semua)."""
    trustees, voter_keys = setup
    x_attacker = ev.rand_scalar()
    Q3 = ev.sub(ev.mul(x_attacker, ev.G), ev.add(trustees[0].Q, trustees[1].Q))
    assert ev.election_key([trustees[0].Q, trustees[1].Q, Q3]) == ev.mul(x_attacker, ev.G)  # serangan berhasil tanpa PoK
    fake_proof = ev.cp_prove(x_attacker, ev.G, Q3, ev.G, Q3, "keygen|T3")  # tidak tahu log_G(Q3)
    rogue = {"name": "T3", "Q": ev.enc_point(Q3), "proof": [hex(v) for v in fake_proof]}
    with pytest.raises(ValueError, match="rogue-key"):
        ev.Election("x", CANDIDATES, [trustees[0].public_info(), trustees[1].public_info(), rogue],
                    {v: k.public_key() for v, k in voter_keys.items()})


def test_missing_zk_proofs_rejected(setup):
    """Vektor [4,-3,0] lolos bukti jumlah = 1; bukti 0/1 dihapus agar pemeriksaan per slot terlewat."""
    el = new_election(setup)
    b = ballot(el, setup, "v1", votes=[4, -3, 0])
    for kept in (0, 2):  # tanpa bukti sama sekali, dan bukti hanya untuk sebagian slot
        bad = copy.deepcopy(b)
        bad["proofs01"] = bad["proofs01"][:kept]
        bad["signature"] = base64.b64encode(
            setup[1]["v1"].sign(ev._signed_bytes(bad), ec.ECDSA(hashes.SHA256()))).decode()
        with pytest.raises(ev.BallotRejected, match="Jumlah bukti"):
            el.cast(bad)
    assert not el.ballots


def test_incomplete_tally_rejected(setup):
    """Hasil kosong atau tanpa sebagian kandidat tidak boleh dianggap sah."""
    el = new_election(setup)
    el.cast(ballot(el, setup, "v1", 0))
    counts, partials = ev.tally(el, setup[0])
    assert el.verify_tally(counts, partials)
    assert not el.verify_tally([], [])
    assert not el.verify_tally(counts[:1], partials[:1])
    assert not el.verify_tally(counts + [0], partials)
