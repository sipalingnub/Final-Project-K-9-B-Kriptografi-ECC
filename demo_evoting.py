"""
Demo e-voting ECC ElGamal untuk video.
  python demo_evoting.py           -> jalan terus
  python demo_evoting.py --pause   -> berhenti tiap bagian (tekan Enter)
"""
import base64
import copy
import sys
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from eccsecure import evoting as ev

PAUSE = "--pause" in sys.argv
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")


def section(title):
    if PAUSE:
        input("\n[Enter untuk lanjut] ")
    print("\n" + "=" * 72 + f"\n  {title}\n" + "=" * 72)


def pt(h: str) -> str:
    return f"{h[:18]}...{h[-6:]}"


def attempt(label, ballot):
    try:
        election.cast(ballot)
        print(f"  [!!] {label}: DITERIMA (seharusnya tidak!)")
    except ev.BallotRejected as e:
        print(f"  [DITOLAK] {label}\n            -> {e}")


CANDIDATES = ["Ani", "Budi", "Citra"]
VOTES = {"alya": 1, "bima": 0, "caca": 1, "dimas": 2, "eka": 1, "fajar": 0}

# --------------------------------------------------------------------------
section("1. SETUP: 3 trustee membagi kunci pemilu  Q = Q1 + Q2 + Q3 = (x1+x2+x3)G")
trustees = [ev.Trustee(f"Trustee-{i}") for i in range(1, 4)]
for t in trustees:
    print(f"  {t.name}: Q_i = {pt(ev.enc_point(t.Q))}  (x_i rahasia, dipegang sendiri)")
voter_keys = {v: ec.generate_private_key(ec.SECP256R1()) for v in VOTES}
election = ev.Election("pilkahim-2026", CANDIDATES, [t.public_info() for t in trustees],
                       {v: k.public_key() for v, k in voter_keys.items()})
print("  Bukti Schnorr (tahu x_i) dari ketiga trustee: valid -> rogue-key attack dicegah")
print(f"  Kunci pemilu Q  = {pt(ev.enc_point(election.Q))}")
print(f"  Kandidat: {CANDIDATES} | pemilih terdaftar (ECDSA): {list(VOTES)}")

# --------------------------------------------------------------------------
section("2. VOTING: tiap slot Enc(m) = (kG, mG + kQ) + bukti ZK 0/1 + bukti jumlah = 1")
for i, (vid, choice) in enumerate(VOTES.items()):
    t0 = time.perf_counter()
    b = ev.make_ballot(choice, len(CANDIDATES), election.id, vid, election.Q, voter_keys[vid])
    election.cast(b)
    ms = (time.perf_counter() - t0) * 1000
    if i < 2:
        print(f"  {vid} (pilihan dirahasiakan) -> surat suara terenkripsi:")
        for j, (A, B) in enumerate(b["ciphertexts"]):
            print(f"     slot {CANDIDATES[j]:<5}: A={pt(A)}  B={pt(B)}")
    else:
        print(f"  {vid}: surat suara diterima ({ms:.0f} ms buat+verifikasi)")
print("  Semua slot tampak acak: pemantau tidak bisa membedakan Enc(0) dan Enc(1).")
first = election.ballots["alya"]

# --------------------------------------------------------------------------
section("3. SERANGAN / KECURANGAN")
mallory = ec.generate_private_key(ec.SECP256R1())
attempt("alya mencoba memilih lagi", ev.make_ballot(0, 3, election.id, "alya", election.Q, voter_keys["alya"]))
attempt("mallory (tidak terdaftar) ikut memilih", ev.make_ballot(0, 3, election.id, "mallory", election.Q, mallory))

# Pemilih curang "gilang" didaftarkan sementara agar penolakan berasal dari bukti ZK, bukan dari daftar pemilih.
spare = ec.generate_private_key(ec.SECP256R1())
election.voters["gilang"] = spare.public_key()
attempt("gilang memberi nilai 5 untuk Budi  [0,5,0]",
        ev.encrypt_ballot([0, 5, 0], election.id, "gilang", election.Q, spare))
attempt("gilang memilih dua kandidat  [1,1,0]",
        ev.encrypt_ballot([1, 1, 0], election.id, "gilang", election.Q, spare))
copied = copy.deepcopy(first)
copied["voter_id"] = "gilang"
copied["signature"] = base64.b64encode(spare.sign(ev._signed_bytes(copied), ec.ECDSA(hashes.SHA256()))).decode()
attempt("gilang menyalin surat suara alya (ditandatangani sendiri)", copied)
del election.voters["gilang"]

# --------------------------------------------------------------------------
section("4. TALLY HOMOMORFIK: jumlahkan ciphertext, dekripsi HANYA total")
agg = election.aggregate()
for j, ct in enumerate(agg):
    print(f"  Sum Enc({CANDIDATES[j]:<5}) : A={pt(ev.enc_point(ct.A))}  B={pt(ev.enc_point(ct.B))}")
counts, partials = ev.tally(election, trustees)
print("  Tiap trustee memberi D_i = x_i * A_total + bukti Chaum-Pedersen; M = B - (D1+D2+D3) = total*G")
for name, c in zip(CANDIDATES, counts):
    print(f"  {name:<5}: {c} suara  {'#' * c}")
print(f"  Cek dengan pilihan asli: {[list(VOTES.values()).count(i) for i in range(3)]}")

# --------------------------------------------------------------------------
section("5. VERIFIKASI PUBLIK (siapa pun bisa)")
print(f"  Hasil {counts} sah?  {election.verify_tally(counts, partials)}")
fake = counts.copy()
fake[0] += 1
fake[1] -= 1
print(f"  Panitia mengumumkan {fake} (dimanipulasi)?  {election.verify_tally(fake, partials)}")
print("  Satu/dua trustee saja tidak bisa membuka suara individu: butuh ketiga x_i.")
