import base64
import copy
import json
import sys
from pathlib import Path
import tkinter as tk
from tkinter import ttk, messagebox

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eccsecure import crypto_core as cc
from eccsecure import evoting as ev


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("FP Kriptografi - ECC Demo (Messenger + E-Voting)")
        self.geometry("1100x700")
        self._build_ui()
        self._reset_messenger()
        self._reset_voting()

    def _build_ui(self):
        top = ttk.Frame(self, padding=10)
        top.pack(fill="x")
        ttk.Label(top, text="Demo ECC: Secure Messenger & E-Voting", font=("Helvetica", 18, "bold")).pack(anchor="w")
        ttk.Label(top, text="ECDH-P256 + HKDF-SHA256 + AES-256-GCM + ECDSA-P256 | ElGamal Homomorfik + ZK Proof").pack(anchor="w")
        ttk.Label(top, text="Alur presentasi: Tab 1 (buat kunci->enkripsi->dekripsi) | Tab 2 (coba serangan) | Tab 3 (setup->cast->kecurangan->tally)", foreground="#444").pack(anchor="w", pady=(4,0))

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=10, pady=10)
        self.tab_msg = ttk.Frame(nb, padding=10)
        self.tab_atk = ttk.Frame(nb, padding=10)
        self.tab_vote = ttk.Frame(nb, padding=10)
        nb.add(self.tab_msg, text="1. Messenger")
        nb.add(self.tab_atk, text="2. Serangan")
        nb.add(self.tab_vote, text="3. E-Voting")
        self._build_messenger_tab()
        self._build_attack_tab()
        self._build_vote_tab()

    def _log(self, widget, text, clear=False):
        widget.configure(state="normal")
        if clear:
            widget.delete("1.0", "end")
        widget.insert("end", text + "\n")
        widget.see("end")
        widget.configure(state="disabled")

    def _build_messenger_tab(self):
        left = ttk.Frame(self.tab_msg)
        left.pack(side="left", fill="both", expand=True)
        right = ttk.Frame(self.tab_msg)
        right.pack(side="right", fill="both", expand=True, padx=(10, 0))

        box = ttk.LabelFrame(left, text="A. Kunci & Pesan", padding=10)
        box.pack(fill="x")
        ttk.Button(box, text="1) Generate Kunci Alice & Bob", command=self._gen_keys).pack(fill="x", pady=2)
        self.key_label = ttk.Label(box, text="Kunci belum dibuat.", justify="left")
        self.key_label.pack(anchor="w", pady=4)

        ttk.Label(box, text="Pesan rahasia:").pack(anchor="w")
        self.msg_entry = tk.Text(box, height=4, wrap="word")
        self.msg_entry.pack(fill="x")
        self.msg_entry.insert("1.0", "Halo Bob, ini suara rahasia untuk proyek kriptografi kita.")

        btns = ttk.Frame(box)
        btns.pack(fill="x", pady=6)
        ttk.Button(btns, text="2) Enkripsi + Tanda Tangani", command=self._encrypt_msg).pack(side="left", expand=True, fill="x", padx=2)
        ttk.Button(btns, text="3) Dekripsi (Bob)", command=self._decrypt_msg).pack(side="left", expand=True, fill="x", padx=2)
        ttk.Button(btns, text="Reset", command=self._reset_messenger).pack(side="left", padx=2)

        env_box = ttk.LabelFrame(left, text="Paket terenkripsi (ringkas)", padding=10)
        env_box.pack(fill="both", expand=True, pady=(10, 0))
        self.env_text = tk.Text(env_box, height=10, wrap="word")
        self.env_text.pack(fill="both", expand=True)

        log_box = ttk.LabelFrame(right, text="Log langkah (untuk penjelasan)", padding=10)
        log_box.pack(fill="both", expand=True)
        self.msg_log = tk.Text(log_box, wrap="word")
        self.msg_log.pack(fill="both", expand=True)

    def _build_attack_tab(self):
        top = ttk.Frame(self.tab_atk)
        top.pack(fill="x")
        ttk.Label(top, text="Gunakan paket dari tab Messenger. Coba serangan berikut:").pack(anchor="w")
        btns = ttk.Frame(top)
        btns.pack(fill="x", pady=6)
        ttk.Button(btns, text="Tamper Ciphertext", command=self._atk_tamper).pack(side="left", padx=4)
        ttk.Button(btns, text="Pakai Kunci Penerima Salah", command=self._atk_wrong_key).pack(side="left", padx=4)
        ttk.Button(btns, text="Replay Pesan yang Sama", command=self._atk_replay).pack(side="left", padx=4)
        ttk.Button(btns, text="Palsukan Pengirim", command=self._atk_fake_sender).pack(side="left", padx=4)

        body = ttk.Frame(self.tab_atk)
        body.pack(fill="both", expand=True)
        left = ttk.LabelFrame(body, text="Hasil serangan", padding=10)
        left.pack(side="left", fill="both", expand=True)
        right = ttk.LabelFrame(body, text="Penjelasan singkat", padding=10)
        right.pack(side="right", fill="both", expand=True, padx=(10, 0))

        self.atk_log = tk.Text(left, wrap="word")
        self.atk_log.pack(fill="both", expand=True)
        self.atk_info = tk.Text(right, wrap="word")
        self.atk_info.pack(fill="both", expand=True)
        info = (
            "Tamper: 1 bit diubah -> tag AES-GCM gagal (integritas).\n"
            "Kunci salah: ECDH menghasilkan shared secret berbeda -> dekripsi gagal.\n"
            "Replay: msg_id yang sama ditolak oleh ReplayGuard.\n"
            "Pengirim palsu: tanda tangan ECDSA tidak cocok dengan public key terpercaya.\n\n"
            "Properti keamanan:\n"
            "- Kerahasiaan: ECDH + AES-256-GCM\n"
            "- Integritas: AES-GCM tag + AAD header\n"
            "- Autentikasi/Non-repudiation: ECDSA pengirim\n"
            "- Anti-replay: msg_id + timestamp"
        )
        self._log(self.atk_info, info, clear=True)

    def _build_vote_tab(self):
        top = ttk.Frame(self.tab_vote)
        top.pack(fill="x")
        btns = ttk.Frame(top)
        btns.pack(fill="x", pady=4)
        ttk.Button(btns, text="1) Setup Pemilu", command=self._setup_election).pack(side="left", padx=3)
        ttk.Button(btns, text="2) Cast Suara Valid", command=self._cast_votes).pack(side="left", padx=3)
        ttk.Button(btns, text="3) Coba Kecurangan", command=self._cheat_votes).pack(side="left", padx=3)
        ttk.Button(btns, text="4) Tally + Verifikasi", command=self._tally_votes).pack(side="left", padx=3)
        ttk.Button(btns, text="Reset", command=self._reset_voting).pack(side="left", padx=3)

        body = ttk.Frame(self.tab_vote)
        body.pack(fill="both", expand=True)
        self.vote_log = tk.Text(body, wrap="word")
        self.vote_log.pack(fill="both", expand=True)

    def _reset_messenger(self):
        self.alice_priv = None
        self.bob_priv = None
        self.eve_priv = cc.generate_keypair()
        self.envelope = None
        self.guard = cc.ReplayGuard()
        self.key_label.config(text="Kunci belum dibuat.")
        self.env_text.delete("1.0", "end")
        self._log(self.msg_log, "Siap. Mulai dari 'Generate Kunci'.", clear=True)
        if hasattr(self, "atk_log"):
            self._log(self.atk_log, "Belum ada serangan.", clear=True)

    def _gen_keys(self):
        self.alice_priv = cc.generate_keypair()
        self.bob_priv = cc.generate_keypair()
        self.guard = cc.ReplayGuard()
        self.envelope = None
        a = cc.fingerprint(self.alice_priv.public_key())
        b = cc.fingerprint(self.bob_priv.public_key())
        self.key_label.config(text=f"Alice (signing) fp: {a}\nBob (recipient)  fp: {b}\nKurva: P-256 (secp256r1)")
        self._log(self.msg_log, f"[1] Kunci dibuat.\n    Alice pub fingerprint: {a}\n    Bob   pub fingerprint: {b}\n    Privat key tidak dibagikan; publik key boleh dibagikan.", clear=True)

    def _encrypt_msg(self):
        if not self.alice_priv or not self.bob_priv:
            messagebox.showwarning("Belum siap", "Generate kunci dulu.")
            return
        msg = self.msg_entry.get("1.0", "end").strip().encode()
        self.envelope = cc.encrypt(msg, self.alice_priv, self.bob_priv.public_key(), filename="pesan.txt")
        env = self.envelope
        summary = {
            "alg": env["alg"],
            "msg_id": env["msg_id"],
            "timestamp": env["timestamp"],
            "sender_pub": env["sender_pub"][:24] + "...",
            "recipient_pub": env["recipient_pub"][:24] + "...",
            "eph_pub": env["eph_pub"][:24] + "...",
            "nonce": env["nonce"],
            "ciphertext": env["ciphertext"][:48] + "...",
            "signature": env["signature"][:48] + "...",
        }
        self.env_text.delete("1.0", "end")
        self.env_text.insert("1.0", json.dumps(summary, indent=2))
        self._log(self.msg_log, f"[2] Pesan dienkripsi.\n    - ECDH efemeral menghasilkan shared secret (forward secrecy sisi pengirim)\n    - HKDF-SHA256 menurunkan kunci AES-256\n    - AES-256-GCM mengenkripsi + memberi tag integritas\n    - ECDSA menandatangani header+nonce+ciphertext\n    msg_id: {env['msg_id']}")

    def _decrypt_msg(self):
        if not self.envelope:
            messagebox.showwarning("Belum siap", "Enkripsi pesan dulu.")
            return
        try:
            pt = cc.decrypt(self.envelope, self.bob_priv, self.alice_priv.public_key(), self.guard)
            self._log(self.msg_log, f"[3] Dekripsi BERHASIL.\n    Pengirim terverifikasi: {pt.sender_fingerprint}\n    Isi pesan: {pt.plaintext.decode(errors='replace')}")
        except cc.SecurityError as e:
            self._log(self.msg_log, f"[3] DITOLAK: {type(e).__name__}: {e}")

    def _need_envelope(self):
        if not self.envelope:
            messagebox.showwarning("Belum siap", "Buat paket di tab Messenger dulu (langkah 1-2).")
            return False
        return True

    def _atk_tamper(self):
        if not self._need_envelope():
            return
        bad = copy.deepcopy(self.envelope)
        raw = bytearray(base64.b64decode(bad["ciphertext"]))
        raw[0] ^= 1
        bad["ciphertext"] = base64.b64encode(bytes(raw)).decode()
        guard = cc.ReplayGuard()
        try:
            cc.decrypt(bad, self.bob_priv, self.alice_priv.public_key(), guard)
            self._log(self.atk_log, "[TAMPER] Lolos (tidak seharusnya).")
        except cc.SecurityError as e:
            self._log(self.atk_log, f"[TAMPER] DITOLAK -> {type(e).__name__}: {e}")

    def _atk_wrong_key(self):
        if not self._need_envelope():
            return
        guard = cc.ReplayGuard()
        try:
            cc.decrypt(self.envelope, self.eve_priv, self.alice_priv.public_key(), guard)
            self._log(self.atk_log, "[KUNCI SALAH] Lolos (tidak seharusnya).")
        except cc.SecurityError as e:
            self._log(self.atk_log, f"[KUNCI SALAH] DITOLAK -> {type(e).__name__}: {e}")

    def _atk_replay(self):
        if not self._need_envelope():
            return
        guard = cc.ReplayGuard()
        try:
            cc.decrypt(self.envelope, self.bob_priv, self.alice_priv.public_key(), guard)
            cc.decrypt(self.envelope, self.bob_priv, self.alice_priv.public_key(), guard)
            self._log(self.atk_log, "[REPLAY] Lolos (tidak seharusnya).")
        except cc.SecurityError as e:
            self._log(self.atk_log, f"[REPLAY] pesan pertama diterima, pesan kedua DITOLAK -> {type(e).__name__}: {e}")

    def _atk_fake_sender(self):
        if not self._need_envelope():
            return
        guard = cc.ReplayGuard()
        try:
            cc.decrypt(self.envelope, self.bob_priv, self.eve_priv.public_key(), guard)
            self._log(self.atk_log, "[PENGIRIM PALSU] Lolos (tidak seharusnya).")
        except cc.SecurityError as e:
            self._log(self.atk_log, f"[PENGIRIM PALSU] DITOLAK -> {type(e).__name__}: {e}")

    def _reset_voting(self):
        self.election = None
        self.trustees = None
        self.voter_keys = None
        self.votes_plan = {"alya": 1, "bima": 0, "caca": 1, "dimas": 2, "eka": 1, "fajar": 0}
        self.candidates = ["Ani", "Budi", "Citra"]
        if hasattr(self, "vote_log"):
            self._log(self.vote_log, "Siap. Mulai dari 'Setup Pemilu'.", clear=True)

    def _setup_election(self):
        self.trustees = [ev.Trustee(f"Trustee-{i}") for i in range(1, 4)]
        self.voter_keys = {v: ec.generate_private_key(ec.SECP256R1()) for v in self.votes_plan}
        self.election = ev.Election(
            "pilkahim-2026",
            self.candidates,
            [t.public_info() for t in self.trustees],
            {v: k.public_key() for v, k in self.voter_keys.items()},
        )
        lines = ["[1] Setup pemilu"]
        lines.append(f"    Kandidat: {self.candidates}")
        lines.append(f"    Pemilih terdaftar: {list(self.votes_plan.keys())}")
        for t in self.trustees:
            lines.append(f"    {t.name} publik Q_i: {ev.enc_point(t.Q)[:20]}... (x_i rahasia)")
        lines.append(f"    Kunci bersama Q = Q1+Q2+Q3: {ev.enc_point(self.election.Q)[:20]}...")
        lines.append("    Bukti Schnorr tiap trustee: VALID (anti rogue-key).")
        self._log(self.vote_log, "\n".join(lines), clear=True)

    def _cast_votes(self):
        if not self.election:
            messagebox.showwarning("Belum siap", "Setup pemilu dulu.")
            return
        for vid, choice in self.votes_plan.items():
            if vid in self.election.ballots:
                continue
            b = ev.make_ballot(choice, len(self.candidates), self.election.id, vid, self.election.Q, self.voter_keys[vid])
            self.election.cast(b)
        self._log(self.vote_log, f"[2] {len(self.election.ballots)} suara valid masuk.")
        for vid in list(self.votes_plan.keys())[:2]:
            b = self.election.ballots[vid]
            self._log(self.vote_log, f"    Contoh surat suara terenkripsi ({vid}):")
            for j, (A, B) in enumerate(b["ciphertexts"]):
                self._log(self.vote_log, f"      {self.candidates[j]:<5} A={A[:18]}... B={B[:18]}...")
        self._log(self.vote_log, "    Ciphertext tampak acak; pilihan asli tidak terlihat.")

    def _cheat_votes(self):
        if not self.election or not self.election.ballots:
            messagebox.showwarning("Belum siap", "Setup dan cast suara dulu.")
            return
        self._log(self.vote_log, "[3] Uji kecurangan:")
        cases = []

        b = ev.make_ballot(0, 3, self.election.id, "alya", self.election.Q, self.voter_keys["alya"])
        cases.append(("Double vote (alya pilih lagi)", b))

        mallory = ec.generate_private_key(ec.SECP256R1())
        cases.append(("Pemilih tidak terdaftar (mallory)", ev.make_ballot(0, 3, self.election.id, "mallory", self.election.Q, mallory)))

        spare = ec.generate_private_key(ec.SECP256R1())
        self.election.voters["gilang"] = spare.public_key()
        cases.append(("Suara tidak valid [0,5,0]", ev.encrypt_ballot([0, 5, 0], self.election.id, "gilang", self.election.Q, spare)))
        cases.append(("Pilih dua kandidat [1,1,0]", ev.encrypt_ballot([1, 1, 0], self.election.id, "gilang", self.election.Q, spare)))
        copied = copy.deepcopy(self.election.ballots["alya"])
        copied["voter_id"] = "gilang"
        copied["signature"] = base64.b64encode(spare.sign(ev._signed_bytes(copied), ec.ECDSA(hashes.SHA256()))).decode()
        cases.append(("Salin ciphertext orang lain", copied))

        for label, ballot in cases:
            try:
                self.election.cast(ballot)
                self._log(self.vote_log, f"    [!!] {label}: DITERIMA (salah)")
            except ev.BallotRejected as e:
                self._log(self.vote_log, f"    [DITOLAK] {label}\n             -> {e}")
        self.election.voters.pop("gilang", None)

    def _tally_votes(self):
        if not self.election or not self.election.ballots:
            messagebox.showwarning("Belum siap", "Setup dan cast suara dulu.")
            return
        counts, partials = ev.tally(self.election, self.trustees)
        self._log(self.vote_log, "[4] Tally homomorfik:")
        for name, c in zip(self.candidates, counts):
            self._log(self.vote_log, f"    {name:<5}: {c} suara {'#' * c}")
        self._log(self.vote_log, f"    Hasil valid? {self.election.verify_tally(counts, partials)}")
        fake = counts.copy()
        fake[0] += 1
        fake[1] -= 1
        self._log(self.vote_log, f"    Jika panitia umumkan {fake} (dimanipulasi): valid? {self.election.verify_tally(fake, partials)}")
        self._log(self.vote_log, "    Suara individu tetap rahasia; hanya agregat yang didekripsi (butuh 3 trustee).")


if __name__ == "__main__":
    app = App()
    app.mainloop()
