# Bagian 1 — Ringkasan Konsep ECC & Cara Kerja Sistem

> Dokumen ini untuk **dipahami lalu diucapkan ulang**. Setiap subbagian diakhiri kalimat **"Versi lisan"** yang bisa langsung dipakai di video.

---

## 1.1 Finite field $\mathbb{F}_p$

$\mathbb{F}_p = \{0, 1, \dots, p-1\}$ dengan $p$ prima. Semua operasi (+, −, ×) dilakukan **mod p**. Pembagian $a/b$ = $a \cdot b^{-1} \bmod p$, dengan $b^{-1}$ dihitung lewat Extended Euclid / Fermat ($b^{p-2}$). Di kode: `pow(b, -1, p)`.

**Versi lisan:** "Semua perhitungan dilakukan modulo bilangan prima p, jadi koordinat titik selalu bilangan bulat terbatas — tidak ada pecahan atau pembulatan."

## 1.2 Kurva eliptik

Bentuk Weierstrass pendek:

$$E(\mathbb{F}_p):\; y^2 \equiv x^3 + ax + b \pmod p,\qquad 4a^3 + 27b^2 \not\equiv 0 \pmod p$$

Himpunan titik $(x, y)$ yang memenuhi persamaan **ditambah titik di tak hingga $\mathcal{O}$** membentuk **grup abelian**. $\mathcal{O}$ adalah elemen identitas ($P + \mathcal{O} = P$), dan invers $-P = (x, -y)$.

**Kurva yang dipakai — NIST P-256 (secp256r1):**

| Parameter | Nilai |
|---|---|
| $p$ | $2^{256} - 2^{224} + 2^{192} + 2^{96} - 1$ |
| $a$ | $p - 3$ (yaitu $-3$) |
| $b$ | `0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B` |
| $G$ | $(G_x, G_y)$ — titik basis tetap (lihat `ecc_math.py`) |
| $n$ | `0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551` (prima, ≈ $2^{256}$) |
| $h$ | 1 (kofaktor) |

**Versi lisan:** "Kami memakai kurva standar NIST P-256: modulusnya 256 bit, dan titik basis G membangkitkan subgrup berorde prima n sekitar 2 pangkat 256."

## 1.3 Operasi titik

**Penjumlahan $P + Q$ ($P \ne Q$)** — tarik garis melalui P dan Q, titik potong ketiga dicerminkan:
$$\lambda = \frac{y_2 - y_1}{x_2 - x_1},\quad x_3 = \lambda^2 - x_1 - x_2,\quad y_3 = \lambda(x_1 - x_3) - y_1 \pmod p$$

**Doubling $2P$** — pakai garis singgung:
$$\lambda = \frac{3x_1^2 + a}{2y_1}, \quad x_3, y_3 \text{ sama seperti di atas}$$

**Perkalian skalar $kP$** = $P + P + \dots + P$ ($k$ kali), dihitung efisien dengan **double-and-add**: baca bit $k$ dari LSB; tiap bit lakukan doubling, jika bit = 1 tambahkan. Biaya $O(\log k)$ — untuk $k$ 256 bit cukup ±256 doubling + ±128 addition.

### Contoh manual (kurva mainan) — bisa ditunjukkan di video

Kurva $y^2 = x^3 + 2x + 2 \pmod{17}$, $G = (5, 1)$, orde $n = 19$.

* **2G:** $\lambda = (3\cdot 5^2 + 2)/(2\cdot 1) = 77/2 \equiv 9 \cdot 9 = 81 \equiv 13$. $x_3 = 13^2 - 10 = 159 \equiv 6$; $y_3 = 13(5-6) - 1 = -14 \equiv 3$ → **2G = (6, 3)** ✔
* **3G = G + 2G:** $\lambda = (3-1)/(6-5) = 2$. $x_3 = 4 - 11 \equiv 10$; $y_3 = 2(5-10) - 1 = -11 \equiv 6$ → **3G = (10, 6)** ✔

| k | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | … | 18 | 19 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| kG | (5,1) | (6,3) | (10,6) | (3,1) | (9,16) | (16,13) | (0,6) | (13,7) | (7,6) | (7,11) | … | (5,16) | $\mathcal{O}$ |

(Semua nilai dicek otomatis di `tests/test_ecc_math.py` dan ditampilkan oleh `demo.py` bagian 1.)

## 1.4 ECDLP — sumber keamanan

Diberikan $G$ dan $Q = dG$: menghitung $Q$ dari $d$ **mudah** (double-and-add), tetapi mencari $d$ dari $Q$ (**Elliptic Curve Discrete Logarithm Problem**) **sulit**. Algoritma generik terbaik (Pollard rho) butuh ≈ $\sqrt{\pi n/4} \approx 2^{128}$ operasi untuk P-256 → **keamanan ~128 bit**. Berbeda dengan RSA/DH di $\mathbb{Z}_p^*$, tidak ada algoritma sub-eksponensial (seperti index calculus/NFS) yang diketahui untuk kurva umum — itulah sebabnya **kunci ECC jauh lebih kecil** (256 bit vs RSA 3072 bit untuk keamanan setara).

Pada kurva mainan $n = 19$, ECDLP selesai dalam 19 langkah (`brute_force_dlog`) — ini justru menunjukkan *mengapa* $n$ harus sangat besar.

**Versi lisan:** "Mengalikan titik itu cepat, tapi membalikkannya — mencari d dari Q — butuh sekitar 2 pangkat 128 operasi. Itu ECDLP, fondasi keamanan seluruh sistem kami."

## 1.5 Kunci

* **Kunci privat** $d$: bilangan acak dari CSPRNG OS, $1 \le d \le n-1$.
* **Kunci publik** $Q = dG$ (titik, 65 byte tak-terkompresi `04‖X‖Y`).
* Demo membuktikan `scalar_mult(d, G)` buatan sendiri **identik** dengan kunci publik yang dibuat OpenSSL → library bukan *black box*.

## 1.6 ECDH (Elliptic Curve Diffie–Hellman)

Alice $(a, A = aG)$, Bob $(b, B = bG)$:
$$S = aB = a(bG) = b(aG) = bA$$
Penyerang hanya melihat $A, B$; menghitung $abG$ dari $aG, bG$ (ECDH problem) diyakini sesulit ECDLP. Yang dipakai sebagai rahasia: **koordinat-x** dari $S$ (32 byte).

Di sistem kami, Alice memakai **kunci efemeral** $(e, E = eG)$ baru tiap pesan: $S = e \cdot Q_B = d_B \cdot E$.

## 1.7 Dari ECDH ke enkripsi (mengapa perlu HKDF dan AES-GCM)

* Koordinat-x ECDH **bukan string acak seragam** (hanya ±setengah nilai x adalah titik valid) → dilewatkan **HKDF-SHA256** (extract-then-expand) menjadi kunci AES 256-bit yang seragam dan terikat konteks.
* **ECC tidak mengenkripsi data secara langsung**. ECC hanya menyepakati kunci; **AES-256-GCM** (simetris, AEAD) yang mengenkripsi isi pesan/file dan menghasilkan **tag 128-bit** untuk integritas.
* Pola ini = **ECIES** (hibrida), dipakai juga di TLS 1.3, Signal, dsb. (ECC ElGamal "murni" yang mengenkode pesan ke titik tidak praktis untuk file besar.)

## 1.8 ECDSA (tanda tangan)

Kunci penanda tangan $(d_A, Q_A)$, $z$ = hash SHA-256 pesan (dipotong ke bit-length $n$).

**Sign:** pilih $k \in [1, n-1]$ acak & rahasia → $(x_1, y_1) = kG$, $r = x_1 \bmod n$, $s = k^{-1}(z + r d_A) \bmod n$. Tanda tangan $= (r, s)$.

**Verify:** $w = s^{-1}$, $u_1 = zw$, $u_2 = rw$, $X = u_1 G + u_2 Q_A$; valid ⇔ $X \ne \mathcal{O}$ dan $x_X \equiv r \pmod n$.

**Bukti kebenaran:** $u_1G + u_2Q_A = w(z + r d_A)G = s^{-1} \cdot s k G = kG$.

**Bahaya nonce:** jika $k$ dipakai ulang untuk dua pesan ($r$ sama): $k = (z_1 - z_2)/(s_1 - s_2)$, lalu $d_A = (s_1 k - z_1)/r$ → kunci privat bocor (kasus Sony PS3, 2010). Kami tidak membuat $k$ sendiri; OpenSSL membangkitkannya dengan CSPRNG.

## 1.9 Alur sistem dalam 1 gambar

```
 ALICE (pengirim)                                           BOB (penerima)
 d_A, Q_A (ECDSA)                                           d_B, Q_B (ECDH)
 ─────────────────                                          ─────────────────
 e ← acak, E = e·G                     paket JSON            1. recipient_pub == Q_B ?
 S = x(e·Q_B)                ───────────────────────▶       2. sender_pub == Q_A dipercaya ?
 K = HKDF(S, salt=msg_id)     {header, nonce, C, sig}          ECDSA.verify(Q_A, sig) ?
 C = AES-GCM(K, nonce, M,                                    3. |now − timestamp| ok ? msg_id baru ?
            AAD=header)                                      4. S = x(d_B·E), K = HKDF(...)
 sig = ECDSA(d_A, hdr‖nonce‖C)                                  M = AES-GCM-Dec(K, ...) (cek tag)
                                                             5. simpan msg_id → anti-replay
```

**Versi lisan (30 detik):** "Untuk setiap pesan, Alice membuat kunci efemeral, melakukan ECDH dengan kunci publik Bob, lalu HKDF mengubah hasilnya menjadi kunci AES-256. AES-GCM mengenkripsi isi dan menjaga integritas, sedangkan ECDSA dengan kunci Alice membuktikan siapa pengirimnya. Bob memverifikasi tanda tangan, mengecek timestamp dan ID pesan untuk mencegah replay, baru mendekripsi."

## 1.10 Peran tiap komponen (jangan tertukar saat ditanya)

| Komponen | Memberi | TIDAK memberi |
|---|---|---|
| ECDH P-256 | Kesepakatan kunci rahasia tanpa saluran aman | Autentikasi pengirim (ECDH efemeral anonim) |
| HKDF-SHA256 | Kunci seragam, terikat konteks | Kerahasiaan sendiri |
| AES-256-GCM | Kerahasiaan + integritas ciphertext & header (AAD) | Bukti identitas pengirim (siapa pun yang tahu Q_B bisa membuat ciphertext valid) |
| ECDSA P-256 | Autentikasi pengirim, integritas, non-repudiation | Kerahasiaan |
| msg_id + timestamp + ReplayGuard | Anti-replay, kesegaran | Perlindungan bila jam sistem dimanipulasi |

---

## 1.11 Skema kedua: ECC ElGamal untuk e-voting

**Ide:** suara $m \in \{0,1\}$ diubah jadi titik $mG$, lalu dienkripsi dengan kunci pemilu $Q = xG$:
$$\text{Enc}(m) = (A, B) = (kG,\; mG + kQ) \qquad \text{Dekripsi: } B - xA = mG$$

**Homomorfik:** menjumlahkan dua ciphertext = mengenkripsi jumlah suaranya.
$$(k_1G, m_1G + k_1Q) + (k_2G, m_2G + k_2Q) = ((k_1+k_2)G,\; (m_1+m_2)G + (k_1+k_2)Q)$$
Jadi semua surat suara dijumlahkan dulu, dan **hanya totalnya** yang didekripsi. Hasilnya $(\text{total})G$; karena total kecil (≤ jumlah pemilih), cukup coba $0G, 1G, 2G, \dots$ (ECDLP kecil, mudah).

**Masalah:** pemilih curang bisa mengenkripsi $m = 5$ dan tidak ada yang tahu karena terenkripsi. **Solusi: zero-knowledge proof.**
* **Bukti 0-atau-1** (disjungtif): "ciphertext ini berisi 0 **atau** 1", tanpa memberi tahu yang mana. Satu cabang dibuktikan sungguhan, cabang lain disimulasikan; verifier hanya bisa mengecek $c_0 + c_1 = \text{hash}$.
* **Bukti jumlah = 1** (Chaum–Pedersen): jumlah semua slot berisi tepat 1, artinya tepat satu kandidat dipilih.
* Kedua bukti diperlukan: vektor $[-1, 1, 1]$ lolos bukti jumlah, tetapi gagal bukti 0/1.

**Kunci dibagi ke 3 trustee:** $Q = Q_1 + Q_2 + Q_3$. Tidak ada satu orang pun yang memegang $x$, sehingga suara individu hanya bisa dibuka jika ketiganya berkolusi. Saat tally, tiap trustee memberi $D_i = x_iA$ dan bukti bahwa $D_i$ benar. Siapa pun dapat memverifikasi hasil akhirnya.

**Rogue-key attack:** trustee terakhir bisa curang dengan memilih $Q_3 = x'G - Q_1 - Q_2$ agar $Q = x'G$, sehingga dia sendiri tahu kunci privatnya. Ini dicegah dengan mewajibkan bukti Schnorr bahwa dia benar-benar mengetahui $x_3$, dan untuk $Q_3$ semacam itu dia tidak mungkin tahu.

**Versi lisan (30 detik):** "Modul kedua adalah e-voting dengan ECC ElGamal. Suara 0 atau 1 dienkripsi menjadi kG dan mG plus kQ. Karena penjumlahan titik bersifat homomorfik, semua surat suara bisa dijumlahkan dalam keadaan terenkripsi dan hanya totalnya yang dibuka, jadi pilihan individu tetap rahasia. Agar pemilih tidak curang, setiap surat suara membawa zero-knowledge proof bahwa isinya 0 atau 1 dan tepat satu kandidat dipilih. Kunci privatnya dibagi ke tiga trustee, dan siapa pun bisa memverifikasi hasil akhirnya."

| Komponen e-voting | Memberi |
|---|---|
| ECC ElGamal aditif | Kerahasiaan suara + bisa dijumlahkan tanpa dekripsi |
| ZK proof 0/1 + jumlah = 1 | Validitas suara tanpa membuka pilihan |
| ECDSA pemilih | Hanya pemilih terdaftar, satu orang satu suara |
| Kunci terbagi + bukti Schnorr | Tidak ada satu pihak yang bisa membuka suara; anti rogue-key |
| Bukti dekripsi parsial | Hasil dapat diverifikasi publik |
