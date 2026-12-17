<div align="center">

# PENERAPAN *ELLIPTIC CURVE CRYPTOGRAPHY* PADA PENGIRIMAN PESAN TERENKRIPSI (ECDH DAN ECDSA) DAN *E-VOTING* TERVERIFIKASI (ECC ELGAMAL)

Laporan Final Project Kriptografi

<img src="gambar/logo-its.png" alt="Logo ITS" width="230">

Disusun Oleh :

Kelompok 9

Muhammad Khairul Yahya (5027241092)  
Muhammad Khosyi Syehab (5027241089)  
Jofanka Al-Kautsar Pangestu Abady (5027241107)

DEPARTEMEN TEKNOLOGI INFORMASI  
INSTITUT TEKNOLOGI SEPULUH NOPEMBER  
SURABAYA  
2026

</div>

## ABSTRAK

Laporan ini menyajikan rancangan dan implementasi sistem pengiriman pesan dan file yang menjamin kerahasiaan, integritas, autentikasi pengirim, dan ketahanan terhadap *replay attack* menggunakan Elliptic Curve Cryptography (ECC) pada kurva NIST P-256. Kesepakatan kunci dilakukan dengan Elliptic Curve Diffie–Hellman (ECDH) efemeral, diturunkan menjadi kunci simetris melalui HKDF-SHA256, kemudian dipakai untuk enkripsi terautentikasi AES-256-GCM. Identitas pengirim dijamin oleh tanda tangan ECDSA-SHA256.

Selain memakai library `cryptography` (backend OpenSSL), kami mengimplementasikan ulang aritmetika titik (penjumlahan, *doubling*, *double-and-add*) untuk membuktikan bahwa kunci publik dan rahasia bersama yang dihasilkan library identik dengan hasil perhitungan matematis kami.

Modul kedua mengimplementasikan *e-voting* dengan ECC ElGamal aditif: suara dienkripsi sebagai $(kG, mG + kQ)$, dijumlahkan secara homomorfik sehingga hanya total yang didekripsi, dengan *zero-knowledge proof* (disjungtif CDS dan Chaum–Pedersen) yang memaksa setiap surat suara berisi tepat satu pilihan bernilai 0/1, serta kunci pemilu yang dibagi ke tiga *trustee*.

Sebanyak 47 uji otomatis—mencakup skenario normal, modifikasi data, kunci salah, pemalsuan tanda tangan, *replay*, pesan kedaluwarsa, *invalid-curve point*, suara curang, penghapusan bukti ZK, *double voting*, penyalinan surat suara, manipulasi hasil, dan *rogue-key attack*—seluruhnya lulus. Pengukuran menunjukkan kunci publik P-256 berukuran 91 byte (DER) dibanding 422 byte untuk RSA-3072 pada tingkat keamanan setara, dengan pembangkitan kunci ribuan kali lebih cepat.

**Kata kunci:** ECC, P-256, ECDH, ECDSA, ECIES, ECC ElGamal, enkripsi homomorfik, zero-knowledge proof, e-voting.

## DAFTAR ISI

- [ABSTRAK](#abstrak)
- [BAB 1. LATAR BELAKANG](#bab-1-latar-belakang)
- [BAB 2. RUMUSAN MASALAH](#bab-2-rumusan-masalah)
- [BAB 3. TUJUAN DAN MANFAAT](#bab-3-tujuan-dan-manfaat)
- [BAB 4. BATASAN DAN LINGKUP](#bab-4-batasan-dan-lingkup)
- [BAB 5. SKEMA ECC YANG DIGUNAKAN](#bab-5-skema-ecc-yang-digunakan)
- [BAB 6. DESAIN DAN IMPLEMENTASI SISTEM](#bab-6-desain-dan-implementasi-sistem)
- [BAB 7. TANGKAPAN LAYAR APLIKASI](#bab-7-tangkapan-layar-aplikasi)
- [BAB 8. ANALISIS KEAMANAN](#bab-8-analisis-keamanan)
- [BAB 9. HASIL PENGUJIAN](#bab-9-hasil-pengujian)
- [BAB 10. KESIMPULAN](#bab-10-kesimpulan)
- [DAFTAR PUSTAKA](#daftar-pustaka)
- [LAMPIRAN](#lampiran)

## BAB 1. LATAR BELAKANG

### 1.1 Permasalahan

Pertukaran dokumen dan pesan sensitif (misalnya laporan keuangan, kode akses, atau data pribadi) melalui kanal publik seperti email, aplikasi chat, atau penyimpanan cloud menghadapi empat ancaman utama: (1) **penyadapan** (*eavesdropping*) yang melanggar kerahasiaan; (2) **modifikasi** isi atau metadata selama transit; (3) **pemalsuan identitas** pengirim; dan (4) **pengiriman ulang** (*replay*) pesan sah yang lama untuk memicu tindakan berulang.

Pemungutan suara elektronik (misalnya pemilihan ketua himpunan) menambah tuntutan yang saling bertentangan: pilihan setiap pemilih harus **rahasia**, tetapi hasil akhirnya harus **dapat diverifikasi publik**; setiap pemilih hanya boleh memilih **sekali** dengan suara yang **sah** (tidak boleh memberi nilai 5 atau memilih dua kandidat); dan panitia tidak boleh dapat **membuka suara individu** maupun **memanipulasi rekapitulasi**. Enkripsi biasa tidak cukup, karena untuk menghitung suara panitia harus mendekripsi setiap surat suara.

### 1.2 Mengapa ECC

Kriptografi kunci publik memecahkan masalah distribusi kunci, tetapi RSA membutuhkan kunci sangat besar seiring naiknya tingkat keamanan: menurut NIST SP 800-57 Part 1 Rev. 5, keamanan 128 bit membutuhkan RSA 3072 bit, sedangkan ECC hanya 256 bit. Hal ini terjadi karena masalah logaritma diskret pada kurva eliptik (ECDLP) tidak memiliki algoritma penyelesaian sub-eksponensial yang diketahui untuk kurva umum, berbeda dengan faktorisasi bilangan bulat (dasar RSA) yang dapat diserang dengan *General Number Field Sieve*. Kunci yang lebih kecil berarti bandwidth, penyimpanan, dan komputasi yang lebih hemat—alasan ECC menjadi standar di TLS 1.3, SSH, Signal, dan dompet kripto.

## BAB 2. RUMUSAN MASALAH

Berdasarkan latar belakang di atas, rumusan masalah proyek ini adalah sebagai berikut:

1. Bagaimana menerapkan ECC pada kurva P-256 untuk menyepakati kunci dan menandatangani pesan, sehingga pesan dan file tetap rahasia, utuh, terbukti asal pengirimnya, dan tidak dapat dikirim ulang oleh penyerang?
2. Bagaimana memanfaatkan sifat homomorfik ECC ElGamal untuk menghitung hasil pemungutan suara tanpa membuka pilihan setiap pemilih, sekaligus menolak suara yang tidak sah?
3. Bagaimana membuktikan bahwa penerapan ECC tersebut benar dan bahwa sistem menolak skenario serangan yang dimodelkan?

## BAB 3. TUJUAN DAN MANFAAT

### a. Tujuan

Tujuan proyek ini adalah:

1. Menerapkan ECC (P-256) secara benar untuk pembangkitan kunci, kesepakatan kunci (ECDH), dan tanda tangan digital (ECDSA).
2. Membangun aplikasi *end-to-end* (CLI dan GUI demo) untuk mengirim pesan dan file secara aman.
3. Membangun prototipe *e-voting* yang menghitung suara tanpa mendekripsi surat suara individu, memanfaatkan sifat homomorfik ECC ElGamal.
4. Membuktikan pemahaman internal ECC dengan implementasi aritmetika titik sendiri yang hasilnya diverifikasi terhadap library.
5. Menganalisis keamanan sistem dan mengujinya terhadap skenario serangan.

### b. Manfaat

1. **Bagi pengguna pesan.** Pesan dan file dapat dikirim lewat kanal publik, dan penerima dapat memastikan siapa pengirimnya serta bahwa isinya tidak berubah.
2. **Bagi penyelenggara dan peserta pemungutan suara.** Hasil dapat diperiksa siapa pun tanpa membuka pilihan setiap orang.
3. **Bagi pembelajaran kriptografi.** Aritmetika titik yang ditulis sendiri dan GUI demo memperlihatkan proses di balik library, dari penjumlahan titik sampai penolakan serangan.

## BAB 4. BATASAN DAN LINGKUP

### 4.1 Batasan Sistem

#### 4.1.1 Batasan Teknis

1. Seluruh operasi kunci publik memakai satu kurva, yaitu NIST P-256.
2. Sistem bersifat *offline/store-and-forward*: paket berupa file JSON, dan pengirimannya dilakukan di luar program.
3. Setiap paket ditujukan untuk satu penerima. Pesan grup tidak didukung.
4. Paket hanya berlaku 300 detik, dengan toleransi selisih jam 60 detik.
5. Sistem tidak mencakup PKI atau sertifikat, pencabutan kunci, maupun ketahanan terhadap komputer kuantum.

#### 4.1.2 Batasan Operasional

1. GUI hanya mencakup modul messenger, berjalan di komputer lokal, dan menerima file paling besar 5 MB. Modul e-voting dijalankan lewat terminal.
2. Penghitungan suara memerlukan ketiga *trustee*. Jika satu kunci hilang, hasil tidak dapat dihitung.
3. Kedua modul adalah prototipe untuk pembelajaran, bukan sistem yang siap dipakai di lingkungan produksi.

### 4.2 Lingkup Proyek

Proyek mencakup empat hal berikut:

1. Implementasi ulang aritmetika titik pada kurva mainan dan P-256, dengan pembanding OpenSSL.
2. Modul messenger untuk pesan dan file, lengkap dengan CLI dan GUI demo.
3. Modul e-voting dengan surat suara terenkripsi, bukti *zero-knowledge*, dan hasil yang dapat diverifikasi.
4. Pengujian otomatis, simulasi serangan, dan perbandingan ECC dengan RSA.

### 4.3 Asumsi

1. Kunci publik ditukar lewat kanal tepercaya dan *fingerprint*-nya diperiksa.
2. Kunci privat setiap pihak tetap rahasia, dan bilangan acak berasal dari CSPRNG sistem operasi.
3. Jam pengirim dan penerima selaras dalam batas toleransi.
4. Pada e-voting, paling sedikit satu dari tiga *trustee* tidak bersekongkol dengan yang lain, dan daftar pemilih disusun dengan benar.

Keterbatasan yang tersisa dari sisi keamanan dibahas pada §8.4 dan §8.5.2.

## BAB 5. SKEMA ECC YANG DIGUNAKAN

### 5.1 Dasar Matematis

**Finite field.** $\mathbb{F}_p = \{0, \dots, p-1\}$ dengan $p$ prima; seluruh operasi dilakukan modulo $p$, dan pembagian menggunakan invers modular $b^{-1} \bmod p$.

**Kurva eliptik.** $E(\mathbb{F}_p): y^2 \equiv x^3 + ax + b \pmod p$ dengan syarat non-singular $4a^3 + 27b^2 \not\equiv 0$. Titik-titik pada kurva bersama titik di tak hingga $\mathcal{O}$ membentuk grup abelian.

**Penjumlahan titik.** Untuk $P = (x_1, y_1)$, $Q = (x_2, y_2)$:

$$\lambda = \begin{cases} \dfrac{y_2 - y_1}{x_2 - x_1} & P \ne Q \\[2mm] \dfrac{3x_1^2 + a}{2y_1} & P = Q \end{cases} \qquad x_3 = \lambda^2 - x_1 - x_2, \quad y_3 = \lambda(x_1 - x_3) - y_1$$

dengan kasus khusus $P + \mathcal{O} = P$ dan $P + (-P) = \mathcal{O}$, di mana $-P = (x_1, -y_1)$.

**Perkalian skalar.** $kP = \underbrace{P + \cdots + P}_{k}$ dihitung dengan algoritma *double-and-add* dalam $O(\log k)$ operasi titik.

**ECDLP.** Diberikan $G$ dan $Q = dG$, mencari $d$ secara komputasional tidak layak; serangan generik terbaik (Pollard rho) membutuhkan ≈ $\sqrt{\pi n / 4}$ ≈ $2^{128}$ operasi untuk $n \approx 2^{256}$.

**Contoh numerik (kurva mainan).** Pada $y^2 = x^3 + 2x + 2 \pmod{17}$ dengan $G = (5,1)$ berorde 19: $2G$ dihitung dengan $\lambda = 77 \cdot 2^{-1} \equiv 9 \cdot 9 \equiv 13$, sehingga $x_3 = 169 - 10 \equiv 6$, $y_3 = 13(5 - 6) - 1 \equiv 3$, yaitu $2G = (6,3)$. Selanjutnya $3G = (10,6)$, …, $18G = (5,16) = -G$, dan $19G = \mathcal{O}$. ECDH mainan dengan $a = 3$, $b = 9$ menghasilkan $a(bG) = b(aG) = (13,7)$.

### 5.2 Parameter Kurva NIST P-256 (secp256r1)

*Tabel 5.1 Parameter kurva NIST P-256*

| Parameter | Nilai |
|---|---|
| $p$ | $2^{256} - 2^{224} + 2^{192} + 2^{96} - 1$ |
| $a$ | $-3 \bmod p$ |
| $b$ | `5AC635D8 AA3A93E7 B3EBBD55 769886BC 651D06B0 CC53B0F6 3BCE3C3E 27D2604B` |
| $G_x$ | `6B17D1F2 E12C4247 F8BCE6E5 63A440F2 77037D81 2DEB33A0 F4A13945 D898C296` |
| $G_y$ | `4FE342E2 FE1A7F9B 8EE7EB4A 7C0F9E16 2BCE3357 6B315ECE CBB64068 37BF51F5` |
| $n$ | `FFFFFFFF 00000000 FFFFFFFF FFFFFFFF BCE6FAAD A7179E84 F3B9CAC2 FC632551` |
| $h$ | 1 |

Alasan pemilihan: standar FIPS 186 / SEC 2, didukung luas (TLS, WebCrypto, HSM, smart card), kofaktor 1 (tidak ada serangan *small-subgroup* pada subgrup kofaktor), dan tingkat keamanan 128 bit setara AES-128/RSA-3072. Alternatif Curve25519/Ed25519 dibahas pada §8.4.

### 5.3 Primitif yang Digunakan

**(a) Pembangkitan kunci.** $d \xleftarrow{\$} [1, n-1]$ dari CSPRNG sistem operasi; $Q = dG$. Kunci publik dikodekan SEC1 tak-terkompresi `04 ‖ X ‖ Y` (65 byte), disimpan PEM (SubjectPublicKeyInfo). Kunci privat disimpan PEM PKCS#8, opsional dienkripsi password (`--protect`).

**(b) ECDH efemeral.** Untuk setiap pesan pengirim membangkitkan $(e, E = eG)$. Rahasia bersama $S = x(e \cdot Q_B) = x(d_B \cdot E)$, karena $e \cdot d_B G = d_B \cdot e G$.

**(c) HKDF-SHA256 (RFC 5869).** $K = \text{HKDF}(\text{IKM} = S,\ \text{salt} = \text{msg\_id},\ \text{info} = \text{label} \| E \| Q_B,\ L = 32)$. Tahap *extract* $\text{PRK} = \text{HMAC}(\text{salt}, S)$ menghilangkan bias koordinat-x; tahap *expand* mengikat kunci ke konteks protokol dan kedua kunci publik.

**(d) AES-256-GCM (NIST SP 800-38D).** $C \| T = \text{AES-GCM}_K(\text{nonce}_{96}, M, \text{AAD} = \text{header})$ dengan tag $T$ 128 bit. Header (versi, algoritma, kunci publik pengirim/penerima/efemeral, msg_id, timestamp, nama file) diautentikasi sebagai AAD.

**(e) ECDSA-SHA256 (FIPS 186).**
* Sign: $z = H(m)$; $k \xleftarrow{\$} [1, n-1]$; $r = x(kG) \bmod n$; $s = k^{-1}(z + r d_A) \bmod n$.
* Verify: $w = s^{-1}$, $u_1 = zw$, $u_2 = rw$; valid jika $x(u_1G + u_2Q_A) \equiv r \pmod n$.
* Kebenaran: $u_1G + u_2Q_A = w(z + rd_A)G = kG$.
* Data yang ditandatangani: kanonik-JSON seluruh paket kecuali field `signature` (header ‖ nonce ‖ ciphertext) — pola *encrypt-then-sign*.

### 5.4 Alur Kerja Messenger

**Pengirim (Alice → Bob):**
1. $e \xleftarrow{\$}$, $E = eG$; `msg_id` ← 16 byte acak; `timestamp` ← waktu sekarang.
2. $S = x(e Q_B)$; $K = \text{HKDF}(S, \text{msg\_id}, E, Q_B)$.
3. `nonce` ← 12 byte acak; $C = \text{AES-GCM}_K(\text{nonce}, M, \text{header})$.
4. $\sigma = \text{ECDSA}_{d_A}(\text{header} \| \text{nonce} \| C)$.
5. Kirim paket JSON `{header, nonce, C, σ}`.

**Penerima (Bob):**
1. Tolak jika `recipient_pub` ≠ $Q_B$ (*WrongRecipient*).
2. Tolak jika `sender_pub` ≠ kunci publik Alice yang dipercaya, atau $\sigma$ tidak valid (*SignatureInvalid*).
3. Tolak jika umur pesan > 300 detik atau > 60 detik di masa depan (*MessageExpired*), atau `msg_id` sudah pernah diterima (*ReplayDetected*).
4. Validasi $E$ berada di kurva; $S = x(d_B E)$; turunkan $K$; dekripsi dan verifikasi tag (*DecryptionFailed*).
5. Catat `msg_id` hanya setelah semua langkah berhasil.

Alur ini dirangkum pada Gambar 5.1. Nama di kanan setiap pemeriksaan Bob adalah error yang muncul jika pemeriksaan itu gagal.

![Alur messenger](gambar/alur-messenger.png)

*Gambar 5.1 Alur messenger dari Alice ke Bob*

### 5.5 ECC ElGamal Aditif untuk E-Voting

**(a) Kunci pemilu terbagi.** Tiga *trustee* masing-masing membangkitkan $x_i \xleftarrow{\$} [1, n-1]$ dan mempublikasikan $Q_i = x_i G$ beserta bukti Schnorr bahwa ia mengetahui $x_i$. Kunci publik pemilu:
$$Q = Q_1 + Q_2 + Q_3 = (x_1 + x_2 + x_3)G = xG$$
Kunci privat $x$ tidak pernah ada di satu tempat.

**(b) Enkripsi suara (ElGamal "exponential").** Pesan $m$ dipetakan ke titik $mG$:
$$\text{Enc}_Q(m;k) = (A, B) = (kG,\; mG + kQ), \qquad k \xleftarrow{\$} [1, n-1]$$
Dekripsi: $B - xA = mG + kxG - xkG = mG$, lalu $m$ dicari dengan pencarian kecil karena $m \le$ jumlah pemilih. Karena $k$ acak, Enc(1) dan Enc(1) menghasilkan ciphertext berbeda (probabilistik, IND-CPA di bawah asumsi DDH pada P-256).

**(c) Sifat homomorfik.** Penjumlahan titik komponen-per-komponen:
$$\text{Enc}(m_1;k_1) + \text{Enc}(m_2;k_2) = ((k_1+k_2)G,\; (m_1+m_2)G + (k_1+k_2)Q) = \text{Enc}(m_1 + m_2;\,k_1+k_2)$$
Surat suara untuk $c$ kandidat berupa vektor *one-hot* $c$ ciphertext. Total per kandidat diperoleh dengan menjumlahkan ciphertext seluruh pemilih **tanpa mendekripsi satu pun surat suara**.

**(d) Bukti zero-knowledge (non-interaktif via Fiat–Shamir, $c = \text{SHA-256}(\text{konteks} \,\|\, \text{titik-titik}) \bmod n$):**

* **Bukti 0-atau-1 (disjungtif Cramer–Damgård–Schoenmakers).** Pernyataan: $\exists k: A = kG \wedge (B - iG) = kQ$ untuk $i = 0$ **atau** $i = 1$. Untuk cabang asli $m$: pilih $w$, $T_m = (wG, wQ)$. Untuk cabang palsu $f = 1 - m$: pilih $c_f, s_f$ acak, $T_f = (s_fG - c_fA,\; s_fQ - c_f(B - fG))$. Lalu $c = H(A, B, T_0, T_1)$, $c_m = c - c_f$, $s_m = w + c_m k$. Verifikasi: hitung ulang $T_i = (s_iG - c_iA,\; s_iQ - c_i(B - iG))$ dan periksa $c_0 + c_1 \equiv H(A, B, T_0, T_1)$. Verifier yakin $m \in \{0,1\}$ tanpa tahu nilainya.
* **Bukti jumlah = 1 (Chaum–Pedersen).** Dengan $A_\Sigma = \sum A_j = KG$ dan $B_\Sigma - G = KQ$ ($K = \sum k_j$), pemilih membuktikan $\log_G A_\Sigma = \log_Q(B_\Sigma - G)$: $T = (wG, wQ)$, $c = H(\cdot)$, $s = w + cK$. Verifikasi: $c \stackrel{?}{=} H(\dots, sG - cA_\Sigma,\, s Q - c(B_\Sigma - G))$.
* **Bukti dekripsi parsial (Chaum–Pedersen).** Trustee $i$ mempublikasikan $D_i = x_iA_{\text{tot}}$ dan membuktikan $\log_G Q_i = \log_{A_{\text{tot}}} D_i$.
* **Bukti kepemilikan kunci trustee (Schnorr).** Kasus khusus CP dengan $P_1 = P_2 = G$: membuktikan pengetahuan $x_i = \log_G Q_i$.
* Setiap konteks hash memuat `election_id`, `voter_id`, dan indeks slot, sehingga bukti tidak dapat dipindahkan ke pemilih atau slot lain.

**(e) Tally.** Untuk tiap kandidat $j$: $M_j = B_{\text{tot},j} - (D_1 + D_2 + D_3) = (\text{total}_j)G$, lalu $\text{total}_j$ dicari dengan menghitung $0G, 1G, 2G, \dots$.

**(f) Verifikasi publik.** Siapa pun dapat menjumlah ulang ciphertext di papan buletin, memeriksa bukti $D_i$, dan memeriksa $B_{\text{tot},j} - \sum D_i = \text{total}_j \cdot G$.

**Alur e-voting:**
1. *Setup*: trustee mempublikasikan $(Q_i, \pi_i)$; papan buletin memverifikasi $\pi_i$ dan menghitung $Q$; daftar pemilih berisi kunci publik ECDSA tiap pemilih.
2. *Voting*: pemilih mengenkripsi vektor one-hot, membuat bukti 0/1 per slot dan bukti jumlah = 1, lalu menandatangani surat suara dengan ECDSA.
3. *Penerimaan*: papan buletin menolak surat suara dari pemilih tak terdaftar, pemilih yang sudah memilih, dengan tanda tangan tidak valid, titik di luar kurva, atau bukti ZK yang gagal atau tidak lengkap.
4. *Tally*: ciphertext dijumlahkan; tiap trustee memberi dekripsi parsial beserta bukti; total diumumkan.
5. *Audit*: siapa pun menjalankan `verify_tally`.

## BAB 6. DESAIN DAN IMPLEMENTASI SISTEM

### 6.1 Arsitektur Modul

*Tabel 6.1 Modul program dan tanggung jawabnya*

| Modul | Tanggung jawab |
|---|---|
| `eccsecure/ecc_math.py` | Aritmetika kurva edukatif: `point_add`, `scalar_mult` (double-and-add), `is_on_curve`, `brute_force_dlog`, parameter P-256 dan kurva mainan. Tidak dipakai untuk kriptografi produksi (tidak constant-time). |
| `eccsecure/crypto_core.py` | Manajemen kunci (generate/save/load PEM, fingerprint), `encrypt`, `decrypt`, `derive_key`, `ReplayGuard`, hierarki error `SecurityError`. |
| `eccsecure/cli.py` | Antarmuka baris perintah `keygen`, `encrypt`, `decrypt`. |
| `eccsecure/evoting.py` | ECC ElGamal aditif, `prove_01`/`verify_01` (bukti disjungtif), `cp_prove`/`cp_verify` (Chaum–Pedersen/Schnorr), `Trustee`, `Election` (papan buletin), `tally`, `verify_tally`. Memakai aritmetika titik `ecc_math.py` karena library tidak menyediakan operasi titik mentah. |
| `gui_demo.py`, `gui/index.html` | GUI demo messenger di jendela sendiri (dasar ECC, kirim pesan, serangan). Server lokal pada 127.0.0.1 memanggil modul `eccsecure`; halaman hanya menampilkan hasilnya. |
| `demo.py` | Skenario demonstrasi messenger versi terminal. |
| `demo_evoting.py` | Skenario demonstrasi e-voting (6 pemilih, 3 kandidat, 3 trustee). |
| `benchmark.py` | Perbandingan ECC vs RSA. |
| `tests/` | 47 uji otomatis (pytest). |

### 6.2 Perangkat Lunak yang Digunakan

*Tabel 6.2 Rincian perangkat lunak*

| Perangkat lunak | Fungsi |
|---|---|
| Python 3 | Bahasa utama seluruh modul |
| `cryptography` (backend OpenSSL) | ECDH, ECDSA, HKDF, dan AES-256-GCM pada modul messenger |
| `http.server` (pustaka standar Python) | Server lokal untuk GUI |
| HTML, CSS, JavaScript | Tampilan GUI, tanpa framework |
| Microsoft Edge atau Google Chrome | Menampilkan GUI di jendela sendiri |
| pytest | Pengujian otomatis |

### 6.3 Format Paket

```json
{
  "v": 1,
  "alg": "ECDH-P256+HKDF-SHA256+AES-256-GCM+ECDSA-P256-SHA256",
  "sender_pub":    "<base64 65 B: 04||X||Y>",
  "recipient_pub": "<base64 65 B>",
  "eph_pub":       "<base64 65 B>",
  "msg_id":        "<hex 16 B acak>",
  "timestamp":     1797422693,
  "filename":      "laporan.pdf",
  "nonce":         "<base64 12 B>",
  "ciphertext":    "<base64 |M| + 16 B tag>",
  "signature":     "<base64 DER(r,s) ~70-72 B>"
}
```

Overhead tetap ≈ 3 × 65 B kunci publik + 16 B msg_id + 12 B nonce + 16 B tag + ~71 B tanda tangan, ditambah ekspansi base64 (4/3).

### 6.4 Manajemen Kunci

* Setiap pengguna memiliki satu pasangan kunci P-256 statik yang dipakai untuk ECDSA (saat mengirim) dan ECDH (saat menerima). Pada sistem produksi disarankan memisahkan kunci tanda tangan dan kunci enkripsi (*key separation*); kami menggabungkannya untuk kesederhanaan demo dan menyebutkannya sebagai keterbatasan.
* Kunci publik ditukar di luar sistem dan diverifikasi melalui *fingerprint* (8 byte pertama SHA-256 dari titik publik).
* Kunci efemeral $e$ hanya hidup di memori selama proses enkripsi lalu dibuang.
* Kunci privat dapat dienkripsi password (PKCS#8 + `BestAvailableEncryption`).

### 6.5 Keputusan Desain Penting

1. **Hibrida, bukan ECC ElGamal murni.** ECC ElGamal mengharuskan pesan dipetakan ke titik kurva dan hanya mengenkripsi ±32 byte per blok tanpa integritas; ECIES (ECDH + KDF + AEAD) efisien untuk file berukuran berapa pun. Sebaliknya, pada e-voting ElGamal justru dipilih karena sifat homomorfiknya; pesan hanya 0/1 sehingga keterbatasan ukuran tidak menjadi masalah.
2. **Encrypt-then-sign, dan tanda tangan mencakup `recipient_pub`.** Mencegah *surreptitious forwarding*: Bob tidak dapat meneruskan paket ke Carol seolah-olah Alice mengirimkannya ke Carol.
3. **Verify-before-decrypt.** Tanda tangan diperiksa sebelum ECDH/dekripsi sehingga paket palsu ditolak murah dan plaintext tidak pernah diproses dari sumber tak terautentikasi.
4. **Pertahanan berlapis.** Header dilindungi dua kali (AAD GCM dan ECDSA); integritas ciphertext dijaga tag GCM sekaligus tanda tangan.
5. **Nama file disanitasi** (`Path(...).name`) saat disimpan untuk mencegah *path traversal*.

### 6.6 Desain Modul E-Voting

**Peran:** *Trustee* (memegang $x_i$ dan melakukan dekripsi parsial), *Pemilih* (memegang kunci ECDSA terdaftar), *Papan buletin* `Election` (publik, memverifikasi dan menyimpan surat suara, melakukan agregasi), dan *Auditor* (siapa pun, menjalankan `verify_tally`).

**Format surat suara:**
```json
{
  "election_id": "pilkahim-2026",
  "voter_id": "alya",
  "ciphertexts": [["<A_0 hex 65 B>", "<B_0>"], ["<A_1>", "<B_1>"], ["<A_2>", "<B_2>"]],
  "proofs01":    [["c0","c1","s0","s1"], ["..."], ["..."]],
  "proof_sum":   ["c", "s"],
  "signature":   "<base64 ECDSA-P256 dari pemilih>"
}
```

**Pemeriksaan surat suara (urutan):** `election_id` → pemilih terdaftar → belum pernah memilih → tanda tangan ECDSA → jumlah slot → jumlah bukti 0/1 → setiap titik valid di P-256 → bukti 0/1 setiap slot → bukti jumlah = 1. Surat suara yang gagal di salah satu tahap tidak disimpan.

**Kinerja** (Python murni, `demo_evoting.py`): membuat dan memverifikasi satu surat suara 3 kandidat membutuhkan ±0,4–0,9 detik (puluhan perkalian skalar P-256 untuk enkripsi dan bukti, serta jumlah serupa untuk verifikasi); seluruh demo 6 pemilih selesai dalam ±7 detik.

## BAB 7. TANGKAPAN LAYAR APLIKASI

Modul messenger dapat dijalankan lewat GUI dengan `python gui_demo.py`. Programnya membuka jendela sendiri dan terdiri atas dua bagian: server lokal yang hanya mendengarkan di 127.0.0.1, dan satu halaman tampilan. Seluruh operasi kriptografi dilakukan modul `eccsecure` di sisi Python, sehingga GUI memakai kode yang sama dengan CLI dan pengujian.

### 7.1 Tab Dasar ECC

Tab ini memperagakan perkalian titik pada kurva mainan §5.1, ECDH dengan $a = 3$ dan $b = 9$, serta pencarian $a$ dengan *brute force*. Kedua pihak memperoleh titik rahasia yang sama, yaitu (13, 7). Bagian terakhir menunjukkan bahwa hasil perkalian titik buatan kami pada P-256 identik dengan OpenSSL.

![Tab Dasar ECC](gambar/gui-1-dasar-ecc.png)

*Gambar 7.1 Perkalian titik, ECDH, dan ECDLP pada tab Dasar ECC*

### 7.2 Tab Kirim Pesan

Alice mengenkripsi teks atau file, lalu Bob memeriksa dan membukanya. Kolom tengah menampilkan isi paket yang terlihat oleh penyadap. Pesan 45 byte menjadi ciphertext 61 byte karena tambahan tag GCM 16 byte, dan pesan terbuka setelah enam pemeriksaan lolos.

![Tab Kirim pesan](gambar/gui-2-kirim-pesan.png)

*Gambar 7.2 Pengiriman pesan dari Alice ke Bob pada tab Kirim pesan*

### 7.3 Tab Serangan

Eve menjalankan tujuh serangan terhadap paket Alice, dan semuanya ditolak. Setiap baris menunjukkan pemeriksaan yang menghentikan serangan tersebut. Pada dua serangan terakhir, paket yang sudah diubah ditandatangani ulang dengan kunci Alice untuk mensimulasikan tanda tangan yang berhasil ditembus. Paket tetap ditolak oleh validasi titik dan tag GCM.

![Tab Serangan](gambar/gui-3-serangan.png)

*Gambar 7.3 Tujuh serangan Eve dan pemeriksaan yang menolaknya*

## BAB 8. ANALISIS KEAMANAN

### 8.1 Model Ancaman

Penyerang (Eve) menguasai kanal: dapat membaca, mengubah, menghapus, menyisipkan, dan mengirim ulang paket, serta memiliki pasangan kunci P-256 sendiri. Eve **tidak** mengetahui $d_A$ atau $d_B$ dan tidak dapat menyelesaikan ECDLP.

### 8.2 Properti Keamanan Messenger

*Tabel 8.1 Properti keamanan messenger*

| Properti | Mekanisme | Argumen |
|---|---|---|
| Kerahasiaan | ECDH + HKDF + AES-256-GCM | Mendapatkan $K$ membutuhkan $S = x(eQ_B)$; dari $E, Q_B$ saja ini adalah masalah CDH pada kurva (diyakini ≈ ECDLP, ~2^128). |
| Integritas | Tag GCM 128-bit + ECDSA | Modifikasi 1 bit pada ciphertext, nonce, kunci efemeral, atau header terdeteksi. |
| Autentikasi pengirim | ECDSA dengan kunci Alice terpercaya | Memalsukan tanda tangan tanpa $d_A$ diyakini tidak layak (keamanan ECDSA bertumpu pada ECDLP dan ketahanan SHA-256). |
| Non-repudiation | ECDSA | Hanya pemilik $d_A$ yang dapat membuat $\sigma$ valid. |
| Anti-replay | `msg_id` unik + `ReplayGuard` persisten + jendela waktu | Paket identik ditolak; paket lama di luar 5 menit ditolak meski basis data replay hilang. |
| Keunikan kunci/nonce | $e$ dan `msg_id` baru per pesan | Kunci AES berbeda per pesan sehingga *nonce reuse* GCM tidak mungkin terjadi walau nonce acak bertabrakan. |
| Validasi titik | `from_encoded_point` (OpenSSL) | Titik di luar kurva ditolak → *invalid-curve attack* dicegah. |

### 8.3 Analisis Serangan Spesifik

1. **Tampering ciphertext/header.** Ditolak oleh ECDSA (lapisan pertama); jika tanda tangan entah bagaimana lolos, tag GCM menjadi lapisan kedua (dibuktikan uji `test_gcm_rejects_tampering_even_with_valid_signature`, yang menandatangani ulang paket setelah dimodifikasi).
2. **Man-in-the-middle mengganti kunci efemeral.** $E$ ditandatangani; mengganti $E$ membatalkan tanda tangan.
3. **Pemalsuan identitas.** Eve menandatangani dengan $d_E$ lalu mengaku Alice → verifikasi dengan $Q_A$ gagal.
4. **Kunci salah.** Penerima selain Bob ditolak; bahkan jika pemeriksaan dilewati, $x(d_E E) \neq x(d_B E)$ sehingga kunci AES salah dan tag gagal.
5. **Reuse nonce ECDSA.** Jika $k$ terulang, $d_A$ dapat dihitung: $k = (z_1 - z_2)/(s_1 - s_2)$, $d_A = (s k - z)/r$. Mitigasi: $k$ dibangkitkan OpenSSL dari CSPRNG; kami tidak mengimplementasikan penandatanganan sendiri. (Alternatif: nonce deterministik RFC 6979 atau EdDSA.)
6. **Malleability ECDSA.** $(r, n - s)$ juga valid untuk pesan yang sama. Ini tidak berdampak karena deteksi replay memakai `msg_id` (yang ditandatangani), bukan hash tanda tangan.
7. **Timing side-channel.** Operasi produksi memakai implementasi OpenSSL untuk P-256 yang dirancang constant-time. `ecc_math.scalar_mult` **tidak** constant-time dan hanya untuk edukasi/verifikasi.

### 8.4 Keterbatasan Messenger

Sistem ini tidak diklaim aman secara absolut. Keterbatasannya adalah sebagai berikut:

1. **Forward secrecy hanya parsial.** Kunci efemeral hanya di sisi pengirim. Jika $d_B$ bocor, seluruh pesan lama untuk Bob dapat didekripsi. FS penuh membutuhkan protokol interaktif (misal Double Ratchet).
2. **Distribusi kunci publik.** Keamanan bergantung pada keaslian $Q_A$ dan $Q_B$; tanpa verifikasi fingerprint, MITM pada tahap pertukaran kunci tetap mungkin. Tidak ada PKI maupun mekanisme pencabutan kunci.
3. **Metadata tidak dirahasiakan.** Kunci publik pengirim/penerima, nama file, timestamp, dan ukuran pesan terlihat (namun terautentikasi). Nama file dapat dipindahkan ke dalam plaintext bila perlu.
4. **Satu kunci untuk ECDSA dan ECDH** (lihat §6.4) — praktik terbaik adalah memisahkannya.
5. **Anti-replay bergantung pada jam sistem dan basis data lokal**; replay ke penerima lain tidak relevan karena paket terikat pada `recipient_pub`.
6. **Ancaman kuantum.** Algoritma Shor memecahkan ECDLP dalam waktu polinomial; migrasi ke skema pasca-kuantum (misal ML-KEM/ML-DSA, FIPS 203/204) diperlukan jangka panjang.
7. **Implementasi Python** tidak menghapus kunci dari memori secara terjamin dan memuat file utuh ke memori (tidak cocok untuk file berukuran GB tanpa *streaming*).
8. **Pilihan kurva.** P-256 aman dan terstandar, namun beberapa pihak mengkritik asal-usul seed parameternya; Curve25519/Ed25519 menawarkan desain "rigid" dan implementasi constant-time yang lebih mudah.

### 8.5 Analisis Keamanan E-Voting

*Tabel 8.2 Properti keamanan e-voting*

| Properti | Mekanisme | Argumen |
|---|---|---|
| Kerahasiaan suara | ElGamal IND-CPA + kunci terbagi | Tanpa $x = \sum x_i$, Enc(0) dan Enc(1) tidak dapat dibedakan (DDH). Surat suara individu tidak pernah didekripsi; membukanya memerlukan kolusi **ketiga** trustee. |
| Validitas suara | Bukti ZK disjungtif + Chaum–Pedersen | *Soundness*: suara bernilai selain 0/1, kosong, atau ganda ditolak, dan setiap slot wajib memiliki bukti (lihat §8.5.1); *zero-knowledge*: bukti tidak membocorkan pilihan. |
| Kelayakan & satu orang satu suara | ECDSA + daftar pemilih | Tanpa kunci privat pemilih terdaftar, surat suara ditolak; surat suara kedua ditolak. |
| Anti penyalinan surat suara | Konteks Fiat–Shamir memuat `voter_id` | Menyalin ciphertext + bukti milik orang lain (untuk meniru pilihannya) membuat bukti gagal. |
| Kebenaran hasil (*universal verifiability*) | Bukti dekripsi parsial | Panitia tidak dapat mengumumkan angka palsu; `verify_tally` menolak hasil yang dimanipulasi atau tidak mencakup semua kandidat. |
| Anti rogue-key | Bukti Schnorr atas $x_i$ | Tanpa bukti ini, trustee terakhir dapat memilih $Q_3 = x'G - Q_1 - Q_2$ sehingga $Q = x'G$ dan ia sendiri dapat membuka semua suara (didemonstrasikan di `test_rogue_key_trustee_rejected`). |
| Titik tidak valid | `dec_point` memeriksa titik di kurva | Mencegah *invalid-curve attack* terhadap kunci trustee. |

#### 8.5.1 Celah yang Ditemukan dan Diperbaiki

Peninjauan kode menemukan dua celah implementasi. Keduanya bukan kelemahan ElGamal atau bukti ZK, melainkan kelalaian memeriksa kelengkapan data masukan.

**(a) Penghapusan bukti ZK.** Papan buletin semula mencocokkan ciphertext dan bukti 0/1 dengan `zip()`, yang berhenti pada daftar terpendek. Pemilih terdaftar yang curang dapat mengirim vektor $[4, -3, 0]$ dengan daftar `proofs01` kosong. Pemeriksaan 0/1 terlewati, sedangkan bukti jumlah tetap valid karena $4 - 3 + 0 = 1$. Dengan empat pemilih jujur yang semuanya memilih Budi, satu surat suara tersebut mengubah hasil, seperti terlihat pada Tabel 8.3.

*Tabel 8.3 Hasil penghitungan sebelum dan sesudah perbaikan*

| Kondisi | Ani | Budi | Citra | `verify_tally` |
|---|---|---|---|---|
| Sebelum perbaikan (surat suara curang diterima) | 4 | 1 | 0 | True |
| Setelah perbaikan (surat suara curang ditolak) | 0 | 4 | 0 | True |

`verify_tally` tidak dapat mendeteksinya karena fungsi itu hanya membuktikan bahwa dekripsi total benar, bukan bahwa setiap surat suara sah. Perbaikannya, `Election.cast` mewajibkan jumlah bukti sama dengan jumlah kandidat (uji 46).

**(b) Hasil tidak lengkap dianggap sah.** Dengan penyebab yang sama, `verify_tally([], [])` semula bernilai True. Kini jumlah hasil dan jumlah kelompok dekripsi parsial harus sama dengan jumlah kandidat (uji 47).

Pelajarannya: skema yang aman secara matematis tetap dapat ditembus jika verifier tidak memastikan semua bukti yang diwajibkan benar-benar ada.

#### 8.5.2 Keterbatasan E-Voting

Modul ini adalah prototipe, bukan sistem pemilu produksi. Keterbatasannya adalah sebagai berikut:

1. **Tidak *receipt-free* / tahan paksaan.** Pemilih dapat membuktikan pilihannya kepada pihak lain dengan membuka $k$, sehingga jual-beli suara mungkin. Solusinya memerlukan *re-encryption mix* atau perangkat tepercaya.
2. **Ketersediaan $n$-of-$n$.** Jika satu trustee kehilangan $x_i$, tally tidak dapat dilakukan. Perbaikannya adalah *threshold* $t$-of-$n$ dengan Shamir Secret Sharing / Pedersen DKG.
3. **Kepercayaan pada otoritas pendaftaran dan papan buletin.** Otoritas pendaftaran dapat menambah pemilih fiktif. Papan buletin dapat membuang surat suara; mitigasinya, pemilih memeriksa bahwa surat suaranya tercantum di papan publik.
4. **Partisipasi tidak anonim.** `voter_id` terlihat, sehingga diketahui *siapa* yang memilih, tetapi tidak *memilih siapa*.
5. **Implementasi titik tidak constant-time.** Modul memakai `ecc_math.py` (Python murni) yang rentan *timing side-channel* bila dijalankan di lingkungan bersama. Sistem nyata sebaiknya memakai library teraudit (misalnya grup ristretto255 di libsodium).
6. **Fiat–Shamir** aman dalam *random oracle model*; SHA-256 dipakai sebagai instansiasinya.

### 8.6 Perbandingan ECC dan RSA

Tabel 8.4 membandingkan ukuran kunci pada tingkat keamanan yang sama menurut NIST SP 800-57 Part 1 Rev. 5.

*Tabel 8.4 Ukuran kunci setara ECC dan RSA*

| Keamanan (bit) | ECC (bit) | RSA (bit) | Rasio |
|---|---|---|---|
| 112 | 224 | 2048 | 1 : 9 |
| 128 | 256 | 3072 | 1 : 12 |
| 192 | 384 | 7680 | 1 : 20 |
| 256 | 512+ (P-521) | 15360 | 1 : 29 |

Tabel 8.5 berisi hasil pengukuran kami dengan `python benchmark.py` pada Windows 11, Python 3.13, dan `cryptography`/OpenSSL. Waktunya bervariasi antar-mesin.

*Tabel 8.5 Hasil pengukuran ECC dan RSA*

| Algoritma | Kunci publik (DER) | Tanda tangan | KeyGen (ms) | Sign (ms) | Verify (ms) |
|---|---|---|---|---|---|
| ECC P-256 | 91 B | 71 B | 0,019 | 0,074 | 0,059 |
| ECC P-384 | 120 B | 103 B | 0,679 | 0,708 | 0,597 |
| RSA-2048 | 294 B | 256 B | 48,436 | 0,508 | 0,033 |
| RSA-3072 | 422 B | 384 B | 143,600 | 1,485 | 0,052 |

Interpretasi: pada keamanan 128 bit, kunci publik P-256 ±4,6× lebih kecil dan tanda tangannya ±5,4× lebih kecil dari RSA-3072; pembangkitan kunci ribuan kali lebih cepat (penting karena kami membuat kunci efemeral per pesan) dan penandatanganan ±20× lebih cepat. RSA unggul pada verifikasi karena eksponen publik kecil ($e = 65537$), tetapi selisihnya hanya puluhan mikrodetik.

## BAB 9. HASIL PENGUJIAN

### 9.1 Lingkungan Pengujian

Linux (WSL2), Python 3.12.3, `cryptography` 51.0.1, pytest 9.2.0 (pengukuran Tabel 8.5 dilakukan terpisah di Windows 11, Python 3.13). Perintah: `python -m pytest -v`. **Hasil: 47 passed dalam ±17 s** (uji e-voting memakai aritmetika Python murni sehingga lebih lambat).

### 9.2 Uji Kebenaran ECC

Uji ini berada di `tests/test_ecc_math.py`.

*Tabel 9.1 Hasil uji kebenaran ECC*

| No | Uji | Ekspektasi | Hasil |
|---|---|---|---|
| 1 | `test_toy_curve_group` | 18 titik afin + O = 19; 2G = (6,3); 19G = O; G + (−G) = O | Lulus |
| 2 | `test_group_laws_toy` | Komutatif, asosiatif, (a+b)G = aG + bG | Lulus |
| 3 | `test_toy_ecdh_and_ecdlp` | a(bG) = b(aG); brute force menemukan a | Lulus |
| 4 | `test_p256_params` | a = p − 3; G di kurva; nG = O | Lulus |
| 5 | `test_p256_public_key_matches_library` | d·G (implementasi sendiri) = kunci publik OpenSSL | Lulus |
| 6 | `test_p256_ecdh_matches_library` | x(a·B) sendiri = rahasia ECDH OpenSSL | Lulus |

### 9.3 Uji Fungsional Messenger

Uji pada bagian ini dan §9.4 berada di `tests/test_crypto_core.py`.

*Tabel 9.2 Hasil uji fungsional messenger*

| No | Uji | Ekspektasi | Hasil |
|---|---|---|---|
| 7 | `test_roundtrip_text` | Pesan teks terdekripsi identik | Lulus |
| 8 | `test_roundtrip_binary_file` | File biner ±1 MB identik + nama file benar | Lulus |
| 9 | `test_same_plaintext_different_ciphertext` | Plaintext sama → ciphertext & E berbeda (probabilistik) | Lulus |
| 10 | `test_ciphertext_has_gcm_tag` | Panjang ciphertext = panjang pesan + 16 byte | Lulus |
| 11 | `test_encrypted_private_key_roundtrip` | PEM terenkripsi butuh password; kunci kembali identik | Lulus |

### 9.4 Uji Skenario Serangan

*Tabel 9.3 Hasil uji skenario serangan terhadap messenger*

| No | Uji | Serangan | Hasil yang diharapkan | Hasil |
|---|---|---|---|---|
| 12–14 | `test_tampered_binary_field_rejected[ciphertext, nonce, eph_pub]` | Ubah 1 bit | `SecurityError` | Lulus |
| 15–17 | `test_tampered_header_rejected[filename, timestamp, msg_id]` | Ganti metadata | `SignatureInvalid` | Lulus |
| 18 | `test_signature_forged_by_eve_rejected` | Eve menandatangani ulang & mengaku Alice | `SignatureInvalid` | Lulus |
| 19 | `test_message_from_untrusted_sender_rejected` | Pengirim tak dipercaya | `SignatureInvalid` | Lulus |
| 20 | `test_wrong_recipient_rejected` | Eve memakai kunci privatnya | `WrongRecipient` | Lulus |
| 21 | `test_eve_raw_ecdh_cannot_decrypt` | Eve melewati pemeriksaan, ECDH dengan $d_E$ | `InvalidTag` (GCM) | Lulus |
| 22 | `test_invalid_curve_point_rejected` | Titik (1,1) bukan di P-256 | `ValueError` | Lulus |
| 23 | `test_replay_rejected` | Kirim ulang paket sah | `ReplayDetected` | Lulus |
| 24 | `test_replay_guard_persists` | Replay setelah aplikasi di-restart | `ReplayDetected` | Lulus |
| 25 | `test_expired_message_rejected` | Timestamp > 300 detik | `MessageExpired` | Lulus |
| 26 | `test_failed_message_not_marked_seen` | Paket rusak tidak "membakar" msg_id asli | Paket asli tetap diterima | Lulus |
| 27–28 | `test_gcm_rejects_tampering_even_with_valid_signature[ciphertext, filename]` | Paket diubah lalu ditandatangani ulang secara sah | `DecryptionFailed` (tag GCM) | Lulus |

### 9.5 Uji Demo End-to-End

Kutipan keluaran `python demo.py`:

```
d*G hitungan sendiri (double-and-add) == library?  True
ECDH d_B*E (lib) : dc7a99c0065a058a...d616e1b9 (32 B)
ECDH d_B*E (kita): dc7a99c0065a058a...d616e1b9 (32 B)
[OK] Signature valid dari a5:84:22:ab:0e:59:2e:66
laporan_keuangan.pdf: 102409 B -> paket 137223 B -> didekripsi 102409 B
Identik byte-per-byte: True
[DITOLAK] Ciphertext diubah 1 bit            -> SignatureInvalid
[DITOLAK] Nama file diganti 'virus.exe'      -> SignatureInvalid
[DITOLAK] Eve membuka paket dengan kunci privatnya -> WrongRecipient
[DITOLAK] Eve memalsukan pesan atas nama Alice     -> SignatureInvalid
[DITOLAK] Replay: paket lama dikirim ulang         -> ReplayDetected
[DITOLAK] Pesan kedaluwarsa (timestamp lama)       -> MessageExpired
[DITOLAK] Titik efemeral (1,1) bukan di P-256 -> invalid-curve attack dicegah
```

Uji CLI manual (keygen → encrypt → decrypt → decrypt ulang → decrypt dengan kunci Eve) memberikan `[OK]`, `[DITOLAK] ReplayDetected`, dan `[DITOLAK] WrongRecipient` sesuai harapan.

### 9.6 Uji E-Voting

Uji ini berada di `tests/test_evoting.py`.

*Tabel 9.4 Hasil uji e-voting*

| No | Uji | Skenario | Hasil yang diharapkan | Hasil |
|---|---|---|---|---|
| 29 | `test_elgamal_homomorphic_addition` | Enc(1)+Enc(0)+Enc(1)+Enc(1) | Dekripsi = 3 | Lulus |
| 30 | `test_elgamal_probabilistic` | Enkripsi m=1 dua kali | Ciphertext berbeda | Lulus |
| 31 | `test_distributed_key_equals_sum_of_shares` | $\sum Q_i$ vs $(\sum x_i)G$ | Sama | Lulus |
| 32 | `test_full_election_correct_and_verifiable` | 5 pemilih, pilihan [0,1,1,2,1] | Hasil [1,3,1], terverifikasi; hasil palsu [1,4,0] ditolak | Lulus |
| 33 | `test_tally_needs_all_trustees` | Hanya 2 dari 3 trustee | Dekripsi gagal | Lulus |
| 34 | `test_forged_partial_decryption_rejected` | Dekripsi parsial dari trustee palsu | `verify_tally` = False | Lulus |
| 35 | `test_vote_value_two_rejected` | Vektor [0,2,0] | Bukti ZK slot 1 gagal | Lulus |
| 36 | `test_vote_negative_rejected` | Vektor [−1,1,1] (jumlah tetap 1) | Bukti ZK slot 0 gagal | Lulus |
| 37 | `test_vote_two_candidates_rejected` | Vektor [1,1,0] | Bukti jumlah gagal | Lulus |
| 38 | `test_empty_vote_rejected` | Vektor [0,0,0] | Bukti jumlah gagal | Lulus |
| 39 | `test_double_voting_rejected` | Pemilih memilih dua kali | Ditolak | Lulus |
| 40 | `test_unregistered_voter_rejected` | Pemilih tak terdaftar | Ditolak | Lulus |
| 41 | `test_impersonation_rejected` | v2 memilih atas nama v1 | Tanda tangan tidak valid | Lulus |
| 42 | `test_tampered_ciphertext_rejected` | Slot ditukar di papan buletin | Tanda tangan tidak valid | Lulus |
| 43 | `test_ballot_copying_rejected` | v2 menyalin surat suara v1 | Bukti ZK gagal | Lulus |
| 44 | `test_invalid_curve_point_rejected` | Titik (1,1) | Ditolak | Lulus |
| 45 | `test_rogue_key_trustee_rejected` | $Q_3 = x'G - Q_1 - Q_2$ | Bukti Schnorr gagal | Lulus |
| 46 | `test_missing_zk_proofs_rejected` | Vektor [4,−3,0] dengan bukti 0/1 dihapus (seluruhnya atau sebagian) | Jumlah bukti tidak sesuai | Lulus |
| 47 | `test_incomplete_tally_rejected` | Hasil kosong, sebagian kandidat, atau kelebihan entri | `verify_tally` = False | Lulus |

Uji 36 penting: vektor $[-1, 1, 1]$ lolos bukti jumlah = 1, sehingga hanya bukti 0/1 per slot yang menghentikannya. Ini menunjukkan kedua jenis bukti diperlukan.

Kutipan keluaran `python demo_evoting.py`:
```
[DITOLAK] alya mencoba memilih lagi          -> Pemilih 'alya' sudah memilih (double voting)
[DITOLAK] mallory (tidak terdaftar) ikut memilih -> Pemilih 'mallory' tidak terdaftar
[DITOLAK] gilang memberi nilai 5 untuk Budi  [0,5,0] -> Bukti ZK slot 1 gagal: isi bukan 0/1
[DITOLAK] gilang memilih dua kandidat  [1,1,0]       -> Bukti ZK jumlah gagal: bukan tepat satu pilihan
[DITOLAK] gilang menyalin surat suara alya (ditandatangani sendiri) -> Bukti ZK slot 0 gagal
Ani  : 2 suara  ##
Budi : 3 suara  ###
Citra: 1 suara  #
Cek dengan pilihan asli: [2, 3, 1]
Hasil [2, 3, 1] sah?  True
Panitia mengumumkan [3, 2, 1] (dimanipulasi)?  False
```

### 9.7 Analisis Hasil

Seluruh 47 uji lulus. Kecocokan hasil `scalar_mult` buatan sendiri dengan OpenSSL pada P-256 menunjukkan bahwa parameter kurva dan rumus operasi titik yang dipahami dan didokumentasikan benar. Overhead paket untuk file 100 KB sebesar ±34% didominasi encoding base64 (33%); sisanya (±0,7 KB: tiga kunci publik, msg_id, nonce, tag, tanda tangan, dan nama field JSON) konstan terhadap ukuran file. Pada e-voting, hasil rekapitulasi homomorfik selalu sama dengan hitungan pilihan asli, dan semua bentuk kecurangan yang dimodelkan ditolak oleh pemeriksaan daftar pemilih, tanda tangan ECDSA, atau pemeriksaan bukti ZK.

## BAB 10. KESIMPULAN

Sistem berhasil menerapkan ECC P-256 secara benar untuk kesepakatan kunci (ECDH efemeral) dan tanda tangan (ECDSA), dikombinasikan dengan HKDF dan AES-256-GCM sehingga menghasilkan kerahasiaan, integritas, autentikasi pengirim, dan perlindungan replay. Pengujian membuktikan seluruh skenario serangan yang dimodelkan ditolak. ECC memberikan keamanan 128 bit dengan kunci 12× lebih kecil dari RSA. Modul e-voting menunjukkan bahwa struktur grup kurva eliptik juga memungkinkan komputasi atas data terenkripsi: ECC ElGamal aditif menghitung total suara tanpa membuka suara individu, dan bukti zero-knowledge di atas kurva yang sama menjamin validitas tanpa mengorbankan kerahasiaan. Pengembangan lanjutan: threshold $t$-of-$n$ untuk trustee, receipt-freeness, pemisahan kunci tanda tangan/enkripsi, Ed25519/X25519, forward secrecy penuh (Double Ratchet), enkripsi metadata, *streaming* untuk file besar, dan hibrida pasca-kuantum (X25519 + ML-KEM).

## DAFTAR PUSTAKA

1. NIST. *FIPS 186-5: Digital Signature Standard (DSS)*, 2023.
2. NIST. *SP 800-57 Part 1 Rev. 5: Recommendation for Key Management*, 2020.
3. NIST. *SP 800-38D: Galois/Counter Mode (GCM) and GMAC*, 2007.
4. NIST. *SP 800-56A Rev. 3: Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography*, 2018.
5. Certicom Research. *SEC 1: Elliptic Curve Cryptography, v2.0* dan *SEC 2: Recommended Elliptic Curve Domain Parameters*, 2009/2010.
6. Krawczyk, H., Eronen, P. *RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*, 2010.
7. Hankerson, D., Menezes, A., Vanstone, S. *Guide to Elliptic Curve Cryptography*. Springer, 2004.
8. Paar, C., Pelzl, J. *Understanding Cryptography*, Bab 9 (Elliptic Curve Cryptosystems). Springer, 2010.
9. Bushing, Marcan, Segher, Sven. *Console Hacking 2010: PS3 Epic Fail*, 27C3, 2010.
10. ElGamal, T. A Public Key Cryptosystem and a Signature Scheme Based on Discrete Logarithms. *IEEE Trans. Inf. Theory*, 31(4), 1985.
11. Chaum, D., Pedersen, T. P. Wallet Databases with Observers. *CRYPTO '92*, LNCS 740, 1993.
12. Cramer, R., Damgård, I., Schoenmakers, B. Proofs of Partial Knowledge and Simplified Design of Witness Hiding Protocols. *CRYPTO '94*, LNCS 839, 1994.
13. Cramer, R., Gennaro, R., Schoenmakers, B. A Secure and Optimally Efficient Multi-Authority Election Scheme. *EUROCRYPT '97*, LNCS 1233, 1997.
14. Fiat, A., Shamir, A. How to Prove Yourself: Practical Solutions to Identification and Signature Problems. *CRYPTO '86*, LNCS 263, 1987.
15. Python Cryptographic Authority. *cryptography documentation*. https://cryptography.io

## LAMPIRAN

* A. Kode sumber lengkap: folder `eccsecure/`, `gui_demo.py`, `gui/`, `demo.py`, `demo_evoting.py`, `benchmark.py`, `tests/`.
* B. Cara menjalankan: lihat `README.md`.
* C. Repositori: https://github.com/sipalingnub/Final-Project-K-9-B-Kriptografi-ECC
