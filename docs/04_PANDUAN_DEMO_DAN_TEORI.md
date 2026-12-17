# Panduan Lengkap Demo, Dasar Teori, dan Glosarium

Dokumen ini menjelaskan proyek secara lengkap dan hanya memakai perilaku serta nama
fungsi yang benar-benar ada dalam kode. Dokumen dapat dipakai untuk belajar, latihan
presentasi, dan menjawab pertanyaan dosen/penguji.

## Ringkasan proyek

Final project ini memiliki dua modul utama.

| Modul | Primitif utama | Fungsi |
|---|---|---|
| Messenger pesan dan file | ECDH-P256, HKDF-SHA256, AES-256-GCM, ECDSA-P256-SHA256 | Mengirim data rahasia dengan autentikasi dan anti-replay |
| E-voting | ECC ElGamal aditif, ECDSA, zero-knowledge proof, pembagian kunci | Mengumpulkan suara rahasia dan menghitung hasil secara homomorfik |

Semua notasi dan rumus menggunakan kurva NIST P-256 (**secp256r1**).

## Peta kode

| Berkas | Isi |
|---|---|
| `eccsecure/ecc_math.py` | Implementasi kurva mainan, P-256, penjumlahan titik, penggandaan, perkalian skalar, dan pencarian logaritma diskret |
| `eccsecure/crypto_core.py` | Pembangkitan kunci, enkripsi/dekripsi, HKDF, AES-GCM, ECDSA, replay guard, dan pengecekan kesegaran |
| `eccsecure/evoting.py` | ElGamal aditif, bukti 0/1, bukti jumlah satu, trustee, tally, dan verifikasi hasil |
| `eccsecure/cli.py` | Perintah `keygen`, `encrypt`, dan `decrypt` |
| `gui_demo.py`, `gui/` | GUI demo messenger yang dipakai di video |
| `demo.py` | Demo messenger dan skenario serangan versi terminal |
| `demo_evoting.py` | Demo e-voting dan skenario kecurangan |
| `benchmark.py` | Perbandingan ukuran dan kecepatan ECC dengan RSA |
| `tests/test_ecc_math.py` | Pengujian operasi kurva |
| `tests/test_crypto_core.py` | Pengujian messenger dan serangan |
| `tests/test_evoting.py` | Pengujian e-voting, ZK proof, dan trustee |

---

# Bagian A — Dasar teori ECC

## A1. Finite field

Finite field $\mathbb F_p$ adalah himpunan:

$$
\mathbb F_p=\{0,1,2,\ldots,p-1\}
$$

Semua penjumlahan, pengurangan, perkalian, dan pembagian dilakukan modulo $p$, dengan
$p$ bilangan prima.

Pembagian $a/b$ dihitung sebagai:

$$
a \cdot b^{-1}\pmod p
$$

dengan $b^{-1}$ adalah invers modular dari $b$. Pada Python, invers modular dapat
dihitung melalui `pow(b, -1, p)`.

**Versi lisan:**

> Semua koordinat dilakukan pada bilangan bulat terbatas oleh modulus prima. Operasinya
> dilakukan modulo p, sehingga tidak ada pecahan atau pembulatan.

## A2. Persamaan kurva eliptik

Proyek menggunakan bentuk Weierstrass pendek:

$$
E:y^2=x^3+ax+b\pmod p
$$

Titik-titik $(x,y)$ yang memenuhi persamaan tersebut, ditambah titik tak hingga
$\mathcal O$, membentuk grup abelian. Persyaratan non-singular adalah:

$$
4a^3+27b^2\not\equiv0\pmod p
$$

Pada P-256, nilai $a=-3\bmod p$.

## A3. Parameter NIST P-256

P-256 atau secp256r1 memiliki parameter utama:

| Parameter | Arti |
|---|---|
| $p$ | Modulus prima 256 bit |
| $G$ | Titik generator tetap |
| $n$ | Orde prima dari subgrup yang dibangkitkan $G$ |
| $h=1$ | Kofaktor kurva |

Orde $n$ bernilai sekitar $2^{256}$:

```text
FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
```

Definisi P-256 juga terdapat pada `P256` di `eccsecure/ecc_math.py`.

## A4. Penjumlahan titik

Elemen identitas grup adalah titik tak hingga $\mathcal O$.

Jika $P=(x_1,y_1)$ dan $Q=(x_2,y_2)$ dengan $P\ne Q$, gradiennya adalah:

$$
\lambda=\frac{y_2-y_1}{x_2-x_1}\pmod p
$$

lalu:

$$
x_3=\lambda^2-x_1-x_2\pmod p
$$

$$
y_3=\lambda(x_1-x_3)-y_1\pmod p
$$

Jika $P=Q$, operasi disebut **doubling**:

$$
\lambda=\frac{3x_1^2+a}{2y_1}\pmod p
$$

Kemudian rumus $x_3$ dan $y_3$ sama seperti penjumlahan.

Kasus khusus:

$$
P+\mathcal O=P
$$

$$
P+(-P)=\mathcal O
$$

di mana $-P=(x,-y)$.

## A5. Perkalian skalar

Perkalian skalar adalah penjumlahan berulang:

$$
kP=P+P+\cdots+P
$$

Implementasi tidak melakukan penjumlahan berulang secara literal. Fungsi
`scalar_mult()` di `eccsecure/ecc_math.py` memakai **double-and-add**:

1. Mulai dari hasil $\mathcal O$.
2. Baca bit $k$ dari bit terendah.
3. Jika bit bernilai 1, tambahkan $P$ ke hasil.
4. Gandakan $P$ menjadi $2P$.
5. Geser bit berikutnya.

Untuk bilangan $k$ sepanjang 256 bit, hanya diperlukan sekitar 256 doubling dan
rata-rata 128 penjumlahan, bukan $k$ kali penjumlahan.

**Versi lisan:**

> Komputasi $kG$ cepat. Algoritmanya membagi perkalian menjadi sekumpulan
> doubling dan penjumlahan titik, sehingga kompleksitasnya sekitar logaritma $k$.

## A6. Contoh kurva mainan

Kode menggunakan kurva mainan:

$$
y^2=x^3+2x+2\pmod{17}
$$

dengan $G=(5,1)$ dan orde $n=19$.

Untuk menghitung $2G$:

$$
\lambda=\frac{3(5)^2+2}{2(1)}
     =77\cdot 2^{-1}\pmod{17}
     =13
$$

$$
x_3=13^2-5-5=159\equiv6\pmod{17}
$$

$$
y_3=13(5-6)-1=-14\equiv3\pmod{17}
$$

Jadi:

```text
2G = (6,3)
```

Kurva mainan sengaja kecil agar dapat dihitung manual. Pada P-256 angkanya
sangat besar dan tidak praktis dihitung dengan brute force.

## A7. ECDLP

Kunci publik dihitung dari kunci privat:

$$
Q=dG
$$

Menghitung $Q$ dari $d$ mudah, tetapi mencari $d$ jika hanya diketahui $Q$ dan $G$
disebut **Elliptic Curve Discrete Logarithm Problem**.

Serangan generik seperti Pollard rho membutuhkan sekitar:

$$
\sqrt{\frac{\pi n}{4}}\approx2^{128}
$$

operasi untuk P-256. Angka tersebut merupakan estimasi keamanan sekitar 128 bit.

Pada kurva mainan `brute_force_dlog()` dapat mencari hasil dengan mencoba
nilai $k$ secara berurutan. Fungsi itu hanya untuk pendidikan. Pada P-256
pendekatan tersebut tidak layak.

## A8. Pembangkitan kunci

Fungsi `generate_keypair()` membangkitkan kunci P-256 menggunakan CSPRNG library
`cryptography`.

$$
d\xleftarrow{\$}[1,n-1]
$$

$$
Q=dG
$$

- $d$: kunci privat.
- $Q$: kunci publik.
- Titik publik dikodekan sebagai SEC1 tak-terkompresi: `04‖X‖Y`.
- Panjang titik publik mentah adalah 65 byte.
- Representasi PEM lebih besar karena format encoding.

Kunci privat dapat dienkripsi password menggunakan opsi `--protect`.

**Jangan bilang** bahwa kunci 256-bit dan kunci RSA 3072-bit adalah kunci
yang identik ukurannya. Yang setara adalah perkiraan tingkat keamanannya.

---

# Bagian B — ECDH dan secure messenger

## B1. ECDH

Misalkan Alice memiliki:

$$
d_A,\qquad Q_A=d_AG
$$

dan Bob memiliki:

$$
d_B,\qquad Q_B=d_BG
$$

Alice menghitung:

$$
S=d_AQ_B=d_A(d_BG)=d_A d_B G
$$

Bob menghitung:

$$
S=d_BQ_A=d_B(d_AG)=d_A d_B G
$$

Hasilnya sama meskipun kunci privat keduanya tidak pernah ditukar.

Pada `crypto_core.py`, Alice tidak menggunakan kunci ECDH statis sendiri untuk
setiap pesan. Ia membuat kunci efemeral baru:

$$
e\xleftarrow{\$}[1,n-1]
$$

$$
E=eG
$$

$$
S=eQ_B=d_BE
$$

Hasil koordinat-x $S$ dipakai sebagai rahasia bersama.

## B2. Mengapa perlu HKDF

Koordinat-x rahasia ECDH berupa 32 byte, tetapi perlu disiapkan sebagai bentuk
kunci simetris yang tepat.

HKDF-SHA256 melakukan dua tahap:

1. **Extract**: mengurangi bias dan membentuk pseudo-random key.
2. **Expand**: memperluas rahasia menjadi kunci sepanjang 32 byte.

Implementasi dalam `derive_key()` memakai:

```text
salt = msg_id
info = "FP-Kripto-ECC v1 | AES-256-GCM key"
       || eph_pub
       || recipient_pub
```

Parameter `info` mengikat kunci pada konteks protokol, kunci efemeral, dan kunci
penerima.

## B3. AES-256-GCM

AES adalah algoritma enkripsi simetris. GCM menyediakan **Authenticated Encryption
with Associated Data**:

- Menjaga kerahasiaan plaintext.
- Menghasilkan ciphertext.
- Menghasilkan authentication tag 128-bit.
- Mengautentikasi header atau **AAD**.

Proses:

$$
\text{ciphertext}\,\|\,\text{tag}
=\operatorname{AES-256-GCM}(K,\text{nonce},M,\text{AAD})
$$

Nonce sepanjang 96-bit dibangkitkan secara acak untuk setiap paket.
Kunci juga baru untuk setiap pesan karena kunci efemeral baru.

Ciphertext akan ditambah tag 16 byte. Jadi plaintext 100 byte menghasilkan
ciphertext GCM sepanjang 116 byte.

## B4. ECDSA

ECDSA adalah tanda tangan digital berbasis ECC. ECDSA tidak digunakan untuk
mengenkripsi pesan.

### Penandatanganan

Untuk pesan dengan hash $z$ dan kunci privat $d_A$:

$$
k\xleftarrow{\$}[1,n-1]
$$

$$
(x_1,y_1)=kG
$$

$$
r=x_1\bmod n
$$

$$
s=k^{-1}(z+rd_A)\bmod n
$$

Tanda tangan adalah $(r,s)$.

### Verifikasi

Penerima menghitung:

$$
w=s^{-1}\bmod n
$$

$$
u_1=zw
$$

$$
u_2=rw
$$

Tanda tangan valid jika:

$$
X=u_1G+u_2Q_A
$$

memenuhi $x_X=r\bmod n$.

Secara matematis:

$$
u_1G+u_2Q_A
=wzG+rw(d_AG)
=s^{-1}(z+rd_A)G
=kG
$$

## B5. Kunci efemeral dan forward secrecy

Setiap panggilan `encrypt()` membangkitkan:

- Satu kunci efemeral baru.
- Satu nonce GCM baru.
- Satu `msg_id` acak 16 byte.

Mengulang plaintext menggunakan kunci efemeral yang berbeda menghasilkan paket
ciphertext yang berbeda.

Ini memberikan sifat **per-pesan**. Namun jika kunci privat Bob jangka panjang
bocor, pesan lama yang disimpan masih dapat didekripsi: kunci efemeral publik E ada
di dalam paket, sehingga penyerang tinggal menghitung ECDH dengan kunci privat Bob.

Jadi sifat ini berbeda dengan *forward secrecy* penuh, seperti pada TLS 1.3
(ECDHE, kunci efemeral di kedua sisi) atau Signal (Double Ratchet).

## B6. Paket JSON messenger

Fungsi `encrypt()` menghasilkan struktur JSON dengan field:

| Field | Isi |
|---|---|
| `v` | Versi protokol, saat ini bernilai 1 |
| `alg` | Nama kombinasi algoritma |
| `sender_pub` | Kunci publik pengirim |
| `recipient_pub` | Kunci publik penerima |
| `eph_pub` | Kunci publik efemeral $E=eG$ |
| `msg_id` | 16 byte acak dalam bentuk hex |
| `timestamp` | Waktu Unix pengirim |
| `filename` | Nama file atau `null` |
| `nonce` | 12 byte nonce GCM |
| `ciphertext` | Ciphertext AES-GCM termasuk tag |
| `signature` | Tanda tangan ECDSA DER |

Header yang ditandatangani adalah representasi kanonik JSON dari seluruh field
kecuali `signature`.

## B7. Urutan verifikasi dekripsi

Urutan dalam `decrypt()` adalah:

1. Pastikan versi dan nama algoritma didukung.
2. Pastikan paket ditujukan untuk kunci penerima.
3. Pastikan kunci pengirim cocok dengan kunci publik yang dipercaya.
4. Verifikasi tanda tangan ECDSA.
5. Periksa rentang timestamp.
6. Periksa apakah `msg_id` pernah diterima.
7. Validasi titik efemeral berada pada P-256.
8. Hitung ECDH dan turunkan kunci HKDF.
9. Dekripsi AES-GCM dan verifikasi tag.
10. Catat `msg_id` sebagai sudah dilihat.

ID hanya dicatat setelah semua pemeriksaan berhasil. Pesan yang gagal
verifikasi tidak ditandai berhasil.

## B8. Replay guard dan kesegaran

`ReplayGuard` menyimpan `msg_id` dalam set.

- Jika paket yang sama dikirim kembali, `msg_id` sudah ada.
- Pesan ditolak dengan `ReplayDetected`.
- Jika `ReplayGuard` diberi path file, data tersimpan ke JSON.
- Di CLI, default-nya adalah `seen_ids.json`.

Rentang waktu di kode:

```text
MAX_AGE_SECONDS = 300
MAX_CLOCK_SKEW = 60
```

Pesan ditolak jika:

- Lebih tua dari 300 detik.
- Timestamp lebih dari 60 detik ke depan.

## B9. Tujuan keamanan tiap komponen

| Komponen | Memberikan | Tidak memberikan |
|---|---|---|
| ECDH | Rahasia bersama | Identitas pengirim |
| HKDF | Kunci AES yang terikat konteks | Kerahasiaan sendiri |
| AES-GCM | Kerahasiaan, integritas ciphertext dan header | Identitas pengirim |
| ECDSA | Autentikasi pengirim dan integritas | Kerahasiaan isi |
| Timestamp | Kesegaran pesan | Perlindungan dari jam sistem palsu |
| ReplayGuard | Penolakan paket berulang | Perlindungan terhadap penyerang yang mengubah paket menjadi unik |

**ECDH sendiri** tidak membuktikan bahwa lawan yang memberi kunci publik adalah
orang yang benar. Oleh karena itu, sistem ini memakai ECDSA dan kunci pengirim
yang dianggap dipercaya.

---

# Bagian C — ECDSA dan E-voting

## C1. Peran ECDSA pada pemilih

Setiap pemilih terdaftar memiliki kunci publik ECDSA.

Surat suara berisi:

- `election_id`
- `voter_id`
- ciphertext setiap kandidat
- bukti ZK setiap slot
- bukti jumlah tepat satu
- tanda tangan pemilih

`Election.cast()` memverifikasi:

1. Pemilu sesuai.
2. Pemilih terdaftar.
3. Pemilih belum memilih.
4. Tanda tangan surat suara valid.
5. Jumlah slot sesuai kandidat.
6. Setiap slot berisi 0 atau 1.
7. Jumlah semua slot sama dengan satu.

Surat suara diterima hanya jika seluruh pemeriksaan berhasil.

## C2. ECC ElGamal aditif

Kunci publik pemilu $Q=xG$.

Untuk suara $m$ dan bilangan acak $k$, ciphertext adalah:

$$
\operatorname{Enc}(m)
=(kG,\ mG+kQ)
=(A,B)
$$

Hasil dekripsi:

$$
B-xA
=mG+kQ-x(kG)
=mG+kxG-xkG
=mG
$$

Karena total hasil pemilu kecil, $mG$ dapat dicari melalui pencarian berurutan
di `small_dlog()`.

Untuk setiap `m` dari 0 sampai maksimum, kode membuat `R=mG` dan mencari
titik yang sama dengan hasil dekripsi.

## C3. Sifat homomorfik

Jika dua ciphertext dijumlahkan:

$$
(k_1G,\ m_1G+k_1Q)
+
(k_2G,\ m_2G+k_2Q)
$$

maka hasilnya:

$$
((k_1+k_2)G,\ (m_1+m_2)G+(k_1+k_2)Q)
$$

Ini setara dengan:

$$
\operatorname{Enc}(m_1+m_2)
$$

Karena itu, ciphertext semua pemilih dapat dijumlahkan **tanpa mendekripsi
pilihan individu**.

Pada satu-kandidat:

```text
jumlah ciphertext = ciphertext untuk total suara
```

Pada tiga kandidat:

```text
ciphertext Ani dijumlahkan
ciphertext Budi dijumlahkan
ciphertext Citra dijumlahkan
```

Kemudian setiap agregat didekripsi hanya untuk memperoleh totalnya.

## C4. Satu-hot encoding

Pemilih memilih satu kandidat dengan mengirimkan vektor 0/1.

Contoh:

```text
Ani   = [1,0,0]
Budi  = [0,1,0]
Citra = [0,0,1]
```

Setiap slot dienkripsi secara terpisah.

Vektor yang salah seperti:

```text
[0,5,0]
[1,1,0]
[0,0,0]
[-1,1,1]
```

harus ditolak meskipun ciphertextnya dapat dibentuk.

## C5. Bukti 0/1

Untuk setiap ciphertext $(A,B)$, pemilih membuktikan bahwa isinya 0 atau 1,
tanpa membocorkan mana yang dipilih.

Rumus yang digunakan adalah bukti disjungtif:

- Cabang 0 memiliki bentuk $m=0$.
- Cabang 1 memiliki bentuk $m=1$.
- Salah satu cabang dibuat sungguhan.
- Cabang lainnya disimulasikan.

Dalam verifier:

```text
c0 + c1 mod n == challenge
```

Challenge dibuat dengan Fiat-Shamir:

$$
c=\operatorname{SHA256}(\text{context}\,\|\,\text{points})\bmod n
$$

Konteksnya mengikat bukti pada:

```text
election_id | voter_id | nomor_slot
```

Karena bukti terikat pada `voter_id`, menyalin ciphertext beserta bukti milik
pemilih lain tidak cukup untuk lolos pemeriksaan.

## C6. Bukti jumlah tepat satu

Setelah semua slot dijumlahkan, hasilnya harus mengenkripsi angka 1:

$$
\operatorname{Enc}(m_1)+\cdots+\operatorname{Enc}(m_r)
=\operatorname{Enc}(1)
$$

Program memakai **Chaum-Pedersen proof**.

Untuk $P_1,G$ dan $P_2,Q$, bukti membuktikan bahwa suatu nilai $x$ memenuhi:

$$
H_1=xP_1
$$

$$
H_2=xP_2
$$

tanpa membocorkan $x$.

Pada bukti jumlah:

- $P_1=G$
- $H_1=A_{\text{total}}$
- $P_2=Q$
- $H_2=B_{\text{total}}-G$
- Rahasia $x=K_{\text{total}}$

Kesamaan logaritma membuktikan bahwa jumlah nilai slot adalah satu.

## C7. Fiat-Shamir

Pada bukti interaktif, verifier memberi challenge acak.

Proyek mengubahnya menjadi bukti non-interaktif dengan **Fiat-Shamir**:

```text
challenge = Hash(context || semua titik commitment) modulo n
```

Karena itu pemilih tidak perlu berkomunikasi langsung dengan verifier untuk
setiap challenge.

## C8. Kunci terbagi ke tiga trustee

Setiap trustee memiliki:

$$
x_i \qquad Q_i=x_iG
$$

Kunci pemilu gabungan adalah:

$$
Q=Q_1+Q_2+Q_3
=(x_1+x_2+x_3)G
=xG
$$

Tidak ada variabel $x$ tunggal yang disimpan pada satu objek atau satu orang.

Saat tally:

$$
D_i=x_iA
$$

Hasil agregat diuraikan menjadi:

$$
B-(D_1+D_2+D_3)
=B-xA
=mG
$$

## C9. Bukti trustee dan anti-rogue-key

Setiap trustee membuktikan bahwa ia mengetahui $x_i$ untuk
$Q_i=x_iG$. Bukti ini adalah bukti Schnorr/Chaum-Pedersen:

```text
P1 = G
H1 = Q_i
P2 = G
H2 = Q_i
```

Bukti ini dicek oleh `Election.__init__()`.

Tanpa bukti kepemilikan, trustee dapat memilih:

$$
Q_3=x'G-Q_1-Q_2
$$

sehingga kunci gabungan tampak:

$$
Q_1+Q_2+Q_3=x'G
$$

yang dapat membuka semua suara. Bukti kepemilikan menghambat pola *rogue-key*
tersebut.

## C10. Proses tally

Fungsi `Election.aggregate()` menjumlahkan ciphertext per kandidat.

Fungsi `tally()`:

1. Mengambil ciphertext agregat satu kandidat.
2. Meminta dekripsi parsial dari ketiga trustee.
3. Setiap trustee menghitung $D_i=x_iA$.
4. Setiap trustee menyertakan bukti Chaum-Pedersen bahwa $D_i$ benar.
5. Program menghitung $M=B-D_1-D_2-D_3$.
6. `small_dlog()` mencari hasil angka $m$ dari $mG$.

Hanya agregat kandidat yang didekripsi. Surat suara individu tidak didekripsi
satu per satu.

## C11. Verifikasi publik hasil

Fungsi `Election.verify_tally()`:

1. Memeriksa bahwa setiap kandidat memiliki dekripsi parsial.
2. Memeriksa bukti setiap trustee.
3. Menggabungkan bukti dekripsi parsial.
4. Membandingkan hasil gabungan dengan `count × G`.

Jika panitia mengubah hasil dari `[2,3,1]` menjadi `[3,2,1]`, salah satu
perhitungan tidak cocok dan hasil verifikasi menjadi `False`.

---

# Bagian D — Konfigurasi dan urutan demo

## D1. Persiapan awal

Buka PowerShell, lalu masuk ke folder proyek (ganti dengan lokasi di laptopmu):

```powershell
cd "C:\lokasi\folder\proyek"
```

Buat dan aktifkan lingkungan Python:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Jika execution policy aktif:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

## D2. Pengujian otomatis

Jalankan:

```powershell
python -m pytest -v
```

Proyek memiliki 47 pengujian:

- 6 pengujian ECC matematika.
- 22 pengujian messenger.
- 19 pengujian e-voting.

Urutan angka uji dapat berubah pada versi atau framework test, tetapi total
fungsi uji proyek yang tercatat saat dokumen ini disusun adalah 47.

Untuk ringkas:

```powershell
python -m pytest -q
```

## D3. Demo messenger

Demo utama, yang dipakai di video, adalah GUI:

```powershell
python gui_demo.py
```

Urutan klik dan narasinya ada di [03_SKRIP_VIDEO.md](03_SKRIP_VIDEO.md).

Versi terminal tersedia sebagai cadangan. Demo otomatis:

```powershell
python demo.py
```

Demo per bagian saat merekam:

```powershell
python demo.py --pause
```

Tekan Enter untuk pindah section.

Bagian yang ditampilkan:

1. Kurva mainan dan ECDH mainan.
2. Pembangkitan kunci P-256.
3. Enkripsi Alice ke Bob.
4. Verifikasi dan dekripsi Bob.
5. Enkripsi file biner.
6. Serangan ciphertext, nama file, kunci salah, pemalsuan, replay, kedaluwarsa,
   dan invalid-curve point.

Poin yang harus ditunjukkan saat presentasi:

- Kata `True` pada perbandingan ECDH/library.
- `[OK]` pada tanda tangan valid.
- `[DITOLAK]` pada serangan.
- Baris plaintext atau identitas file yang kembali sama.

## D4. Demo e-voting

Demo otomatis:

```powershell
python demo_evoting.py
```

Demo per bagian saat merekam:

```powershell
python demo_evoting.py --pause
```

Bagian yang ditampilkan:

1. Tiga trustee membentuk kunci gabungan.
2. Enkripsi suara dan bukti ZK.
3. Double vote, pemilih tidak terdaftar, nilai 5, dua kandidat, dan copy ballot.
4. Homomorphic tally.
5. Verifikasi publik hasil.

Urutan contoh suara dalam `demo_evoting.py` menghasilkan:

```text
Ani   = 2
Budi  = 3
Citra = 1
```

## D5. Demo CLI

Buat pesan uji:

```powershell
Set-Content -Encoding ASCII rahasia.txt "Rapat dipindah ke jam 15.00. Kode akses: 7319"
```

Buat kunci Alice:

```powershell
python -m eccsecure.cli keygen --name alice
```

Buat kunci Bob:

```powershell
python -m eccsecure.cli keygen --name bob
```

Folder hasil:

```text
keys/alice.key
keys/alice.pub
keys/bob.key
keys/bob.pub
```

Enkripsi:

```powershell
python -m eccsecure.cli encrypt --sender keys/alice.key --recipient keys/bob.pub --in rahasia.txt --out paket.json
```

Dekripsi:

```powershell
python -m eccsecure.cli decrypt --key keys/bob.key --sender keys/alice.pub --in paket.json --out-dir inbox
```

Periksa:

```powershell
Get-Content inbox\rahasia.txt
```

Uji replay:

```powershell
python -m eccsecure.cli decrypt --key keys/bob.key --sender keys/alice.pub --in paket.json
```

Diharapkan:

```text
[DITOLAK] ReplayDetected
```

Jika ingin reset demo:

```powershell
Remove-Item .\seen_ids.json -ErrorAction SilentlyContinue
Remove-Item .\paket.json -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force .\inbox -ErrorAction SilentlyContinue
```

## D6. Benchmark

Jalankan:

```powershell
python benchmark.py
```

Benchmark membandingkan ECC P-256, P-384, RSA-2048, dan RSA-3072.

Hasil mesin dapat berbeda karena hardware dan OpenSSL. Jangan menyebut angka
benchmark sebagai hasil konstan. Gunakan angka tersebut sebagai hasil pengukuran
di mesin yang dipakai saat demo.

---

# Bagian E — Glosarium lengkap

| Istilah | Penjelasan |
|---|---|
| ECC | Elliptic Curve Cryptography; kriptografi berbasis struktur grup kurva eliptik |
| P-256 | Kurva eliptik standar secp256r1 dengan parameter 256 bit |
| Finite field | Himpunan bilangan terbatas dengan operasi modulo |
| Generator $G$ | Titik tetap yang membangkitkan subgrup |
| Titik tak hingga $\mathcal O$ | Elemen identitas penjumlahan titik |
| Invers titik $-P$ | Titik yang menjumlahkan dengan $P$ menjadi $\mathcal O$ |
| ECDLP | Masalah mencari kunci privat $d$ dari $Q=dG$ |
| Double-and-add | Algoritma efisien untuk menghitung $kP$ |
| CSPRNG | Generator angka acak kriptografis |
| Kunci privat $d$ | Rahasia yang hanya diketahui pemilik |
| Kunci publik $Q$ | $Q=dG$, dapat dibagikan |
| Kunci efemeral | Kunci sementara unik untuk satu proses atau pesan |
| ECDH | Pertukaran kunci menggunakan struktur ECC |
| Shared secret | Rahasia bersama yang dihitung kedua pihak |
| HKDF | Fungsi derivasi kunci berbasis HMAC dan SHA-256 |
| Salt | Input acak pada HKDF untuk variasi ekstraksi |
| Info | Konteks yang mengikat kunci HKDF |
| AES | Advanced Encryption Standard |
| AES-GCM | AES dengan mode authenticated encryption |
| AEAD | Encryption plus authentication dalam satu operasi |
| AAD | Data yang diautentikasi tetapi tidak dienkripsi |
| Nonce | Nilai sekali pakai untuk GCM |
| Authentication tag | Bukti bahwa ciphertext dan header tidak diubah |
| Ciphertext | Data terenkripsi |
| Plaintext | Data asli sebelum dienkripsi |
| ECDSA | Digital signature dengan ECC |
| Signature | Nilai $(r,s)$ yang membuktikan keabsahan tanda tangan |
| DER | Format encoding deretan tanda tangan dan sertifikat |
| Replay attack | Mengirim ulang paket yang sah untuk mengulang tindakan |
| ReplayGuard | Penyimpan `msg_id` yang sudah pernah diterima |
| Timestamp | Waktu pembuatan paket |
| Invalid-curve attack | Serangan lewat titik yang tidak ada pada kurva |
| Forward secrecy | Perlindungan pesan lama saat kunci jangka panjang bocor |
| ElGamal | Sistem enkripsi berbasis logaritma diskret |
| ECC ElGamal aditif | ElGamal pada titik kurva untuk pesan yang dipetakan ke $mG$ |
| Homomorphic encryption | Operasi pada ciphertext yang sesuai dengan operasi pada plaintext |
| Probabilistic encryption | Ciphertext berbeda meskipun plaintext sama, bergantung nonce $k$ |
| One-hot encoding | Vektor 0/1 dengan satu posisi bernilai 1 |
| Zero-knowledge proof | Bukti kebenaran tanpa membocorkan rahasia |
| Disjunctive proof | Bukti bahwa salah satu dari beberapa pernyataan benar |
| Chaum-Pedersen | Bukti kesamaan dua discrete logarithm |
| Schnorr proof | Bukti pengetahuan kunci privat |
| Fiat-Shamir | Mengubah challenge interaktif menjadi challenge dari hash |
| Trustee | Pihak yang memegang sebagian kunci pemilu |
| Threshold key | Kunci yang dibagi sehingga diperlukan beberapa pihak |
| Rogue-key attack | Serangan membuat kunci gabungan yang membatalkan kunci orang lain |
| Tally | Penghitungan hasil |
| Partial decryption | Dekripsi parsial agregat oleh satu trustee |
| Bulletin board | Papan publik yang menyimpan surat suara dan bukti |
| Cramer-Damgard-Schoenmakers | Bentuk bukti disjungtif yang digunakan untuk bukti 0/1 |

---

# Bagian F — Penjelasan algoritma lengkap per fungsi

## F1. `eccsecure/ecc_math.py`

### `is_on_curve()`

Memeriksa apakah sebuah titik memenuhi:

$$
y^2=x^3+ax+b\pmod p
$$

Jika koordinat bukan titik pada kurva, titik ditolak.

### `point_neg()`

Menghasilkan invers titik:

```text
(x,y) -> (x,-y mod p)
```

### `point_add()`

Melakukan:

- Titik tak hingga sebagai elemen identitas.
- Titik $P$ dan $-P$ menjadi $\mathcal O$.
- $P=Q$ memakai formula tangent/doubling.
- $P\ne Q$ memakai formula secant/penjumlahan.

Fungsi ini mengimplementasikan grup kurva secara edukatif.

### `scalar_mult()`

Menggunakan double-and-add. Ini bukan implementasi constant-time untuk produksi.

Implementasi aktual memperlambat atau mempercepat jalur berdasarkan bit, sehingga
tidak cocok untuk rahasia produksi jika dieksekusi pada lingkungan yang rentan
timing side-channel. Untuk produksi, penggunaan library atau primitive constant-time
tetap diperlukan.

### `brute_force_dlog()`

Mencoba semua kelipatan $kG$ pada kurva kecil dan membandingkannya dengan $Q$.

Pada P-256 tidak praktis.

## F2. `eccsecure/crypto_core.py`

### `generate_keypair()`

Membuat kunci privat P-256 dan kunci publik $dG$.

### `pub_bytes()` dan `pub_from_bytes()`

- `pub_bytes()` mengubah titik menjadi SEC1 `04‖X‖Y`.
- `pub_from_bytes()` mem-parsing dan memvalidasi bahwa titik berada pada kurva.

### `fingerprint()`

Membuat SHA-256 dari titik publik lalu mengambil delapan byte pertama dalam
representasi hex dengan pemisah titik dua.

### `save_private_key()` dan `save_public_key()`

Menulis kunci PEM:

- Privat: PKCS#8.
- Privat opsional: BestAvailableEncryption.
- Publik: SubjectPublicKeyInfo.

### `ReplayGuard`

Menyimpan `msg_id` di set.

`check()` menolak ID yang sudah pernah dilihat.

`mark()` menambah ID dan menyimpan ke file jika path diberikan.

### `encrypt()`

Urutan:

1. Bangkitkan kunci efemeral.
2. Ambil titik efemeral publik.
3. Bangkitkan `msg_id`.
4. Hitung ECDH.
5. Turunkan kunci AES melalui HKDF.
6. Buat header.
7. Bangkitkan nonce.
8. Enkripsi plaintext dengan AES-GCM.
9. Tandatangani JSON tanpa signature.

### `_canonical()`

Mengubah objek Python menjadi JSON dengan urutan key terurut dan pemisah tanpa
spasi. Ini mengurangi risiko hasil encoding yang berbeda.

### `_header_bytes()`

Menghasilkan kanonik JSON dari semua field header. Field ini dipakai sebagai AAD.

### `_signed_bytes()`

Menghasilkan kanonik JSON seluruh envelope kecuali `signature`.

### `decrypt()`

Melakukan pemeriksaan urut dan mengembalikan objek `Received`:

```text
plaintext
filename
sender_fingerprint
msg_id
timestamp
```

## F3. `eccsecure/evoting.py`

### `elgamal_encrypt()`

Membuat ciphertext $(kG,mG+kQ)$ dan mengembalikan $k$ untuk pembuktian.

### `prove_01()`

Membuat bukti bahwa $m$ bernilai 0 atau 1.

### `verify_01()`

Memverifikasi kedua cabang dan memastikan jumlah challenge sama dengan
challenge yang dihitung ulang.

### `cp_prove()`

Membuat bukti Chaum-Pedersen untuk suatu logaritma yang sama.

Rumus dasar:

$$
T_1=wP_1
$$

$$
T_2=wP_2
$$

$$
c=\operatorname{Hash}(context,P_1,H_1,P_2,H_2,T_1,T_2)
$$

$$
s=w+c x
$$

Verifier membentuk ulang $T_1$ dan $T_2$ dari $s,c$ dan titik publik.

### `cp_verify()`

Menerima:

```text
(c,s)
```

lalu menghitung:

$$
T_1=sP_1-cH_1
$$

$$
T_2=sP_2-cH_2
$$

Jika bukti jujur:

$$
sP_1-cH_1
=(w+cx)P_1-cxP_1
=wP_1
$$

Kemudian challenge dihitung ulang.

### `Trustee.public_info()`

Menghasilkan:

```text
name
Q_i
proof kepemilikan Q_i
```

### `Trustee.partial_decrypt()`

Menghasilkan $D_i=x_iA$ dan bukti bahwa $D_i$ benar.

### `Election.cast()`

Memvalidasi dan menyimpan surat suara. Setelah disimpan, suara dapat dijumlahkan
oleh `aggregate()`.

### `Election.aggregate()`

Menjumlahkan semua ciphertext dalam satu kandidat.

### `tally()`

Meminta dekripsi parsial semua trustee untuk setiap ciphertext agregat.

### `Election.verify_tally()`

Memverifikasi bukti parsial serta membandingkan hasil gabungan dengan
angka kandidat yang diumumkan.

---

# Bagian G — Pertanyaan yang mungkin muncul

## G1. Mengapa ECC lebih kecil dari RSA?

Masalah ECDLP diperkirakan lebih sulit daripada struktur integer RSA untuk
ukuran kunci setara. Akibatnya P-256 dapat diperkirakan setara dengan
RSA-3072 pada keamanan 128 bit.

Pernyataan ini bukan berarti ECC memberikan keamanan lebih baik untuk semua
skenario. Keduanya sangat bergantung pada implementasi, parameter, dan
pengelolaan kunci.

## G2. Apakah ECC mengenkripsi pesan?

Pada messenger ini:

- ECC digunakan untuk ECDH dan ECDSA.
- AES digunakan untuk mengenkripsi pesan.

Pada e-voting:

- ECC ElGamal mengenkripsi satu atau nol pada level titik.

## G3. Apa bedanya ECDH dan ECC ElGamal?

ECDH menghasilkan rahasia bersama yang menjadi kunci AES.

ECC ElGamal mengenkripsi nilai sampai pada titik grup. Versi proyek ini bersifat
aditif sehingga ciphertext dapat dijumlahkan.

## G4. Apakah e-voting benar-benar tidak membuka suara individu?

Pembuktian dan agregasi menghitung hasil tanpa mendekripsi surat suara satu per
satu pada proses normal. Namun setiap surat suara tetap dapat dikaitkan dengan
identitas pemilih secara infrastruktur. Kode ini belum menyediakan:

- Mix-net.
- Anonymous credential.
- Network-level anonymity.
- Perlindungan pemilih dari coercion.

## G5. Apakah e-voting dapat menjual atau membuktikan pilihan?

Proyek saat ini tidak menjamin **receipt-free / coercion resistance**. Pemilih dapat
menyimpan surat suara atau bukti internal dalam kondisi tertentu dan menunjukkan
pilihannya kepada pihak lain.

## G6. Mengapa butuh tiga trustee?

Untuk mencegah satu trustee membuka semua hasil atau satu pihak menjadi pemegang
kunci tunggal.

Dalam kode ini, tally memanggil ketiga trustee. Dengan hanya dua share,
program dapat menghitung nilai yang tidak lengkap dan `small_dlog()` akan gagal
jika hasilnya bukan titik yang dapat dikenali.

## G7. Apa yang terjadi jika trustee salah?

Bukti Chaum-Pedersen akan gagal saat `Election.verify_tally()` memverifikasi
dekripsi parsial, sehingga hasil tidak dapat dianggap sah.

## G8. Apa kelemahan ECDSA jika nonce berulang?

Jika nonce ECDSA `k` digunakan ulang untuk dua pesan berbeda, kunci privat
ECDSA dapat dihitung. Implementasi menggunakan library `cryptography` yang
memanfaatkan mekanisme kriptografis yang aman untuk nonce. Modul edukatif
tidak mengelola nonce ECDSA manual.

## G9. Apakah kunci publik dapat disalahgunakan?

Kunci publik tidak perlu rahasia. Tetapi penerima harus yakin bahwa kunci publik
benar-benar milik lawannya melalui fingerprint atau kanal tepercaya. Tanpa
autentikasi kunci, serangan man-in-the-middle masih mungkin.

## G10. Apa batasan terbesar proyek?

- Aritmetika ECC di `ecc_math.py` bukan constant-time dan bukan untuk produksi.
- Tidak ada PKI atau sertifikat.
- Tidak ada mekanisme distribusi kunci publik tepercaya yang otomatis.
- Messenger belum memberikan full forward secrecy.
- E-voting belum anti-coercion.
- Identitas pemilih yang ikut memilih terlihat lewat `voter_id`, tetapi pilihannya tidak.
- Sistem rentan terhadap komputer kuantum karena semua skema ECC berbasis
  logaritma diskret dapat direduksi oleh Shor algorithm.

---

# Bagian H — Ringkasan lisan

Bagian ini untuk latihan menjelaskan proyek dan menjawab pertanyaan. Skrip video yang
dipakai ada di [03_SKRIP_VIDEO.md](03_SKRIP_VIDEO.md).

## Pembuka

> "Final project kami menggabungkan ECDH, ECDSA, dan ECC ElGamal. Modul pertama
> adalah secure messenger untuk pesan dan file. Modul kedua adalah e-voting yang
> menjaga kerahasiaan suara dan memungkinkan verifikasi publik."

## Penjelasan ECC

> "ECC bekerja pada titik-titik kurva eliptik dalam finite field. Dari kunci
> privat d, kunci publik dihitung sebagai dG. Mengalikan titik cepat, tetapi
> mencari d dari dG merupakan ECDLP yang sulit."

## Penjelasan messenger

> "Untuk setiap pesan, Alice membuat kunci efemeral. ECDH menghasilkan rahasia
> bersama dengan Bob. HKDF mengubah rahasia itu menjadi kunci AES. AES-GCM
> mengenkripsi data dan memverifikasi integritas. ECDSA menandatangani paket
> agar penerima yakin pesan benar berasal dari Alice."

## Penjelasan e-voting

> "Setiap kandidat memiliki satu slot cipher. Pemilih mengenkripsi satu pada
> kandidat pilihannya dan nol pada kandidat lain. Bukti ZK memastikan semua slot
> bernilai nol atau satu dan jumlahnya tepat satu. Semua ciphertext dijumlahkan
> secara homomorfik, lalu tiga trustee memberikan dekripsi parsial hanya untuk
> ciphertext agregat."

## Penutup

> "Kesimpulannya, ECC memberi kunci yang relatif kecil dengan keamanan setara RSA,
> sedangkan sifat grupnya memungkinkan aplikasi ECDH, tanda tangan, dan
> ElGamal aditif. Implementasi ini adalah prototipe edukatif yang diuji terhadap
> beberapa serangan, tetapi belum menjadi sistem pemilu produksi."

---

# Bagian I — Checklist sebelum demo

- [ ] Virtual environment aktif.
- [ ] Dependensi terpasang.
- [ ] `python -m pytest -q` lulus.
- [ ] `gui_demo.py` sudah dicoba sampai langkah terakhir.
- [ ] `demo.py --pause` dan `demo_evoting.py --pause` sudah dicoba.
- [ ] `benchmark.py` sudah dicoba.
- [ ] Terminal terlihat jelas dan font cukup besar.
- [ ] Sudah menghapus `seen_ids.json`, `paket.json`, dan folder `inbox` jika ingin ulang dari bersih.
- [ ] Sudah memahami perbedaan ECDH, ECDSA, dan ECC ElGamal.
- [ ] Sudah bisa menjelaskan bahwa ECC dan AES memiliki peran berbeda.
- [ ] Sudah bisa menjelaskan homomorfik sebagai penjumlahan pada ciphertext.
- [ ] Sudah menyebutkan batasan prototype.
