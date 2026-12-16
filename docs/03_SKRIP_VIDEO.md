# Bagian 4 — Skrip Narasi & Time-Breakdown Video Demo (maks. 5:00)

**Target durasi: 4:50** (10 detik cadangan). Kecepatan bicara ±140 kata/menit; narasi di bawah sudah disesuaikan dengan durasi tiap segmen.

## Persiapan sebelum merekam

1. Terminal: font ≥ 16 pt, tema gelap, lebar ±110 kolom, folder `FP` aktif, `.venv` sudah aktif.
2. Siapkan 4 slide: (S1) judul + anggota kelompok, (S2) konsep ECC + kurva mainan, (S3) diagram alur messenger (`docs/01_KONSEP_ECC.md` §1.9), (S4) rumus e-voting: Enc(m) = (kG, mG+kQ), sifat homomorfik, ZK proof, 3 trustee (§1.11).
3. Jalankan sekali `python benchmark.py` dan `python -m pytest -q` sebelum merekam (pemanasan), lalu `cls`.
4. Rekam dengan `python demo.py --pause` dan `python demo_evoting.py --pause` supaya tiap bagian baru muncul setelah Anda menekan Enter.
5. `pytest` butuh ±10–20 detik. Saat menyunting video, percepat bagian ini (2–3×) atau potong.

## Time-breakdown

| Waktu | Durasi | Segmen | Visual di layar |
|---|---|---|---|
| 0:00–0:12 | 12 s | Pembuka | Slide S1 |
| 0:12–0:52 | 40 s | Konsep ECC | Slide S2 → `demo.py` bagian 1 |
| 0:52–1:15 | 23 s | Skema messenger | Slide S3 |
| 1:15–1:50 | 35 s | Demo messenger (normal) | `demo.py` bagian 2–5 |
| 1:50–2:25 | 35 s | Demo messenger (serangan) | `demo.py` bagian 6 |
| 2:25–3:40 | 75 s | E-voting ECC ElGamal | Slide S4 → `demo_evoting.py` bagian 1–5 |
| 3:40–4:05 | 25 s | Pengujian & ECC vs RSA | `pytest -q` (dipercepat) → `benchmark.py` |
| 4:05–4:35 | 30 s | Analisis keamanan & keterbatasan | Slide ringkas / laporan §4.4–4.5 |
| 4:35–4:50 | 15 s | Penutup | Slide S1 |

---

## Narasi per segmen

### [0:00–0:12] Pembuka (Slide S1)
> "Halo, kami [nama] dan [nama]. Final project kami menerapkan Elliptic Curve Cryptography pada dua sistem: pengiriman pesan dan file terenkripsi, dan e-voting yang bisa diverifikasi."

### [0:12–0:52] Konsep ECC (Slide S2, lalu terminal `python demo.py --pause` bagian 1)
> "ECC bekerja di atas finite field F-p: semua operasi dilakukan modulo bilangan prima. Titik-titik pada kurva y kuadrat sama dengan x kubik plus ax plus b, ditambah titik tak hingga, membentuk grup. Penjumlahan titik memakai gradien lambda, doubling memakai garis singgung, dan k kali P dihitung dengan double-and-add.
> *(Enter)* Di kurva mainan modulo 17, 2G adalah (6,3), dan ECDH dari kedua sisi menghasilkan titik yang sama. Di kurva sekecil ini, mencari a dari A cukup 19 langkah. Di P-256 butuh sekitar 2 pangkat 128 operasi. Itulah ECDLP."

### [0:52–1:15] Skema messenger (Slide S3)
> "Untuk setiap pesan, Alice membuat kunci efemeral dan melakukan ECDH dengan kunci publik Bob. HKDF mengubah hasilnya menjadi kunci AES-256, AES-GCM mengenkripsi isi, dan ECDSA menandatangani paketnya. Jadi ECC dipakai untuk kesepakatan kunci dan tanda tangan, sedangkan datanya dienkripsi oleh AES."

### [1:15–1:50] Demo messenger: normal (Enter → bagian 2–5)
> "Kunci publik adalah d kali G. Double-and-add yang kami tulis sendiri menghasilkan kunci yang **identik** dengan library, lihat: True. Rahasia ECDH dari library dan dari hitungan kami juga sama. Ciphertext 61 byte, yaitu 45 byte pesan ditambah 16 byte tag GCM; tanda tangannya 71 byte. Bob memverifikasi lalu mendekripsi, dan file PDF 100 KB kembali identik byte per byte."

### [1:50–2:25] Demo messenger: serangan (Enter → bagian 6)
> "Ciphertext diubah satu bit: ditolak. Nama file diganti virus.exe: ditolak, karena header ikut ditandatangani. Eve memakai kunci privatnya sendiri: ditolak. Eve memalsukan pesan atas nama Alice: tanda tangannya tidak cocok. Paket lama dikirim ulang: terdeteksi sebagai replay. Titik di luar kurva juga ditolak."

### [2:25–3:40] E-voting ECC ElGamal (Slide S4 ±25 s, lalu `python demo_evoting.py --pause`)
> *(Slide S4)* "Sistem kedua adalah e-voting dengan ECC ElGamal. Suara 0 atau 1 dienkripsi menjadi kG dan mG plus kQ. Penjumlahan titik bersifat homomorfik: menjumlahkan ciphertext sama dengan mengenkripsi jumlah suaranya. Karena itu yang didekripsi hanya total, bukan surat suara individu. Kunci privatnya dibagi ke tiga trustee."
> *(Enter, bagian 1)* "Tiga trustee mempublikasikan kunci beserta bukti Schnorr. Bukti ini mencegah trustee curang memilih kunci yang membatalkan kunci trustee lain.
> *(Enter, bagian 2)* Setiap surat suara terlihat acak, sehingga Enc(0) dan Enc(1) tidak bisa dibedakan.
> *(Enter, bagian 3)* Sekarang kecurangan. Memilih dua kali: ditolak. Pemilih tidak terdaftar: ditolak. Memberi nilai 5: zero-knowledge proof 0-atau-1 gagal. Memilih dua kandidat: bukti jumlah sama dengan satu gagal. Menyalin surat suara orang lain juga gagal, karena buktinya terikat pada identitas pemilih.
> *(Enter, bagian 4–5)* Ciphertext dijumlahkan, lalu tiap trustee mendekripsi parsial hanya totalnya. Hasilnya 2, 3, 1, sama dengan pilihan asli. Siapa pun bisa memverifikasi hasil ini: True. Kalau panitia mengubah angkanya: False."

### [3:40–4:05] Pengujian & ECC vs RSA
> *(`python -m pytest -q`, dipercepat)* "Ada 43 uji otomatis, mencakup hukum grup, kecocokan dengan OpenSSL, dan semua skenario serangan pada kedua sistem. Semuanya lulus.
> *(`python benchmark.py`)* Untuk keamanan 128 bit, ECC cukup 256 bit sedangkan RSA butuh 3072. Kunci publiknya 91 berbanding 422 byte, dan pembangkitan kuncinya ribuan kali lebih cepat."

### [4:05–4:35] Analisis keamanan & keterbatasan
> "Messenger kami memberi kerahasiaan, integritas, autentikasi, dan anti-replay; e-voting kami memberi kerahasiaan suara, validitas, dan hasil yang bisa diverifikasi publik. Tapi kami tidak mengklaim keamanan absolut. Pada messenger, bocornya kunci Bob membuka pesan lama. Pada e-voting, pemilih masih bisa membuktikan pilihannya ke pihak lain, sehingga belum tahan jual-beli suara. Jika satu trustee kehilangan kuncinya, tally gagal. Dan ECC rentan terhadap komputer kuantum."

### [4:35–4:50] Penutup
> "Kesimpulannya, ECC tidak hanya memberi kunci kecil dengan keamanan setara RSA, tetapi struktur grupnya juga memungkinkan komputasi atas data terenkripsi, seperti pada e-voting ini. Terima kasih."

---

## Tips agar ≤ 5 menit

* Latih sekali dengan stopwatch. Jika lewat 4:55, potong dulu kalimat bagian 2 e-voting, lalu kalimat terakhir segmen messenger normal.
* Jangan membaca seluruh output; tunjuk baris `True`, `[OK]`, `[DITOLAK]`, dan grafik `###` dengan kursor atau zoom.
* Rekam per segmen lalu gabungkan (OBS/Clipchamp). Segmen e-voting bisa direkam terpisah.
* Nilai hex akan berbeda di setiap run karena kuncinya acak, dan itu normal. Angka 61 B, 65 B, 71 B (kadang 70 atau 72 B) serta hasil voting [2, 3, 1] selalu tetap.
