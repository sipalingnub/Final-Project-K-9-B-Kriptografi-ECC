# Skrip Video Demo: Secure Messenger dengan ECC

**Target durasi 4:40**, batas dari tugas 5:00. Seluruh demo memakai `gui_demo.py`, ditambah satu segmen terminal.

Cara membaca skrip ini:

- **KLIK**: yang dilakukan operator.
- **TUNGGU**: tanda di layar bahwa langkah sudah selesai. Jangan lanjut sebelum tanda ini muncul.
- **TUNJUK**: bagian layar yang diarahkan dengan kursor selama narasi.
- **UCAPKAN**: narasi pembicara.

---

## 1. Pembagian tugas

Operator tidak berbicara di segmen yang sama, supaya bisa fokus mengklik. Nama boleh ditukar.

| Segmen | Waktu | Pembicara | Operator |
|---|---|---|---|
| A. Pembuka | 0:00–0:20 | Khairul | Jofanka |
| B. Tab 1, Dasar ECC | 0:20–1:30 | Khairul | Jofanka |
| C. Tab 2, Kirim pesan | 1:30–2:35 | Khosyi | Khairul |
| D. Tab 3, Serangan | 2:35–3:40 | Jofanka | Khosyi |
| E. Terminal, pengujian | 3:40–4:05 | Khosyi | Khairul |
| F. Keterbatasan dan penutup | 4:05–4:40 | Jofanka | Khosyi |

## 2. Persiapan sebelum merekam

1. Siapkan **satu slide pembuka**: judul proyek, nama dan NRP ketiga anggota, kelas, dan nama dosen.
2. **Sekali saja**, pasang kebutuhan proyek. Tanpa ini, pengujian di segmen E gagal dengan pesan `No module named pytest`.
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```
   Di PowerShell: `python -m venv .venv`, lalu `.venv\Scripts\Activate.ps1`, lalu `pip install -r requirements.txt`.
3. Buka **Terminal 1** di folder proyek, aktifkan `.venv`, lalu jalankan GUI. Jendela demo terbuka sendiri.
   ```bash
   source .venv/bin/activate
   python gui_demo.py
   ```
   Terminal ini **jangan ditutup** selama merekam, cukup dikecilkan.
4. Buka **Terminal 2** di folder yang sama untuk segmen E, dan aktifkan `.venv` juga. Perbesar hurufnya, lalu jalankan dua perintah ini sekali sebagai pemanasan:
   ```bash
   python -m pytest -q
   python benchmark.py
   ```
   Setelah itu bersihkan layar dengan `clear` (di PowerShell: `cls`).
5. Klik jendela demo, lalu tekan `F11` untuk layar penuh.
6. Pastikan posisi awalnya benar: tab **1. Dasar ECC** aktif, tulisan **Selesai 0 dari 4** di bawah, dan tombol kanan bawah bertuliskan **Kalikan titik G**. Kalau belum, klik **Ulangi tab ini** di ketiga tab, lalu kembali ke tab 1.
7. Matikan notifikasi komputer dan ponsel.

## 3. Contekan operator

Semua langkah GUI dijalankan dengan **tombol putih besar di kanan bawah** (di panel merah muda), atau tombol `→` di keyboard. Pilih salah satu saja. Tulisan pada tombol itu adalah langkah yang **akan** dijalankan.

Total ada **16 kali tekan**:

| Ke- | Tab | Tulisan di tombol kanan bawah | Lama animasi |
|---|---|---|---|
| 1 | 1. Dasar ECC | Kalikan titik G | 4 detik |
| 2 | 1. Dasar ECC | Buat rahasia bersama | langsung |
| 3 | 1. Dasar ECC | Coba bobol rahasia Alice | 1 detik |
| 4 | 1. Dasar ECC | Beralih ke kurva sungguhan | langsung |
| 5 | pindah tab | Lanjut: Kirim pesan | langsung |
| 6 | 2. Kirim pesan | Buat kunci Alice dan Bob | langsung |
| 7 | 2. Kirim pesan | Alice mengunci pesan | 3 detik |
| 8 | 2. Kirim pesan | Bob membuka paket | 1 detik |
| 9 | pindah tab | Lanjut: Serangan | langsung |
| 10 | 3. Serangan | Eve membuka paket | 1 detik |
| 11 | 3. Serangan | Eve menyamar jadi Alice | 1 detik |
| 12 | 3. Serangan | Eve mengubah isi paket | 1 detik |
| 13 | 3. Serangan | Eve menahan paket | 1 detik |
| 14 | 3. Serangan | Eve mengirim ulang paket | 1 detik |
| 15 | 3. Serangan | Eve mengganti kunci E | 1 detik |
| 16 | 3. Serangan | Eve mengubah isi lagi | 1 detik |

Setelah tekan ke-16, **jangan klik lagi**. Tombolnya berubah menjadi "Ulangi demo dari awal", dan mengkliknya menghapus semua hasil.

---

## 4. Skrip lengkap

### A. Pembuka (0:00–0:20) · Slide pembuka

**UCAPKAN (Khairul):**
> "Halo, kami Muhammad Khairul Yahya, Muhammad Khosyi Syehab, dan Jofanka Al-Kautsar Pangestu Abady. Final project kami adalah secure messenger: aplikasi untuk mengirim pesan dan file rahasia lewat jaringan yang tidak aman. Intinya adalah Elliptic Curve Cryptography, atau ECC."

**KLIK:** di kalimat terakhir, pindah dari slide ke jendela demo (`Alt+Tab`).

---

### B. Tab "1. Dasar ECC" (0:20–1:30)

#### B1. Tekan ke-1: "Kalikan titik G" (0:20–0:40)

**KLIK:** tombol kanan bawah **Kalikan titik G**, tepat saat Khairul mulai berbicara.

**UCAPKAN (Khairul):**
> "Semua berawal dari satu operasi: perkalian titik. Titik G dijumlahkan berulang kali pada kurva eliptik, dan semua hitungannya modulo bilangan prima. Ini kurva latihan modulo 17, supaya bisa dihitung manual. Lihat, hasilnya melompat-lompat tanpa pola yang jelas."

**TUNJUK:** titik yang bergerak di papan kiri.
**TUNGGU:** papan menampilkan **19G = O, titik tak hingga** dan tulisan bawah menjadi **Selesai 1 dari 4**.

#### B2. Tekan ke-2: "Buat rahasia bersama" (0:40–1:00)

**KLIK:** tombol **Buat rahasia bersama**.
**TUNGGU:** titik **A**, **B**, dan **S** muncul di papan, dan ada centang hijau **Hasilnya sama**.

**UCAPKAN (Khairul):**
> "Inilah ECDH. Alice punya rahasia 3, Bob punya rahasia 9. Yang dikirim hanya titik A dan B. Alice menghitung a kali B, Bob menghitung b kali A, dan keduanya mendapat titik yang sama, yaitu 13 koma 7. Titik ini menjadi rahasia bersama, tanpa pernah dikirim."

**TUNJUK, berurutan:** kolom **Dirahasiakan**, lalu **Dikirim terbuka**, lalu **Dihitung sendiri**.

#### B3. Tekan ke-3: "Coba bobol rahasia Alice" (1:00–1:15)

**KLIK:** tombol **Coba bobol rahasia Alice**.
**TUNGGU:** tulisan **Ketemu a = 3 setelah 3 percobaan** di bagian ECDLP.

**UCAPKAN (Khairul):**
> "Penyerang yang melihat A harus mencari a. Ini disebut ECDLP. Di kurva kecil cukup tiga percobaan, tetapi di kurva P-256 yang kami pakai butuh sekitar 2 pangkat 128 operasi. Itulah dasar keamanannya."

**TUNJUK:** baris hasil di bawah judul **Membobol rahasia Alice, ECDLP**.

#### B4. Tekan ke-4: "Beralih ke kurva sungguhan" (1:15–1:30)

**KLIK:** tombol **Beralih ke kurva sungguhan**.
**TUNGGU:** centang hijau **Identik** di samping **Kurva sungguhan, P-256**.

**UCAPKAN (Khairul):**
> "Kami juga menulis sendiri perkalian titik ini. Pada P-256, hasil kode kami identik dengan OpenSSL. Jadi library-nya bukan kotak hitam bagi kami."

**TUNJUK:** baris **Kode kami** dan **OpenSSL** yang isinya sama.

---

### C. Tab "2. Kirim pesan" (1:30–2:35)

#### C1. Tekan ke-5 dan ke-6: pindah tab, lalu "Buat kunci Alice dan Bob" (1:30–1:45)

**KLIK:** tombol **Lanjut: Kirim pesan**. Setelah tab berganti, tunggu 2 detik, lalu klik **Buat kunci Alice dan Bob**.
**TUNGGU:** sidik kunci publik Alice dan Bob terisi, menggantikan tulisan "belum dibuat".

**UCAPKAN (Khosyi):**
> "Sekarang penerapannya. Alice ingin mengirim pesan ini ke Bob. Pertama, keduanya membuat pasangan kunci P-256. Kunci privat disimpan sendiri, kunci publik boleh dibagikan."

**TUNJUK:** pesan di kotak **Alice menulis**, lalu sidik kunci di atas kotak Alice dan Bob.

#### C2. Tekan ke-7: "Alice mengunci pesan" (1:45–2:15)

**KLIK:** tombol **Alice mengunci pesan**. Isi kotak tengah muncul bertahap selama 3 detik.
**TUNGGU:** keempat isi kotak **Yang terlihat di jaringan** terisi dan tombol kanan bawah menjadi **Bob membuka paket**.

**UCAPKAN (Khosyi):**
> "Saat Alice mengunci pesan, terjadi tiga hal. Pertama, ECDH: Alice membuat kunci sekali pakai E, lalu dari rahasia bersamanya dengan Bob diturunkan kunci AES lewat HKDF. Kedua, AES-256-GCM mengunci isi pesan. Ketiga, ECDSA: Alice menandatangani seluruh paket dengan kunci privatnya. Jadi ECC dipakai untuk menyepakati kunci dan tanda tangan, sedangkan isi pesannya dikunci AES. Penyadap hanya melihat angka acak ini."

**TUNJUK, mengikuti narasi:** **Kunci sekali pakai E**, lalu **Pesan terkunci**, lalu **Tanda tangan Alice**, dan terakhir kembali ke angka acak di **Pesan terkunci**.

> **Penting:** klik C3 paling lambat 5 menit setelah C2, karena paket memang kedaluwarsa setelah 5 menit.

#### C3. Tekan ke-8: "Bob membuka paket" (2:15–2:35)

**KLIK:** tombol **Bob membuka paket**.
**TUNGGU:** jalur **Pemeriksaan Bob** penuh sampai centang hijau, dan pesan muncul di kotak **Bob membaca** dengan tulisan **Asli dari Alice**.

**UCAPKAN (Khosyi):**
> "Bob tidak langsung membuka paket. Ada enam pemeriksaan: apakah untuk Bob, asli dari Alice, masih baru, belum pernah diterima, kuncinya sah, dan isinya utuh. Semuanya lolos, jadi pesan terbuka dan sama persis dengan yang dikirim Alice."

**TUNJUK:** gerakkan kursor dari kiri ke kanan di atas enam pemeriksaan, lalu ke pesan di kotak Bob.

---

### D. Tab "3. Serangan" (2:35–3:40)

#### D1. Tekan ke-9: pindah tab (2:35–2:43)

**KLIK:** tombol **Lanjut: Serangan**.
**TUNGGU:** tujuh baris serangan muncul dengan jalur yang masih kosong.

**UCAPKAN (Jofanka):**
> "Sekarang kita uji. Eve adalah penyerang di jaringan. Kolom di atas adalah enam pemeriksaan Bob tadi."

**TUNJUK:** judul enam kolom, dari kiri ke kanan.

#### D2. Tekan ke-10 sampai ke-14: lima serangan utama (2:43–3:20)

Satu klik untuk satu kalimat. **Klik dulu, baru kalimatnya diucapkan.** Sebelum klik berikutnya, tunggu tanda silang merah muncul di baris itu.

| Tekan | KLIK | Silang berhenti di | UCAPKAN (Jofanka) |
|---|---|---|---|
| 10 | **Eve membuka paket** | Untuk Bob? | "Eve membuka paket dengan kuncinya sendiri: ditolak, karena paket dikunci untuk Bob." |
| 11 | **Eve menyamar jadi Alice** | Asli dari Alice? | "Eve menyamar menjadi Alice: tanda tangannya tidak cocok dengan kunci publik Alice." |
| 12 | **Eve mengubah isi paket** | Asli dari Alice? | "Isi paket diubah satu bit saja: tanda tangan Alice langsung tidak berlaku." |
| 13 | **Eve menahan paket** | Masih baru? | "Paket ditahan satu jam: ditolak, karena hanya berlaku lima menit." |
| 14 | **Eve mengirim ulang paket** | Belum pernah? | "Paket sah dikirim ulang, atau replay attack: ditolak, karena nomor pesannya sudah tercatat." |

#### D3. Tekan ke-15 dan ke-16: lapisan kedua (3:20–3:40)

**KLIK:** **Eve mengganti kunci E**, tunggu silang di kolom **Kunci E sah?**. Lalu klik **Eve mengubah isi lagi**, tunggu silang di kolom **Isi utuh?**.

**UCAPKAN (Jofanka):**
> "Bagaimana kalau tanda tangannya berhasil ditembus? Titik palsu tetap ditolak karena tidak ada di kurva. Isi yang diubah tetap ketahuan oleh tag AES-GCM. Jadi pertahanannya berlapis."

**TUNJUK:** pola tangga dari silang paling atas sampai paling bawah.
**JANGAN KLIK LAGI** di jendela demo setelah ini.

---

### E. Terminal 2 (3:40–4:05)

**KLIK:** keluar dari layar penuh dengan `F11`, pindah ke **Terminal 2** (`Alt+Tab`), lalu jalankan:

```bash
python -m pytest -q
python benchmark.py
```

Pengujian berjalan sekitar 17 detik. **Saat menyunting, potong atau percepat bagian menunggu ini.**
**TUNGGU:** tulisan **47 passed**, lalu **Tabel 2** dari benchmark.

**UCAPKAN (Khosyi):**
> "Semua skenario tadi juga kami uji otomatis. Ada 47 pengujian di proyek kami, dan semuanya lulus. Dibandingkan RSA pada tingkat keamanan yang sama, ECC cukup memakai kunci 256 bit, sedangkan RSA 3072 bit. Ukuran kunci publiknya 91 berbanding 422 byte, dan pembuatan kuncinya ribuan kali lebih cepat."

**TUNJUK:** **47 passed**, lalu baris **ECC P-256** dan **RSA-3072** di Tabel 2.

---

### F. Keterbatasan dan penutup (4:05–4:40)

**KLIK:** kembali ke jendela demo (`Alt+Tab`) yang masih menampilkan tab **3. Serangan**. Di kalimat terakhir, pindah ke slide pembuka.

**UCAPKAN (Jofanka):**
> "Sistem ini tetap punya keterbatasan. Kalau kunci privat Bob bocor, pesan lamanya bisa dibuka. Kunci publik juga harus ditukar lewat jalur tepercaya, kalau tidak, penyerang bisa menyamar sejak awal. Selain itu, ECC tidak tahan terhadap komputer kuantum yang cukup besar.
> Kesimpulannya, dengan ECDH dan ECDSA pada satu kurva, pesan menjadi rahasia, pengirimnya terbukti, dan perubahan sekecil apa pun terdeteksi. Terima kasih."

**Kalimat tambahan (opsional, sekitar 7 detik)**, diucapkan sebelum "Terima kasih" bila laporan yang dikumpulkan masih memuat e-voting:
> "Laporan kami juga memuat modul kedua, e-voting dengan ECC ElGamal pada kurva yang sama."

---

## 5. Kalau ada masalah saat merekam

| Masalah | Yang dilakukan operator |
|---|---|
| Tombol `→` tidak bereaksi | Kursor masih di kotak pesan atau slider. Klik area kosong, lalu tekan lagi. |
| Tombol bertuliskan "Sebentar…" | Animasi masih berjalan. Tunggu, jangan klik berulang. |
| Muncul pesan "Paket sudah lebih dari 5 menit" | Klik **Alice mengunci pesan** lagi, lalu **Bob membuka paket**. |
| Muncul pesan "Program gui_demo.py tidak merespons" | Terminal 1 tertutup. Aktifkan `.venv`, jalankan lagi `python gui_demo.py`, lalu pakai jendela yang baru. |
| Salah klik di satu tab | Klik **Ulangi tab ini**. Hasil di tab lain tidak ikut terhapus. |
| Salah bicara | Diam 2 detik, ulangi kalimatnya, lalu potong saat menyunting. Tidak perlu mengulang dari awal. |
| Jendela demo tidak terbuka | Buka `http://localhost:8765` di browser, atau alamat yang tercetak di Terminal 1. |

## 6. Tips merekam

- **Rekam per segmen** (A sampai F), lalu gabungkan. Lebih mudah daripada satu kali rekam penuh.
- Latihan sekali dengan stopwatch. Kalau lewat dari 4:55, potong dulu kalimat terakhir B1, lalu kalimat terakhir B4.
- Gerakkan kursor perlahan dan berhenti di bagian yang sedang dibahas.
- Angka acak seperti ciphertext dan sidik kunci berbeda setiap kali dijalankan. Itu normal. Yang selalu sama: titik A (10, 6), B (7, 6), S (13, 7), dan posisi berhenti setiap serangan.
- Cara membaca istilah: ECDH "i-si-di-eich", ECDSA "i-si-di-es-ei", AES-GCM "ei-i-es ji-si-em", P-256 "pe dua lima enam".
- Sebelum dikumpulkan, cek durasi akhir di bawah 5:00, suara terdengar jelas, dan tulisan terbaca di layar ponsel.
