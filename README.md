# ECC Secure Messenger — Final Project Kriptografi

## Kelompok
- Muhammad Khairul Yahya - 5027241092
- Muhammad Khosyi Syehab - 5027241089
- Jofanka Al-Kautsar Pangestu Abady - 5027241107

Pengiriman pesan & file terenkripsi dan bertanda tangan berbasis **Elliptic Curve Cryptography (NIST P-256)**:
**ECDH efemeral → HKDF-SHA256 → AES-256-GCM**, ditandatangani **ECDSA-P256-SHA256**, dengan proteksi **replay** dan **kedaluwarsa**.

## Struktur Folder

```
├── eccsecure/
│   ├── __init__.py
│   ├── ecc_math.py      # Aritmetika kurva EDUKATIF: P+Q, 2P, kP (double-and-add), ECDLP brute force
│   ├── crypto_core.py   # Inti sistem: key mgmt, encrypt/decrypt, ReplayGuard, tipe error keamanan
│   └── cli.py           # CLI: keygen / encrypt / decrypt
├── tests/
│   ├── test_ecc_math.py     # 6 uji: hukum grup, ECDH & ECDLP mainan, kecocokan dengan OpenSSL
│   └── test_crypto_core.py  # 22 uji: normal, tampering, kunci salah, pemalsuan, replay, kedaluwarsa
├── gui_demo.py          # GUI demo messenger di jendela sendiri (python gui_demo.py)
├── gui/index.html       # Tampilan GUI; kriptografinya dihitung eccsecure di Python
├── demo.py              # Demo messenger versi terminal
├── benchmark.py         # ECC vs RSA: ukuran kunci/tanda tangan & waktu
├── docs/
│   ├── 02_LAPORAN.md        # Laporan lengkap (sumber)
│   ├── 02_LAPORAN.pdf       # Laporan (PDF)
│   └── gambar/              # Gambar untuk laporan
├── requirements.txt
└── pytest.ini
```

## Setup (Windows / Linux / macOS, Python ≥ 3.10)

```bash
python -m venv .venv
# Windows PowerShell:  .venv\Scripts\Activate.ps1
# Linux/macOS:         source .venv/bin/activate
pip install -r requirements.txt
```

## Menjalankan

```bash
python -m pytest -v          # 28 uji otomatis
python gui_demo.py           # GUI demo: dasar ECC, kirim pesan, serangan
python demo.py               # demo messenger di terminal (tambahkan --pause untuk berhenti di tiap bagian)
python benchmark.py          # perbandingan ECC vs RSA
```

### GUI demo

`python gui_demo.py` membuka demo di jendela sendiri lewat Edge atau Chrome. Kalau keduanya tidak ada, demo terbuka di browser bawaan. Tambahkan `--tab` untuk memakai tab biasa. Tidak perlu internet atau dependensi tambahan.

- Tekan tombol putih besar di kanan bawah atau tombol `→` untuk menjalankan langkah berikutnya. Satu tombol ini cukup untuk seluruh demo. Di tab Serangan, tiap serangan juga bisa diklik langsung.
- Tekan `1`–`3` untuk pindah tab. **Ulangi tab ini** mengulang satu tab dari awal.
- Hentikan dengan `Ctrl+C` di terminal. Semua kunci hanya ada di memori.

### Pemakaian CLI (skenario nyata Alice → Bob)

```bash
python -m eccsecure.cli keygen --name alice            # tambah --protect untuk mengenkripsi kunci privat dengan password
python -m eccsecure.cli keygen --name bob
python -m eccsecure.cli encrypt --sender keys/alice.key --recipient keys/bob.pub --in rahasia.pdf --out paket.json
python -m eccsecure.cli decrypt --key keys/bob.key --sender keys/alice.pub --in paket.json --out-dir inbox
python -m eccsecure.cli decrypt --key keys/bob.key --sender keys/alice.pub --in paket.json   # ulang -> [DITOLAK] ReplayDetected
```

> `keys/`, `inbox/`, `seen_ids.json` berisi data rahasia/lokal — jangan di-commit (sudah ada di `.gitignore`).
