"""
GUI demo secure messenger untuk video, di jendela sendiri. Seluruh kriptografi dihitung oleh paket eccsecure di Python.
  python gui_demo.py                -> buka jendela demo (butuh Edge atau Chrome)
  python gui_demo.py --tab          -> buka sebagai tab browser biasa
  python gui_demo.py --no-browser   -> hanya cetak alamatnya
  python gui_demo.py --port 9000    -> ganti port

Server hanya mendengarkan di 127.0.0.1 (tidak bisa diakses dari perangkat lain). Ini alat peraga:
semua kunci dibuat baru di memori dan hilang saat program dihentikan.
"""
import argparse
import base64
import copy
import hashlib
import json
import os
import platform
import shutil
import subprocess
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from eccsecure import crypto_core as cc
from eccsecure.ecc_math import P256, TOY, all_points, scalar_mult

GUI = Path(__file__).resolve().parent / "gui"
FILES = {  # hanya berkas ini yang dilayani
    "/": ("index.html", "text/html; charset=utf-8"),
    "/fonts/atkinson-next.woff2": ("fonts/atkinson-next.woff2", "font/woff2"),
    "/fonts/atkinson-mono.woff2": ("fonts/atkinson-mono.woff2", "font/woff2"),
}
MAX_BODY = 8 * 1024 * 1024
MAX_FILE = 5 * 1024 * 1024

# Urutan pemeriksaan di crypto_core.decrypt; jenis error menentukan di tahap mana paket berhenti:
# 0 penerima, 1 tanda tangan, 2 waktu, 3 replay, 4 titik kurva, 5 tag GCM
STOP_AT = {"WrongRecipient": 0, "SignatureInvalid": 1, "MessageExpired": 2, "ReplayDetected": 3, "DecryptionFailed": 5}

class UserError(Exception):
    """Permintaan tidak bisa diproses; pesannya ditampilkan apa adanya ke pengguna."""


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def unb64(s: str) -> bytes:
    return base64.b64decode(s)


def short(h: str, head: int = 16, tail: int = 8) -> str:
    return h if len(h) <= head + tail + 3 else f"{h[:head]}…{h[-tail:]}"


# ---------------------------------------------------------------- 1. konsep ECC
def concept(_):
    return {
        "p": TOY.p, "n": TOY.n, "points": all_points(TOY),
        "multiples": [scalar_mult(k, TOY.G, TOY) for k in range(1, TOY.n + 1)],  # 19G = O -> null
    }


def concept_ecdh(x):
    a, b = x.get("a"), x.get("b")
    if not all(type(v) is int and 1 <= v < TOY.n for v in (a, b)):
        raise UserError("a dan b harus bilangan 1 sampai 18.")
    A, B = scalar_mult(a, TOY.G, TOY), scalar_mult(b, TOY.G, TOY)
    return {"A": A, "B": B, "aB": scalar_mult(a, B, TOY), "bA": scalar_mult(b, A, TOY)}


def concept_p256(_):
    key = cc.generate_keypair()
    d = key.private_numbers().private_value
    lib = key.public_key().public_numbers()
    mine = scalar_mult(d, P256.G, P256)
    return {"d": short(f"{d:064x}"), "lib": short(f"{lib.x:064x}"), "mine": short(f"{mine[0]:064x}"),
            "same": mine == (lib.x, lib.y)}


# ---------------------------------------------------------------- 2. messenger
class Messenger:
    def __init__(self):
        self.alice = self.bob = self.env = None
        self.digest = None
        self.guard = cc.ReplayGuard()

    def keygen(self, _):
        self.__init__()
        self.alice, self.bob = cc.generate_keypair(), cc.generate_keypair()
        return {"alice": cc.fingerprint(self.alice.public_key()), "bob": cc.fingerprint(self.bob.public_key())}

    def encrypt(self, a):
        if not self.alice:
            raise UserError("Buat kunci Alice dan Bob dulu.")
        if a.get("file") is not None:
            data, name = unb64(a["file"]), Path(str(a.get("name") or "file.bin")).name
            if len(data) > MAX_FILE:
                raise UserError("Ukuran file maksimal 5 MB.")
        else:
            data, name = str(a.get("text", "")).encode(), None
        if not data:
            raise UserError("Pesan masih kosong.")
        self.env = cc.encrypt(data, self.alice, self.bob.public_key(), name)
        self.digest = hashlib.sha256(data).hexdigest()
        ct = unb64(self.env["ciphertext"])
        sig = unb64(self.env["signature"])
        return {
            "plain_len": len(data), "ct_len": len(ct), "ciphertext": ct[:96].hex() + ("…" if len(ct) > 96 else ""),
            "E": short(unb64(self.env["eph_pub"]).hex()), "signature": short(sig.hex()),
            "msg_id": short(self.env["msg_id"]), "timestamp": self.env["timestamp"],
        }

    def decrypt(self, _):
        if not self.env:
            raise UserError("Belum ada paket untuk dibuka.")
        out = run_decrypt(self.env, self.bob, self.alice.public_key(), self.guard)
        if out["rejected"]:
            return out
        r = out.pop("received")
        out.update(
            filename=r.filename, size=len(r.plaintext),
            identical=hashlib.sha256(r.plaintext).hexdigest() == self.digest,
            text=None if r.filename else r.plaintext.decode(errors="replace"),
        )
        return out


def run_decrypt(env, recipient, sender_pub, guard, now=None) -> dict:
    """Jalankan decrypt asli dan laporkan tahap tempat paket ditolak."""
    try:
        r = cc.decrypt(copy.deepcopy(env), recipient, sender_pub, guard, now)
    except cc.SecurityError as e:
        name = type(e).__name__
        return {"rejected": True, "error": name, "detail": str(e), "stop": STOP_AT.get(name, 0)}
    return {"rejected": False, "received": r}


# ---------------------------------------------------------------- 3. serangan
class Attacks:
    """Tiap serangan memakai kunci dan paket baru, jadi tab ini bisa didemokan tanpa urutan tertentu."""

    def run(self, a):
        kind = a.get("kind")
        fn = getattr(self, f"_{kind}", None) if kind in ATTACK_KINDS else None
        if fn is None:
            raise UserError("Serangan tidak dikenal.")
        self.alice, self.bob, self.eve = (cc.generate_keypair() for _ in range(3))
        out = fn()
        out.pop("received", None)
        return out

    def _send(self, msg=b"Kode akses: 7319", sender=None, **kw):
        return cc.encrypt(msg, sender or self.alice, self.bob.public_key(), "laporan.pdf", **kw)

    def _open(self, env, key=None, guard=None):
        return run_decrypt(env, key or self.bob, self.alice.public_key(), guard or cc.ReplayGuard())

    @staticmethod
    def _flip(env):
        raw = bytearray(unb64(env["ciphertext"]))
        raw[0] ^= 1
        env["ciphertext"] = b64(bytes(raw))
        return env

    def _tamper(self):
        return self._open(self._flip(self._send()))

    def _wrong_key(self):
        return self._open(self._send(), key=self.eve)

    def _forge(self):
        env = self._send(b"Transfer 10 juta ke rekening Eve", sender=self.eve)
        env["sender_pub"] = b64(cc.pub_bytes(self.alice.public_key()))  # Eve mengaku sebagai Alice
        return self._open(env)

    def _replay(self):
        env, guard = self._send(), cc.ReplayGuard()
        first = self._open(env, guard=guard)
        if first["rejected"]:
            return first
        return self._open(env, guard=guard)

    def _expired(self):
        return self._open(self._send(now=int(time.time()) - 3600))

    def _resign(self, env):
        """Andaikan tanda tangan berhasil ditembus: paket yang diubah ditandatangani lagi dengan kunci Alice."""
        env["signature"] = b64(self.alice.sign(cc._signed_bytes(env), ec.ECDSA(hashes.SHA256())))
        return env

    def _curve(self):
        env = self._resign({**self._send(), "eph_pub": b64(b"\x04" + (1).to_bytes(32, "big") * 2)})
        try:
            return self._open(env)
        except ValueError:  # dari validasi titik di pub_from_bytes
            return {"rejected": True, "error": "ValueError", "detail": "Titik (1, 1) tidak ada di kurva P-256", "stop": 4}

    def _gcm(self):
        return self._open(self._resign(self._flip(self._send())))


ATTACK_KINDS = {"tamper", "wrong_key", "forge", "replay", "expired", "curve", "gcm"}


# ---------------------------------------------------------------- server lokal
def build_routes():
    m, a = Messenger(), Attacks()
    return {
        "concept": concept, "concept/ecdh": concept_ecdh, "concept/p256": concept_p256,
        "msg/keygen": m.keygen, "msg/encrypt": m.encrypt, "msg/decrypt": m.decrypt,
        "attack": a.run,
    }


ROUTES = build_routes()
LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def _reply(self, code, body: bytes, ctype):
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        except ConnectionError:
            pass  # halaman ditutup atau dimuat ulang sebelum jawaban selesai

    def _json(self, code, obj):
        self._reply(code, json.dumps(obj).encode(), "application/json")

    def _local(self) -> bool:
        """Tolak Host asing agar situs lain tidak bisa memakai server ini lewat DNS rebinding."""
        if (self.headers.get("Host") or "").rsplit(":", 1)[0] in ("127.0.0.1", "localhost"):
            return True
        self._json(403, {"error": "Hanya untuk akses lokal."})
        return False

    def do_GET(self):
        if not self._local():
            return
        if self.path in FILES:
            name, ctype = FILES[self.path]
            self._reply(200, (GUI / name).read_bytes(), ctype)
        else:
            self._reply(404, b"", "text/plain")

    def do_POST(self):
        if not self._local():
            return
        fn = ROUTES.get(self.path.removeprefix("/api/"))
        size = int(self.headers.get("Content-Length") or 0)
        if fn is None or size > MAX_BODY or self.headers.get("Content-Type") != "application/json":
            self.close_connection = True
            return self._json(400, {"error": "Permintaan tidak valid."})
        try:
            args = json.loads(self.rfile.read(size) or b"{}")
            with LOCK:
                out = fn(args)
        except UserError as e:
            return self._json(400, {"error": str(e)})
        except Exception as e:  # tampilkan ke GUI, jangan diam-diam gagal saat demo
            self.log_error("%r", e)
            return self._json(500, {"error": f"{type(e).__name__}: {e}"})
        self._json(200, out)

    def log_request(self, *_):
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = os.name != "nt"  # di Windows opsi ini membolehkan dua program berbagi port


def find_app_browser():
    """Cari Edge/Chrome, karena keduanya bisa membuka halaman sebagai jendela aplikasi (--app)."""
    wsl = "microsoft" in platform.release().lower()
    if os.name == "nt" or wsl:
        roots = ["/mnt/c/Program Files (x86)", "/mnt/c/Program Files"] if wsl else [
            os.environ.get(v, "") for v in ("ProgramFiles(x86)", "ProgramFiles", "LocalAppData")]
        paths = [Path(r) / sub for sub in ("Microsoft/Edge/Application/msedge.exe", "Google/Chrome/Application/chrome.exe")
                 for r in roots if r]
    elif platform.system() == "Darwin":
        paths = [Path(f"/Applications/{n}.app/Contents/MacOS/{n}") for n in ("Google Chrome", "Microsoft Edge")]
    else:
        paths = [Path(p) for n in ("google-chrome", "chromium", "chromium-browser", "microsoft-edge") if (p := shutil.which(n))]
    return next((p for p in paths if p.exists()), None)


def open_window(url, as_tab=False):
    """Buka jendela aplikasi; bila Edge/Chrome tidak ada, pakai tab browser bawaan."""
    app = None if as_tab else find_app_browser()
    if app:
        try:
            subprocess.Popen([str(app), f"--app={url}", "--window-size=1440,860"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
        except OSError:
            pass
    if "microsoft" in platform.release().lower():  # WSL: pakai browser Windows
        try:
            subprocess.Popen(["cmd.exe", "/c", "start", "", url], cwd="/mnt/c",
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
        except OSError:
            pass
    webbrowser.open(url)


def main():
    ap = argparse.ArgumentParser(description="GUI demo secure messenger ECC")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--tab", action="store_true", help="buka sebagai tab browser, bukan jendela sendiri")
    ap.add_argument("--no-browser", action="store_true", help="hanya cetak alamatnya")
    a = ap.parse_args()
    try:
        server = Server(("127.0.0.1", a.port), Handler)
    except OSError:
        server = Server(("127.0.0.1", 0), Handler)  # port terpakai -> cari port kosong
    url = f"http://localhost:{server.server_port}"
    print(f"GUI demo berjalan di {url}\nTekan Ctrl+C untuk berhenti.", flush=True)
    if not a.no_browser:
        open_window(url, a.tab)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nSelesai.")


if __name__ == "__main__":
    main()
