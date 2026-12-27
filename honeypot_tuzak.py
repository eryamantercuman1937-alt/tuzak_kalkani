import os
import time
import threading
from datetime import datetime
from urllib.parse import parse_qs
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

PROJE_DIZINI = os.path.dirname(os.path.abspath(__file__))
RAPORLAR_DIZINI = os.path.join(PROJE_DIZINI, "raporlar")
os.makedirs(RAPORLAR_DIZINI, exist_ok=True)
LOG_DOSYASI = os.path.join(RAPORLAR_DIZINI, "honeypot_log.txt")

SAHTE_ADMIN_HTML = """<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="UTF-8">
<title>Yönetici Giriş Paneli - Sistem Yönetimi</title>
<style>
  body { background:#0f172a; color:#e2e8f0; font-family:Segoe UI,sans-serif; display:flex; justify-content:center; align-items:center; height:100vh; margin:0; }
  .box { background:#1e293b; padding:32px; border-radius:10px; width:340px; box-shadow:0 0 25px rgba(0,0,0,0.6); }
  h2 { margin:0 0 8px; color:#38bdf8; font-size:20px; }
  p { margin:0 0 18px; color:#94a3b8; font-size:12px; }
  input { width:100%; padding:10px; margin-bottom:12px; border-radius:6px; border:1px solid #334155; background:#0f172a; color:#fff; box-sizing:border-box; }
  button { width:100%; padding:10px; border:none; border-radius:6px; background:#0284c7; color:#fff; font-weight:bold; cursor:pointer; }
  .links { margin-top:14px; font-size:11px; text-align:center; }
  .links a { color:#64748b; text-decoration:none; }
</style>
</head>
<body>
  <div class="box">
    <h2>🔒 Kurumsal Admin Paneli</h2>
    <p>Yetkili personel girişi. Tüm işlemler kayıt altındadır.</p>
    <form method="POST" action="/login">
      <input type="text" name="username" placeholder="Kullanıcı Adı" required>
      <input type="password" name="password" placeholder="Şifre" required>
      <button type="submit">Giriş Yap</button>
    </form>
    <div class="links">
      <a href="/musteri_sifreler.xlsx">📄 Yedek: musteri_sifreler.xlsx</a>
    </div>
  </div>
</body>
</html>"""


class HoneypotSunucu:
    def __init__(self, port: int = 8080, tarpit_saniye: float = 2.5, log_callback=None):
        self.port = port
        self.tarpit_saniye = tarpit_saniye
        self.log_callback = log_callback
        self.server = None
        self.thread = None
        self.calisiyor = False
        self.oyalanan_sayisi = 0

    def _log(self, mesaj: str):
        zaman = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        satir = f"[{zaman}] {mesaj}"
        # Kalıcı dosyaya yaz
        try:
            with open(LOG_DOSYASI, "a", encoding="utf-8") as f:
                f.write(satir + "\n")
        except OSError:
            pass
        if self.log_callback:
            self.log_callback(satir)

    def baslat(self):
        if self.calisiyor:
            return
        dis_sinif = self

        class TuzakHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def _tarpit_uygula(self, ip: str, yol: str):
                dis_sinif.oyalanan_sayisi += 1
                dis_sinif._log(f"TARPİT: {ip} -> {yol} ({dis_sinif.tarpit_saniye}s kilitlendi)")
                time.sleep(dis_sinif.tarpit_saniye)

            def do_GET(self):
                ip = self.client_address[0]
                if "musteri_sifreler.xlsx" in self.path:
                    dis_sinif._log(f"🚨 HONEYTOKEN: {ip} 'musteri_sifreler.xlsx' dosyasını istedi!")
                    self._tarpit_uygula(ip, self.path)
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(b"SAHTE_VERI_TUZAK_KAYIT_EDILDI")
                    return

                dis_sinif._log(f"SALDIRGAN IP: {ip} (Sahte panele girdi: {self.path})")
                self._tarpit_uygula(ip, self.path)
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(SAHTE_ADMIN_HTML.encode("utf-8"))

            def do_POST(self):
                ip = self.client_address[0]
                uzunluk = int(self.headers.get("Content-Length", 0))
                govde = self.rfile.read(uzunluk).decode("utf-8", errors="ignore")
                veri = parse_qs(govde)
                kadi = veri.get("username", [""])[0]
                sifre = veri.get("password", [""])[0]

                dis_sinif._log(f"DENENEN: {ip} -> {kadi} / {sifre} (Kilitlendi)")
                self._tarpit_uygula(ip, "/login")

                yanit = SAHTE_ADMIN_HTML.replace(
                    "</form>",
                    "</form><p style='color:#f87171;margin-top:10px;font-size:12px;'>Hatalı giriş. Lütfen tekrar deneyin...</p>"
                )
                self.send_response(401)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(yanit.encode("utf-8"))

        self.server = ThreadingHTTPServer(("127.0.0.1", self.port), TuzakHandler)
        self.calisiyor = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self._log(f"HONEYPOT AKTİF: http://127.0.0.1:{self.port}/admin")

    def durdur(self):
        if not self.calisiyor or not self.server:
            return
        self.calisiyor = False
        self.server.shutdown()
        self.server.server_close()
        self._log("HONEYPOT DURDURULDU.")
