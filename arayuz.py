import os
import json
import subprocess
import threading
import urllib.parse
import webbrowser
from datetime import datetime
import tkinter as tk
from tkinter import filedialog, scrolledtext, messagebox, simpledialog

try:
    from PIL import Image, ImageTk
    PILLOW_VAR = True
except ImportError:
    PILLOW_VAR = False

from link_analiz import link_analiz_et
from qr_cozucu import qr_koddan_link_coz
from honeypot_tuzak import HoneypotSunucu
from istihbarat import (
    geoip_asn_sorgula,
    ssl_sertifika_kontrol,
    whois_yas_kontrol,
    urlhaus_kontrol,
    virustotal_kontrol,
    domain_al,
)
from ml_analiz import MLPhishingDedektor

PROJE_DIZINI = os.path.dirname(os.path.abspath(__file__))
RAPORLAR_DIZINI = os.path.join(PROJE_DIZINI, "raporlar")
README_YOLU = os.path.join(PROJE_DIZINI, "README.md")
HP_LOG_YOLU = os.path.join(RAPORLAR_DIZINI, "honeypot_log.txt")
os.makedirs(RAPORLAR_DIZINI, exist_ok=True)

# --- KAPAN v5.0 KOYU SİBER RENK PALETİ ---
BG_ANA = "#0A0C10"        # Mat gece siyahı
BG_KART = "#11151C"       # Koyu çelik kart zemini
BG_IC = "#0D1016"         # İç metin kutusu zemini
BG_BAR = "#0E1218"        # Üst/Alt çubuk
ACCENT_CYAN = "#00F0FF"   # Elektrik neon mavisi
ACCENT_RED = "#FF2A3C"    # Kırmızı neon
ACCENT_GREEN = "#00E676"  # Güvenli yeşil
ACCENT_YELLOW = "#FFB300" # Uyarı sarısı
TEXT_ANA = "#F1F5F9"
TEXT_ALT = "#8B9BB4"

ml_dedektor = MLPhishingDedektor()
son_analiz = {}
aktif_gorsel = None
logo_gorsel = None
honeypot_obj = None
vt_api_anahtari = ""


def logo_yukle():
    global logo_gorsel
    if not PILLOW_VAR:
        return None
    for ad in ("kapan_logo.png", "kapan_logo.jpg", "kapan_logo.jpeg"):
        yol = os.path.join(PROJE_DIZINI, ad)
        if os.path.exists(yol):
            try:
                img = Image.open(yol)
                img.thumbnail((60, 60), Image.Resampling.LANCZOS)
                logo_gorsel = ImageTk.PhotoImage(img)
                return logo_gorsel
            except Exception:
                pass
    return None


def sag_tik_ve_kisayol_ekle(widget, salt_okunur=False):
    menu = tk.Menu(
        widget, tearoff=0, bg="#11151C", fg="#F1F5F9",
        activebackground="#00F0FF", activeforeground="#0A0C10"
    )

    def kopyala(event=None):
        try:
            secili = widget.selection_get()
            pencere.clipboard_clear()
            pencere.clipboard_append(secili)
        except tk.TclError:
            pass
        return "break"

    def yapistir(event=None):
        if salt_okunur:
            return "break"
        try:
            metin = pencere.clipboard_get()
            try:
                widget.delete(tk.SEL_FIRST, tk.SEL_LAST)
            except tk.TclError:
                pass
            widget.insert(tk.INSERT, metin)
        except tk.TclError:
            pass
        return "break"

    def tumunu_sec(event=None):
        if isinstance(widget, tk.Entry):
            widget.select_range(0, tk.END)
            widget.icursor(tk.END)
        else:
            widget.tag_add("sel", "1.0", tk.END)
        return "break"

    menu.add_command(label="📋 Kopyala (Ctrl+C)", command=kopyala)
    if not salt_okunur:
        menu.add_command(label="📥 Yapıştır (Ctrl+V)", command=yapistir)
    menu.add_separator()
    menu.add_command(label="🔠 Tümünü Seç (Ctrl+A)", command=tumunu_sec)

    def menu_goster(event):
        menu.tk_popup(event.x_root, event.y_root)

    widget.bind("<Button-3>", menu_goster)
    widget.bind("<Control-c>", kopyala)
    widget.bind("<Control-C>", kopyala)
    widget.bind("<Control-v>", yapistir)
    widget.bind("<Control-V>", yapistir)
    widget.bind("<Control-a>", tumunu_sec)
    widget.bind("<Control-A>", tumunu_sec)


def panodan_yapistir():
    try:
        metin = pencere.clipboard_get().strip()
        if metin:
            url_girisi.delete(0, tk.END)
            url_girisi.insert(0, metin)
            url_girisi.focus_set()
            alt_sol.config(text="Bağlantı panodan yapıştırıldı. 'Link Analiz Et'e tıklayabilirsiniz.")
    except tk.TclError:
        messagebox.showinfo("Pano Boş", "Panoda yapıştırılacak bir metin veya link bulunamadı.")


def url_temizle():
    url_girisi.delete(0, tk.END)
    url_girisi.focus_set()


def arsiv_kaydet(metin: str, uzanti: str = "txt", onek: str = "rapor"):
    zaman = datetime.now().strftime("%Y%m%d_%H%M%S")
    dosya_yolu = os.path.join(RAPORLAR_DIZINI, f"{onek}_{zaman}.{uzanti}")
    with open(dosya_yolu, "w", encoding="utf-8") as f:
        f.write(metin)
    return dosya_yolu


def istihbarat_gorevi(url: str, ip: str, domain: str):
    geo = geoip_asn_sorgula(ip)
    ssl_bilgi = ssl_sertifika_kontrol(domain)
    whois_bilgi = whois_yas_kontrol(domain)
    uh = urlhaus_kontrol(url)
    vt = virustotal_kontrol(url, vt_api_anahtari)

    ek = (
        f"\n{'=' * 38}\n"
        f"[TEHDİT İSTİHBARATI - KAPAN v5.0]\n"
        f"Konum (GeoIP): {geo.get('ulke', '-')} / {geo.get('sehir', '-')}\n"
        f"ISP / ASN    : {geo.get('isp', '-')} ({geo.get('asn', '-')})\n"
    )

    if ssl_bilgi.get("ssl_var"):
        ek += (
            f"SSL Sertifika: VAR | Yaş: {ssl_bilgi['yas_gun']} gün\n"
            f"SSL Veren    : {ssl_bilgi['veren']} (Bitiş: {ssl_bilgi['bitis']})\n"
        )
    else:
        ek += "SSL Sertifika: YOK veya Bağlantı Kurulamadı\n"

    if whois_bilgi.get("durum") == "ok":
        ek += f"Domain Yaşı  : {whois_bilgi['yas_gun']} gün (Kayıt: {whois_bilgi['kayit']})\n"
    else:
        ek += "Domain Yaşı  : Bilgi alınamadı\n"

    if uh.get("tehdit_var"):
        ek += f"URLhaus      : ⚠️ TEHLİKELİ ({uh.get('durum')}) {uh.get('etiketler', [])}\n"
    else:
        ek += f"URLhaus      : {uh.get('durum', 'Temiz')}\n"

    if vt.get("durum") == "ok":
        ek += (
            f"VirusTotal   : Zararlı {vt['zararli']} | "
            f"Şüpheli {vt['supheli']} | Temiz {vt['temiz']}\n"
        )
    elif vt.get("durum") == "anahtar_yok":
        ek += "VirusTotal   : API anahtarı girilmedi (Opsiyonel)\n"
    else:
        ek += f"VirusTotal   : {vt.get('durum')}\n"

    def ekle():
        analiz_kutusu.config(state="normal")
        analiz_kutusu.insert(tk.END, ek)
        analiz_kutusu.see(tk.END)
        analiz_kutusu.config(state="disabled")
        arsiv_kaydet(analiz_kutusu.get("1.0", tk.END), "txt", "tam_rapor")

    pencere.after(0, ekle)


def sonucu_yazdir(sonuc: dict):
    global son_analiz
    son_analiz = sonuc

    ml_sonuc = ml_dedektor.tahmin_et(sonuc["url"])
    statik_puan = sonuc["puan"]
    ml_puan = ml_sonuc["ml_risk_puani"]
    # Hibrit Risk Skoru: %60 Statik Kurallar + %40 Makine Öğrenmesi (Random Forest)
    puan = int(round((statik_puan * 0.6) + (ml_puan * 0.4)))

    if puan >= 70:
        renk, zemin = ACCENT_RED, "#2A0F14"
        seviye = f"HİBRİT RİSK: {puan}/100 - YÜKSEK TEHLİKE"
    elif puan >= 30:
        renk, zemin = ACCENT_YELLOW, "#2A2008"
        seviye = f"HİBRİT RİSK: {puan}/100 - ŞÜPHELİ"
    else:
        renk, zemin = ACCENT_GREEN, "#0D2818"
        seviye = f"HİBRİT RİSK: {puan}/100 - GÜVENLİ / DÜŞÜK RİSK"

    risk_kutu.config(text=seviye, fg=renk, bg=zemin)
    karar_etiket.config(text=f"KARAR: {sonuc['karar']} | ML: {ml_sonuc['karar']}", fg=renk)

    rapor = (
        f"Hedef URL  : {sonuc['url']}\n"
        f"Son Adres  : {sonuc.get('son_url', sonuc['url'])}\n"
        f"Domain     : {sonuc['domain']}\n"
        f"Sunucu IP  : {sonuc['ip']}\n"
        f"{'-' * 38}\n"
        f"Statik Skor: {statik_puan}/100 | ML Skor: {ml_puan}/100\n"
        f"Hibrit Skor: {puan}/100 ({ml_sonuc['karar']})\n"
        f"Host Entropi: {ml_sonuc['entropi']}\n"
        f"{'-' * 38}\n"
        f"BULGULAR:\n"
    )
    for b in sonuc["bulgular"]:
        rapor += f"  • {b}\n"

    zincir = sonuc.get("yonlendirmeler", [sonuc["url"]])
    if len(zincir) > 1:
        rapor += f"{'-' * 38}\nYÖNLENDİRME ZİNCİRİ:\n"
        for i, adim in enumerate(zincir, 1):
            rapor += f"  {i}. {adim}\n"

    analiz_kutusu.config(state="normal")
    analiz_kutusu.delete("1.0", tk.END)
    analiz_kutusu.insert(tk.END, rapor)
    analiz_kutusu.config(state="disabled")

    arsiv = arsiv_kaydet(rapor, "txt")
    alt_sol.config(text=f"Arşiv: {os.path.basename(arsiv)} | İstihbarat sorgulanıyor...")

    dom = domain_al(sonuc.get("son_url", sonuc["url"]))
    threading.Thread(
        target=istihbarat_gorevi,
        args=(sonuc.get("son_url", sonuc["url"]), sonuc.get("ip", ""), dom),
        daemon=True,
    ).start()


def linki_tara():
    url = url_girisi.get().strip()
    if not url:
        messagebox.showwarning("Uyarı", "Lütfen analiz edilecek bir link girin.")
        return
    sonucu_yazdir(link_analiz_et(url))


def qr_tara():
    dosya = filedialog.askopenfilename(
        title="QR Kod Görseli Seç",
        filetypes=[("Görsel Dosyaları", "*.png *.jpg *.jpeg *.bmp *.webp")],
    )
    if not dosya:
        return

    qr_sonuc = qr_koddan_link_coz(dosya)
    if not qr_sonuc["basarili"]:
        messagebox.showerror("QR Hatası", qr_sonuc["hata"])
        return

    cozulen = qr_sonuc["veri"]
    url_girisi.delete(0, tk.END)
    url_girisi.insert(0, cozulen)

    if cozulen.startswith(("http://", "https://")) or "." in cozulen:
        sonucu_yazdir(link_analiz_et(cozulen))
    else:
        risk_kutu.config(text="BİLGİ: DÜZ METİN QR", fg=ACCENT_CYAN, bg="#0F2530")
        analiz_kutusu.config(state="normal")
        analiz_kutusu.delete("1.0", tk.END)
        analiz_kutusu.insert(tk.END, f"Çözülen İçerik:\n{cozulen}")
        analiz_kutusu.config(state="disabled")


def onizleme_guncelle(resim_yolu: str):
    global aktif_gorsel
    if not PILLOW_VAR or not os.path.exists(resim_yolu):
        return
    img = Image.open(resim_yolu)
    img.thumbnail((360, 210))
    aktif_gorsel = ImageTk.PhotoImage(img)
    onizleme_etiketi.config(image=aktif_gorsel, text="")


def yerel_playwright_yedek_tara(url: str, sonuc_json: str, ekran_png: str):
    from playwright.sync_api import sync_playwright

    ag_istekleri = []
    indirmeler = []
    supheli_formlar = []

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(
            accept_downloads=False,
            viewport={"width": 1280, "height": 720},
        )
        page = context.new_page()

        page.on("request", lambda req: ag_istekleri.append(req.url) if len(ag_istekleri) < 40 else None)
        page.on("download", lambda dl: (indirmeler.append(dl.suggested_filename), dl.cancel()))

        page.goto(url, wait_until="domcontentloaded", timeout=20000)
        page.wait_for_timeout(1500)

        baslik = page.title()
        son_url = page.url

        # Şifre / kart / TCKN formu kontrolü
        sifre_sayisi = page.locator("input[type='password']").count()
        if sifre_sayisi > 0:
            supheli_formlar.append(f"Sayfada {sifre_sayisi} adet şifre (password) giriş alanı tespit edildi.")

        metin_icerik = (page.inner_text("body") or "").lower()
        for kelime in ("kredi kart", "cvv", "son kullanma", "tc kimlik", "iban"):
            if kelime in metin_icerik:
                supheli_formlar.append(f"Hassas veri ifadesi tespit edildi: '{kelime}'")

        page.screenshot(path=ekran_png, full_page=False)
        browser.close()

    veri = {
        "durum": "basarili",
        "mod": "yerel_playwright",
        "baslik": baslik,
        "son_url": son_url,
        "ag_istekleri": ag_istekleri,
        "indirmeler": indirmeler,
        "supheli_formlar": supheli_formlar,
    }
    with open(sonuc_json, "w", encoding="utf-8") as f:
        json.dump(veri, f, ensure_ascii=False, indent=2)
    return veri


def sandbox_gorevi(url: str):
    sonuc_json = os.path.join(RAPORLAR_DIZINI, "sonuc.json")
    ekran_png = os.path.join(RAPORLAR_DIZINI, "ekran.png")

    for p in (sonuc_json, ekran_png):
        if os.path.exists(p):
            try:
                os.remove(p)
            except OSError:
                pass

    komut = [
        "docker", "run", "--rm",
        "--memory=512m", "--cpus=1.0",
        "-v", f"{RAPORLAR_DIZINI}:/rapor",
        "tuzak-sandbox", url,
    ]

    docker_basarili = False
    try:
        subprocess.run(komut, check=False, capture_output=True, text=True, timeout=45)
        if os.path.exists(sonuc_json):
            docker_basarili = True
    except Exception:
        docker_basarili = False

    # Docker çalışmadıysa otomatik olarak yerel Headless Playwright'a geç
    if not docker_basarili:
        try:
            pencere.after(0, lambda: sandbox_durum.config(
                text="Docker kapalı → Yerel Headless Playwright ile taranıyor...", fg=ACCENT_YELLOW
            ))
            yerel_playwright_yedek_tara(url, sonuc_json, ekran_png)
        except Exception as e:
            def hata():
                sandbox_btn.config(state="normal", text="🐳 İzole Odada Aç")
                sandbox_durum.config(text="TARAMA HATASI (Docker & Playwright)", fg=ACCENT_RED)
                messagebox.showerror("Sandbox Hatası", f"Docker kapalıydı, yerel tarayıcı da açılamadı:\n{e}")
            pencere.after(0, hata)
            return

    if os.path.exists(sonuc_json):
        with open(sonuc_json, "r", encoding="utf-8") as f:
            veri = json.load(f)

        def guncelle():
            sandbox_btn.config(state="normal", text="🐳 İzole Odada Aç")
            if veri.get("durum") == "basarili":
                if veri.get("mod") == "yerel_playwright":
                    docker_rozet.config(text="● HAFİF MOD: YEREL HEADLESS", fg=ACCENT_YELLOW)
                    sandbox_durum.config(text="HAFİF MOD (Docker Kapalı - Yerel Headless)", fg=ACCENT_YELLOW)
                else:
                    docker_rozet.config(text="● DOCKER SANDBOX: ÇALIŞTI (İmha Edildi)", fg=ACCENT_GREEN)
                    sandbox_durum.config(text="SANDBOX: İZOLE EDİLDİ & İMHA EDİLDİ", fg=ACCENT_GREEN)

                indirmeler = veri.get("indirmeler", [])
                istekler = veri.get("ag_istekleri", [])
                formlar = veri.get("supheli_formlar", [])

                metin = (
                    f"Çalışma Modu  : {'Yerel Headless (Docker Yok)' if veri.get('mod') == 'yerel_playwright' else 'Docker Konteyner (Tam İzole)'}\n"
                    f"Sayfa Başlığı : {veri.get('baslik')}\n"
                    f"Son URL       : {veri.get('son_url')}\n"
                    f"Ağ İstekleri  : {len(istekler)} tespit\n"
                    f"Dosya İndirme : {len(indirmeler)} {'(ENGELLENDİ)' if indirmeler else ''}\n"
                )
                if formlar:
                    metin += f"{'-' * 36}\n⚠️ ŞÜPHELİ FORM / JS BULGULARI:\n"
                    for fb in formlar:
                        metin += f"  ! {fb}\n"
                metin += f"{'-' * 36}\nAĞ İSTEKLERİ:\n"
                for i in istekler[:10]:
                    metin += f"→ {i}\n"

                sandbox_log.config(state="normal")
                sandbox_log.delete("1.0", tk.END)
                sandbox_log.insert(tk.END, metin)
                sandbox_log.config(state="disabled")
                onizleme_guncelle(ekran_png)
                arsiv_kaydet(json.dumps(veri, ensure_ascii=False, indent=2), "json", "sandbox")
            else:
                sandbox_durum.config(text="SANDBOX HATASI", fg=ACCENT_RED)
                messagebox.showerror("Sandbox Hatası", veri.get("hata", "Bilinmeyen hata"))

        pencere.after(0, guncelle)


def izole_odada_ac():
    url = url_girisi.get().strip()
    if not url:
        messagebox.showwarning("Uyarı", "Lütfen izole odada açılacak bir link girin.")
        return
    sandbox_btn.config(state="disabled", text="⏳ Taranıyor...")
    sandbox_durum.config(text="İzole odada açılıyor...", fg=ACCENT_YELLOW)
    threading.Thread(target=sandbox_gorevi, args=(url,), daemon=True).start()


def usoma_bildir():
    url = url_girisi.get().strip() or son_analiz.get("url", "")
    if not url:
        messagebox.showwarning("Uyarı", "Önce bir link analiz edin.")
        return
    icerik = analiz_kutusu.get("1.0", tk.END).strip()
    pencere.clipboard_clear()
    pencere.clipboard_append(icerik)
    konu = urllib.parse.quote(f"[Siber Tehdit İhbarı] Şüpheli Bağlantı: {url[:60]}")
    govde = urllib.parse.quote(f"Sayın USOM Yetkilileri,\n\nŞüpheli bağlantı raporu:\n\n{icerik}\n")
    webbrowser.open(f"mailto:ihbar@usom.gov.tr?subject={konu}&body={govde}")
    messagebox.showinfo("İhbar Taslağı Hazır", "ihbar@usom.gov.tr taslağı açıldı ve rapor panoya kopyalandı.")


def vt_anahtar_gir():
    global vt_api_anahtari
    yeni = simpledialog.askstring(
        "VirusTotal API Anahtarı",
        "İsteğe bağlı VirusTotal API anahtarınızı girin:",
        initialvalue=vt_api_anahtari,
        show="*",
    )
    if yeni is not None:
        vt_api_anahtari = yeni.strip()
        durum = "Ayarlandı" if vt_api_anahtari else "Temizlendi"
        messagebox.showinfo("VirusTotal", f"API anahtarı durumu: {durum}")


def kilavuz_ve_loglar():
    p = tk.Toplevel(pencere)
    p.title("KAPAN v5.0 - Kılavuz (README) & Honeypot Geçmiş Logları")
    p.geometry("820x560")
    p.configure(bg=BG_ANA)

    tk.Label(p, text="📖 PROJE KILAVUZU (README.md)", font=("Segoe UI", 10, "bold"), fg=ACCENT_CYAN, bg=BG_ANA).pack(anchor="w", padx=14, pady=(10, 4))
    rk = scrolledtext.ScrolledText(p, height=13, font=("Consolas", 9), bg=BG_KART, fg=TEXT_ANA, relief="flat", bd=6)
    rk.pack(fill="both", expand=True, padx=14, pady=(0, 8))
    if os.path.exists(README_YOLU):
        with open(README_YOLU, "r", encoding="utf-8") as f:
            rk.insert(tk.END, f.read())
    else:
        rk.insert(tk.END, "README.md dosyası bulunamadı.")
    rk.config(state="disabled")
    sag_tik_ve_kisayol_ekle(rk, salt_okunur=True)

    tk.Label(p, text="🛡️ KALICI HONEYPOT LOGLARI (raporlar/honeypot_log.txt)", font=("Segoe UI", 10, "bold"), fg=ACCENT_GREEN, bg=BG_ANA).pack(anchor="w", padx=14, pady=(4, 4))
    hk = scrolledtext.ScrolledText(p, height=10, font=("Consolas", 9), bg=BG_KART, fg=ACCENT_GREEN, relief="flat", bd=6)
    hk.pack(fill="both", expand=True, padx=14, pady=(0, 12))
    if os.path.exists(HP_LOG_YOLU):
        with open(HP_LOG_YOLU, "r", encoding="utf-8") as f:
            hk.insert(tk.END, f.read())
    else:
        hk.insert(tk.END, "Henüz kalıcı honeypot logu oluşmadı.")
    hk.config(state="disabled")
    sag_tik_ve_kisayol_ekle(hk, salt_okunur=True)


def tanitim_paneli_ac():
    tp = tk.Toplevel(pencere)
    tp.title("KAPAN v5.0 - Modül Rehberi, Güvenlik & Yasal Bilgilendirme")
    tp.geometry("860x620")
    tp.configure(bg=BG_ANA)

    tk.Label(
        tp, text="🛡️ KAPAN v5.0 — NEDİR, NASIL ÇALIŞIR, NEYİ ETKİLER?",
        font=("Segoe UI", 13, "bold"), fg=ACCENT_CYAN, bg=BG_ANA
    ).pack(anchor="w", padx=18, pady=(14, 4))

    tk.Label(
        tp, text="Her modülün işlevini, ürettiği çıktıları ve olası güvenlik/gizlilik sonuçlarını aşağıda bulabilirsiniz.",
        font=("Segoe UI", 9), fg=TEXT_ALT, bg=BG_ANA
    ).pack(anchor="w", padx=18, pady=(0, 10))

    metin_kutusu = scrolledtext.ScrolledText(
        tp, font=("Segoe UI", 10), bg=BG_KART, fg=TEXT_ANA,
        relief="flat", bd=10, wrap="word"
    )
    metin_kutusu.pack(fill="both", expand=True, padx=18, pady=(0, 14))

    rehber = (
        "1. HİBRİT STATİK ANALİZ, ML & TEHDİT İSTİHBARATI (Sol Panel)\n"
        "• Ne Yapar? Girdiğiniz bağlantıyı tarayıcıda AÇMADAN analiz eder. Sabit güvenlik kuralları ile "
        "makine öğrenmesi (Random Forest + Shannon Entropisi) tahminini birleştirerek Hibrit Risk Skoru (%60 Statik + %40 ML) üretir. "
        "Ayrıca GeoIP, ISP/ASN, SSL sertifika yaşı, WHOIS domain yaşı ve URLhaus tehdit kayıtlarını sorgular. "
        "İsteğe bağlı VirusTotal API anahtarı girerseniz 70+ antivirüs motorunun kararını ekler.\n"
        "• Sonuç ve Riskler: Site açılmadığı için cihazınıza zararlı yazılım bulaşma riski yoktur. "
        "Yalnızca dış servislere (ip-api, URLhaus vb.) sorgu gider; gizli/kurumsal iç ağ linklerini sorgulamamanız önerilir.\n"
        "• Puanlama Anlamı: 0–29 Düşük Risk | 30–69 Şüpheli (dikkatli olun) | 70–100 Yüksek Tehlike (açmayın/ihbar edin).\n\n"

        "2. DOCKER SANDBOX & YEREL HEADLESS ANALİZ (Orta Panel)\n"
        "• Ne Yapar? Docker açıksa bağlantıyı tamamen izole bir Docker konteynerinde (Playwright Chromium) açar. "
        "Docker kapalıysa otomatik olarak yerel Headless Playwright yedek moduna geçer. "
        "Ağ isteklerini, indirilen dosyaları (otomatik iptal edilir) ve şifre/kredi kartı/TCKN formlarını tespit edip ekran görüntüsü alır.\n"
        "• Sonuç ve Riskler: Docker modunda işlem bitince konteyner kalıcı olarak imha edilir (--rm). "
        "Yedek mod (Hafif Mod) ise Docker olmadan ekran görüntüsü ve form analizi sağlar.\n\n"

        "3. AKTİF BAL KÜPÜ / HONEYPOT & TARPİT (Sağ Panel)\n"
        "• Ne Yapar? Kendi bilgisayarınızda (127.0.0.1:8080) sahte bir yönetici giriş paneli açar. "
        "Panele gelen her isteğe gecikme (Tarpit) uygulayarak bot/saldırganı yavaşlatır, denenen şifreleri ve "
        "sahte honeytoken dosyasına ('musteri_sifreler.xlsx') dokunulup dokunulmadığını raporlar.\n"
        "• Sonuç ve Riskler: Varsayılan olarak sadece yerel ağda (localhost) çalışır, dışarıya kapalıdır.\n\n"

        "4. USOM İHBAR MODÜLÜ\n"
        "• Ne Yapar? Tehlikeli olduğunu doğruladığınız bağlantının teknik raporunu panoya kopyalar ve "
        "varsayılan e-posta uygulamanızda 'ihbar@usom.gov.tr' adresine hazır taslak açar.\n\n"

        "5. YASAL VE ETİK KULLANIM\n"
        "• Bu yazılım yalnızca savunma, analiz, eğitim ve yetkilendirilmiş güvenlik testleri için tasarlanmıştır."
    )

    metin_kutusu.insert(tk.END, rehber)
    metin_kutusu.config(state="disabled")
    sag_tik_ve_kisayol_ekle(metin_kutusu, salt_okunur=True)


def rapor_manuel_kaydet():
    metin = analiz_kutusu.get("1.0", tk.END).strip()
    if not metin:
        messagebox.showwarning("Uyarı", "Kaydedilecek analiz raporu yok.")
        return
    yol = arsiv_kaydet(metin, "txt", "manuel_rapor")
    messagebox.showinfo("Kaydedildi", f"Rapor kaydedildi:\n{yol}")


def gorsel_tam_ekran():
    yol = os.path.join(RAPORLAR_DIZINI, "ekran.png")
    if not os.path.exists(yol):
        messagebox.showinfo("Bilgi", "Henüz alınmış bir sandbox ekran görüntüsü yok.")
        return
    if not PILLOW_VAR:
        os.startfile(yol)
        return

    z_pencere = tk.Toplevel(pencere)
    z_pencere.title("KAPAN v5.0 - Sandbox Ekran Görüntüsü Zoom İnceleyici")
    z_pencere.geometry("1024x680")
    z_pencere.configure(bg=BG_ANA)

    orijinal_img = Image.open(yol)
    durum = {"zoom": 1.0, "foto": None}

    bar = tk.Frame(z_pencere, bg=BG_KART, pady=8, padx=12)
    bar.pack(fill="x")

    zoom_etiket = tk.Label(bar, text="Zoom: %100", font=("Segoe UI", 9, "bold"), fg=ACCENT_CYAN, bg=BG_KART)
    zoom_etiket.pack(side="right", padx=8)

    cerceve = tk.Frame(z_pencere, bg=BG_ANA)
    cerceve.pack(fill="both", expand=True)

    v_scroll = tk.Scrollbar(cerceve, orient="vertical")
    h_scroll = tk.Scrollbar(cerceve, orient="horizontal")
    canvas = tk.Canvas(
        cerceve, bg=BG_IC,
        yscrollcommand=v_scroll.set, xscrollcommand=h_scroll.set,
        highlightthickness=0,
    )
    v_scroll.config(command=canvas.yview)
    h_scroll.config(command=canvas.xview)
    v_scroll.pack(side="right", fill="y")
    h_scroll.pack(side="bottom", fill="x")
    canvas.pack(side="left", fill="both", expand=True)

    def gorsel_ciz():
        yeni_w = max(50, int(orijinal_img.width * durum["zoom"]))
        yeni_h = max(50, int(orijinal_img.height * durum["zoom"]))
        kopya = orijinal_img.resize((yeni_w, yeni_h), Image.Resampling.LANCZOS)
        durum["foto"] = ImageTk.PhotoImage(kopya)
        canvas.delete("all")
        canvas.create_image(0, 0, anchor="nw", image=durum["foto"])
        canvas.config(scrollregion=(0, 0, yeni_w, yeni_h))
        zoom_etiket.config(text=f"Zoom: %{int(durum['zoom'] * 100)}")

    def yakinlastir():
        if durum["zoom"] < 4.0:
            durum["zoom"] = round(durum["zoom"] + 0.25, 2)
            gorsel_ciz()

    def uzaklastir():
        if durum["zoom"] > 0.25:
            durum["zoom"] = round(durum["zoom"] - 0.25, 2)
            gorsel_ciz()

    def sifirla():
        durum["zoom"] = 1.0
        gorsel_ciz()

    def fare_tekerlek(event):
        if event.delta > 0:
            yakinlastir()
        else:
            uzaklastir()

    canvas.bind("<MouseWheel>", fare_tekerlek)

    tk.Button(bar, text="➕ Yakınlaştır", command=yakinlastir, font=("Segoe UI", 9, "bold"), bg=ACCENT_CYAN, fg="#0A0C10", relief="flat", padx=12, pady=4, cursor="hand2").pack(side="left", padx=4)
    tk.Button(bar, text="➖ Uzaklaştır", command=uzaklastir, font=("Segoe UI", 9, "bold"), bg="#1F2937", fg="#FFFFFF", relief="flat", padx=12, pady=4, cursor="hand2").pack(side="left", padx=4)
    tk.Button(bar, text="🔄 %100 Sıfırla", command=sifirla, font=("Segoe UI", 9, "bold"), bg="#334155", fg="#FFFFFF", relief="flat", padx=12, pady=4, cursor="hand2").pack(side="left", padx=4)
    tk.Label(bar, text="İpucu: Fare tekerleği ile de yakınlaştırıp uzaklaştırabilirsiniz.", font=("Segoe UI", 8), fg=TEXT_ALT, bg=BG_KART).pack(side="left", padx=12)

    gorsel_ciz()


def honeypot_log_yaz(satir: str):
    def ekle():
        honeypot_log.config(state="normal")
        honeypot_log.insert(tk.END, satir + "\n")
        honeypot_log.see(tk.END)
        honeypot_log.config(state="disabled")
        if honeypot_obj:
            oyalanan_etiket.config(text=f"• Oyalanan Bot/İstek Sayısı: {honeypot_obj.oyalanan_sayisi}")
    pencere.after(0, ekle)


def honeypot_degistir():
    global honeypot_obj
    if honeypot_obj and honeypot_obj.calisiyor:
        honeypot_obj.durdur()
        hp_rozet.config(text="🛡 HONEYPOT TUZAĞI: KAPALI", fg=TEXT_ALT)
        hp_btn.config(text="▶ Tuzağı Başlat (Port 8080)", bg="#0284C7")
        hp_durum.config(text="HONEYPOT TUZAĞI: KAPALI", fg=TEXT_ALT)
    else:
        honeypot_obj = HoneypotSunucu(port=8080, tarpit_saniye=2.5, log_callback=honeypot_log_yaz)
        try:
            honeypot_obj.baslat()
            hp_rozet.config(text="🛡 HONEYPOT TUZAĞI: AKTİF", fg=ACCENT_CYAN)
            hp_btn.config(text="⏹ Tuzağı Durdur", bg=ACCENT_RED)
            hp_durum.config(text="HONEYPOT TUZAĞI: AKTİF (Port 8080)", fg=ACCENT_GREEN)
        except Exception as e:
            messagebox.showerror("Honeypot Hatası", str(e))


def sahte_paneli_test_et():
    if not (honeypot_obj and honeypot_obj.calisiyor):
        messagebox.showwarning("Uyarı", "Önce Honeypot tuzağını başlatın.")
        return
    webbrowser.open("http://127.0.0.1:8080/admin")


# --- PENCERE TASARIMI (KAPAN v5.0 - KOYU SİBER TEMA) ---
pencere = tk.Tk()
pencere.title("KAPAN v5.0 - Hibrit Makine Öğrenmesi & İzole Aktif Savunma Platformu (TÜBİTAK 2209-A)")
pencere.geometry("1280x720")
pencere.minsize(1050, 620)
pencere.configure(bg=BG_ANA)
pencere.resizable(True, True)
try:
    pencere.state("zoomed")
except Exception:
    pass

# Üst Başlık Çubuğu (Logo + Marka)
ust_bar = tk.Frame(pencere, bg=BG_ANA)
ust_bar.pack(fill="x", padx=20, pady=(12, 6))

baslik_sol = tk.Frame(ust_bar, bg=BG_ANA)
baslik_sol.pack(side="left")

logo_img = logo_yukle()
if logo_img:
    tk.Label(baslik_sol, image=logo_img, bg=BG_ANA).pack(side="left", padx=(0, 12))

yazi_sol = tk.Frame(baslik_sol, bg=BG_ANA)
yazi_sol.pack(side="left")
tk.Label(yazi_sol, text="KAPAN v5.0", font=("Segoe UI", 22, "bold"), fg=ACCENT_CYAN, bg=BG_ANA).pack(anchor="w")
tk.Label(yazi_sol, text="Hibrit Makine Öğrenmesi & İzole Aktif Savunma Platformu (TÜBİTAK 2209-A)", font=("Segoe UI", 9), fg=TEXT_ALT, bg=BG_ANA).pack(anchor="w")

rozet_sag = tk.Frame(ust_bar, bg=BG_ANA)
rozet_sag.pack(side="right", pady=6)
tk.Button(rozet_sag, text="🔑 VT API", command=vt_anahtar_gir, font=("Segoe UI", 8, "bold"), bg="#1A222E", fg=ACCENT_YELLOW, relief="flat", padx=10, pady=5, cursor="hand2").pack(side="left", padx=4)
tk.Button(rozet_sag, text="📖 Kılavuz & Loglar", command=kilavuz_ve_loglar, font=("Segoe UI", 8, "bold"), bg="#1A222E", fg=ACCENT_CYAN, relief="flat", padx=10, pady=5, cursor="hand2").pack(side="left", padx=4)
tk.Button(rozet_sag, text="ℹ️ Uygulama Rehberi", command=tanitim_paneli_ac, font=("Segoe UI", 8, "bold"), bg="#1A222E", fg="#E2E8F0", relief="flat", padx=10, pady=5, cursor="hand2").pack(side="left", padx=4)
docker_rozet = tk.Label(rozet_sag, text="● DOCKER SANDBOX: HAZIR", font=("Segoe UI", 9, "bold"), fg=ACCENT_GREEN, bg="#102218", padx=10, pady=5)
docker_rozet.pack(side="left", padx=4)
hp_rozet = tk.Label(rozet_sag, text="🛡 HONEYPOT TUZAĞI: KAPALI", font=("Segoe UI", 9, "bold"), fg=TEXT_ALT, bg="#161D26", padx=10, pady=5)
hp_rozet.pack(side="left")

# Arama / Yapıştır / Buton Çubuğu
kontrol_bar = tk.Frame(pencere, bg=BG_KART, padx=12, pady=10, highlightbackground="#1E293B", highlightthickness=1)
kontrol_bar.pack(fill="x", padx=20, pady=(4, 10))

# Giriş kutusu + tek tıkla Yapıştır + Temizle tek çerçeve içinde
giris_kutu_cerceve = tk.Frame(kontrol_bar, bg=BG_IC, highlightbackground="#2A3649", highlightthickness=1)
giris_kutu_cerceve.pack(side="left", fill="x", expand=True, padx=(0, 10))

url_girisi = tk.Entry(giris_kutu_cerceve, font=("Consolas", 11), bg=BG_IC, fg="#FFFFFF", insertbackground=ACCENT_CYAN, relief="flat", bd=6)
url_girisi.pack(side="left", fill="x", expand=True)
url_girisi.bind("<Return>", lambda e: linki_tara())

tk.Button(
    giris_kutu_cerceve, text="✖", command=url_temizle,
    font=("Segoe UI", 9, "bold"), bg=BG_IC, fg="#64748B",
    activebackground="#1F2937", activeforeground="#FFFFFF",
    relief="flat", padx=8, pady=4, cursor="hand2"
).pack(side="left")

tk.Button(
    giris_kutu_cerceve, text="📋 Yapıştır", command=panodan_yapistir,
    font=("Segoe UI", 9, "bold"), bg="#16202E", fg=ACCENT_CYAN,
    activebackground=ACCENT_CYAN, activeforeground="#0A0C10",
    relief="flat", padx=10, pady=4, cursor="hand2"
).pack(side="left", padx=(2, 3), pady=2)

tk.Button(kontrol_bar, text="🔍 Link Analiz Et", command=linki_tara, font=("Segoe UI", 9, "bold"), bg=ACCENT_CYAN, fg="#0A0C10", relief="flat", padx=14, pady=7, cursor="hand2").pack(side="left", padx=4)
tk.Button(kontrol_bar, text="📷 QR Kod Tara", command=qr_tara, font=("Segoe UI", 9, "bold"), bg="#1F2937", fg="#FFFFFF", relief="flat", padx=14, pady=7, cursor="hand2").pack(side="left", padx=4)
sandbox_btn = tk.Button(kontrol_bar, text="🐳 İzole Odada Aç", command=izole_odada_ac, font=("Segoe UI", 9, "bold"), bg="#6D28D9", fg="#FFFFFF", relief="flat", padx=14, pady=7, cursor="hand2")
sandbox_btn.pack(side="left", padx=4)
tk.Button(kontrol_bar, text="🚨 USOM İhbar Et", command=usoma_bildir, font=("Segoe UI", 9, "bold"), bg=ACCENT_RED, fg="#FFFFFF", relief="flat", padx=14, pady=7, cursor="hand2").pack(side="left", padx=4)

# 3 Sütunlu Esnek Ana Gövde
govde = tk.Frame(pencere, bg=BG_ANA)
govde.pack(fill="both", expand=True, padx=20, pady=(0, 8))

# --- 1. SÜTUN ---
sutun1 = tk.Frame(govde, bg=BG_KART, padx=12, pady=12, highlightbackground="#1E293B", highlightthickness=1)
sutun1.pack(side="left", fill="both", expand=True, padx=(0, 6))

tk.Label(sutun1, text="1. HİBRİT ANALİZ (ML) & TEHDİT İSTİHBARATI", font=("Segoe UI", 10, "bold"), fg=TEXT_ANA, bg=BG_KART).pack(anchor="w", pady=(0, 8))
risk_kutu = tk.Label(sutun1, text="ANALİZ BEKLENİYOR", font=("Segoe UI", 11, "bold"), fg=TEXT_ALT, bg=BG_IC, pady=10)
risk_kutu.pack(fill="x", pady=(0, 6))
karar_etiket = tk.Label(sutun1, text="KARAR: -", font=("Segoe UI", 9, "bold"), fg="#CBD5E1", bg=BG_KART)
karar_etiket.pack(anchor="w", pady=(0, 6))

analiz_kutusu = scrolledtext.ScrolledText(sutun1, font=("Consolas", 9), bg=BG_IC, fg=TEXT_ANA, relief="flat", bd=6, state="disabled")
analiz_kutusu.pack(fill="both", expand=True, pady=(0, 8))

tk.Button(sutun1, text="💾 Detaylı Raporu Kaydet (.txt)", command=rapor_manuel_kaydet, font=("Segoe UI", 9, "bold"), bg="#1F2937", fg="#FFFFFF", relief="flat", pady=6, cursor="hand2").pack(fill="x")

# --- 2. SÜTUN ---
sutun2 = tk.Frame(govde, bg=BG_KART, padx=12, pady=12, highlightbackground="#1E293B", highlightthickness=1)
sutun2.pack(side="left", fill="both", expand=True, padx=6)

tk.Label(sutun2, text="2. DOCKER SANDBOX & FORM ANALİZİ", font=("Segoe UI", 10, "bold"), fg=TEXT_ANA, bg=BG_KART).pack(anchor="w", pady=(0, 8))
onizleme_cerceve = tk.Frame(sutun2, bg=BG_IC, height=220)
onizleme_cerceve.pack(fill="x", pady=(0, 6))
onizleme_cerceve.pack_propagate(False)
onizleme_etiketi = tk.Label(
    onizleme_cerceve,
    text="İzole odada tarama yaptığınızda\nekran görüntüsü burada görünür.",
    font=("Segoe UI", 9), fg="#64748B", bg=BG_IC, cursor="hand2"
)
onizleme_etiketi.pack(expand=True)
onizleme_etiketi.bind("<Button-1>", lambda e: gorsel_tam_ekran())

sandbox_durum = tk.Label(sutun2, text="DOCKER: Beklemede | Playwright Chromium", font=("Segoe UI", 8, "bold"), fg=TEXT_ALT, bg=BG_IC, pady=5)
sandbox_durum.pack(fill="x", pady=(0, 6))

sandbox_log = scrolledtext.ScrolledText(sutun2, font=("Consolas", 8), bg=BG_IC, fg="#CBD5E1", relief="flat", bd=6, state="disabled")
sandbox_log.pack(fill="both", expand=True, pady=(0, 8))

tk.Button(sutun2, text="🔍 Görseli Tam Ekran Aç (Zoom)", command=gorsel_tam_ekran, font=("Segoe UI", 9, "bold"), bg="#1F2937", fg="#FFFFFF", relief="flat", pady=6, cursor="hand2").pack(fill="x")

# --- 3. SÜTUN ---
sutun3 = tk.Frame(govde, bg=BG_KART, padx=12, pady=12, highlightbackground="#1E293B", highlightthickness=1)
sutun3.pack(side="left", fill="both", expand=True, padx=(6, 0))

tk.Label(sutun3, text="3. AKTİF BAL KÜPÜ (HONEYPOT & TARPİT)", font=("Segoe UI", 10, "bold"), fg=TEXT_ANA, bg=BG_KART).pack(anchor="w", pady=(0, 8))
hp_durum = tk.Label(sutun3, text="HONEYPOT TUZAĞI: KAPALI", font=("Segoe UI", 9, "bold"), fg=TEXT_ALT, bg=BG_IC, pady=8)
hp_durum.pack(fill="x", pady=(0, 6))

hp_btn = tk.Button(sutun3, text="▶ Tuzağı Başlat (Port 8080)", command=honeypot_degistir, font=("Segoe UI", 9, "bold"), bg="#0284C7", fg="#FFFFFF", relief="flat", pady=6, cursor="hand2")
hp_btn.pack(fill="x", pady=(0, 8))

tarpit_bilgi = tk.Frame(sutun3, bg=BG_IC, padx=10, pady=8)
tarpit_bilgi.pack(fill="x", pady=(0, 6))
tk.Label(tarpit_bilgi, text="Saldırgan Oyalaması (Tarpit)", font=("Segoe UI", 9, "bold"), fg=ACCENT_YELLOW, bg=BG_IC).pack(anchor="w")
tk.Label(tarpit_bilgi, text="• Gecikme Modu: Katran Çukuru (2500 ms)", font=("Segoe UI", 8), fg="#CBD5E1", bg=BG_IC).pack(anchor="w")
oyalanan_etiket = tk.Label(tarpit_bilgi, text="• Oyalanan Bot/İstek Sayısı: 0", font=("Segoe UI", 8), fg="#CBD5E1", bg=BG_IC)
oyalanan_etiket.pack(anchor="w")

honeypot_log = scrolledtext.ScrolledText(sutun3, font=("Consolas", 8), bg=BG_IC, fg=ACCENT_GREEN, relief="flat", bd=6, state="disabled")
honeypot_log.pack(fill="both", expand=True, pady=(0, 8))

tk.Button(sutun3, text="🌐 Sahte Admin Panelini Test Et", command=sahte_paneli_test_et, font=("Segoe UI", 9, "bold"), bg="#1F2937", fg=ACCENT_YELLOW, relief="flat", pady=6, cursor="hand2").pack(fill="x")

# Alt Durum Çubuğu
alt_bar = tk.Frame(pencere, bg=BG_BAR, padx=20, pady=5)
alt_bar.pack(fill="x")
alt_sol = tk.Label(alt_bar, text=f"Arşiv Klasörü: {RAPORLAR_DIZINI}", font=("Segoe UI", 8), fg="#64748B", bg=BG_BAR)
alt_sol.pack(side="left")
tk.Label(alt_bar, text="USOM İhbar: ihbar@usom.gov.tr | KAPAN v5.0", font=("Segoe UI", 8), fg="#64748B", bg=BG_BAR).pack(side="right")

# Tüm metin alanlarına Kopyala / Yapıştır / Tümünü Seç / Sağ Tık desteği
sag_tik_ve_kisayol_ekle(url_girisi, salt_okunur=False)
sag_tik_ve_kisayol_ekle(analiz_kutusu, salt_okunur=True)
sag_tik_ve_kisayol_ekle(sandbox_log, salt_okunur=True)
sag_tik_ve_kisayol_ekle(honeypot_log, salt_okunur=True)

pencere.mainloop()