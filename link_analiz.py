import re
import socket
from urllib.parse import urlparse
import requests

# 1. Beyaz Liste (False Positive azaltmak için)
BEYAZ_LISTE = {
    "google.com",
    "github.com",
    "youtube.com",
    "turkiye.gov.tr",
    "edu.tr",
}

# 2. Şüpheli Kelimeler (Oltalama / Phishing izleri)
SUPHELI_KELIMELER = [
    "giris", "login", "verify", "dogrula", "hesap", "banka",
    "sifre", "password", "acill", "hediye", "odul", "fatura", "iptal"
]

# 3. Kısaltılmış link servisleri
KISALTMA_SERVISLERI = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly"}


def domain_temizle(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    parsed = urlparse(url)
    return parsed.netloc.lower().replace("www.", "")


def beyaz_listede_mi(domain: str) -> bool:
    for guvenli in BEYAZ_LISTE:
        if domain == guvenli or domain.endswith("." + guvenli):
            return True
    return False


def ip_bul(domain: str) -> str:
    try:
        return socket.gethostbyname(domain)
    except socket.gaierror:
        return "IP bulunamadı (domain çözümlenemedi)"


def yonlendirme_takip_et(url: str, max_adim: int = 5) -> list:
    """
    Sayfayı açıp çalıştırmadan (sadece HEAD isteğiyle) yönlendirme zincirini takip eder.
    """
    zincir = [url]
    mevcut_url = url
    headers = {"User-Agent": "Mozilla/5.0 (TuzakKalkani-GuvenlikTarayici)"}

    for _ in range(max_adim):
        try:
            yanit = requests.head(
                mevcut_url,
                allow_redirects=False,
                timeout=4,
                headers=headers
            )
            if yanit.is_redirect and "Location" in yanit.headers:
                sonraki = yanit.headers["Location"]
                # Göreli (relative) yol geldiyse tam URL'ye çevir
                if sonraki.startswith("/"):
                    parsed = urlparse(mevcut_url)
                    sonraki = f"{parsed.scheme}://{parsed.netloc}{sonraki}"
                if sonraki in zincir:
                    break
                zincir.append(sonraki)
                mevcut_url = sonraki
            else:
                break
        except requests.RequestException:
            break

    return zincir


def link_analiz_et(url: str) -> dict:
    puan = 0
    bulgular = []

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    # Yönlendirme zincirini çıkar
    yonlendirme_zinciri = yonlendirme_takip_et(url)
    son_url = yonlendirme_zinciri[-1]

    parsed = urlparse(son_url)
    domain = domain_temizle(son_url)
    ip = ip_bul(domain)

    # Beyaz liste kontrolü (son varış noktasına göre)
    if beyaz_listede_mi(domain):
        return {
            "url": url,
            "son_url": son_url,
            "yonlendirmeler": yonlendirme_zinciri,
            "domain": domain,
            "ip": ip,
            "puan": 0,
            "karar": "GÜVENLİ (Beyaz Liste)",
            "bulgular": ["Bilinen güvenilir ana alan adı."]
        }

    # Yönlendirme bulgusu
    if len(yonlendirme_zinciri) > 1:
        puan += 15
        bulgular.append(f"Link {len(yonlendirme_zinciri) - 1} kez başka adrese yönlendirilmiş (+15)")

    # Kural 1: HTTP (Şifresiz bağlantı)
    if parsed.scheme == "http":
        puan += 15
        bulgular.append("Şifresiz HTTP bağlantısı kullanıyor (+15)")

    # Kural 2: Doğrudan IP adresi ile açılan linkler
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
        puan += 40
        bulgular.append("Alan adı yerine doğrudan IP adresi kullanılmış (+40)")

    # Kural 3: Kısaltılmış link
    if domain_temizle(url) in KISALTMA_SERVISLERI:
        puan += 20
        bulgular.append("Kısaltılmış link servisi — gerçek hedef gizli (+20)")

    # Kural 4: Çok fazla tire veya alt alan adı
    if domain.count("-") >= 2 or domain.count(".") >= 3:
        puan += 25
        bulgular.append("Karmaşık / taklitçi domain yapısı (+25)")

    # Kural 5: Şüpheli kelimeler
    bulunan_kelimeler = [k for k in SUPHELI_KELIMELER if k in son_url.lower()]
    if bulunan_kelimeler:
        ek_puan = min(len(bulunan_kelimeler) * 15, 45)
        puan += ek_puan
        bulgular.append(f"Şüpheli kelimeler bulundu: {', '.join(bulunan_kelimeler)} (+{ek_puan})")

    puan = min(puan, 100)

    if puan >= 70:
        karar = "TEHLİKELİ (Engellendi)"
    elif puan >= 30:
        karar = "ŞÜPHELİ (Dikkatli Ol)"
    else:
        karar = "DÜŞÜK RİSK"

    return {
        "url": url,
        "son_url": son_url,
        "yonlendirmeler": yonlendirme_zinciri,
        "domain": domain,
        "ip": ip,
        "puan": puan,
        "karar": karar,
        "bulgular": bulgular if bulgular else ["Belirgin bir risk izi bulunamadı."]
    }