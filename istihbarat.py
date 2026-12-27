import socket
import ssl
from datetime import datetime
from urllib.parse import urlparse
import requests

try:
    import whois
    WHOIS_VAR = True
except ImportError:
    WHOIS_VAR = False


def domain_al(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    return urlparse(url).hostname or url


def geoip_asn_sorgula(ip: str) -> dict:
    if not ip or ip in ("Bulunamadı", "127.0.0.1"):
        return {"durum": "bilinmiyor", "ulke": "-", "sehir": "-", "isp": "-", "asn": "-"}
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}?fields=status,country,city,isp,as", timeout=5)
        d = r.json()
        if d.get("status") == "success":
            return {
                "durum": "ok",
                "ulke": d.get("country", "-"),
                "sehir": d.get("city", "-"),
                "isp": d.get("isp", "-"),
                "asn": d.get("as", "-")
            }
    except Exception:
        pass
    return {"durum": "hata", "ulke": "-", "sehir": "-", "isp": "-", "asn": "-"}


def ssl_sertifika_kontrol(domain: str) -> dict:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                baslangic = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z")
                bitis = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
                yas_gun = (datetime.utcnow() - baslangic).days
                veren = dict(x[0] for x in cert.get("issuer", ())).get("organizationName", "Bilinmiyor")
                return {
                    "ssl_var": True,
                    "yas_gun": yas_gun,
                    "veren": veren,
                    "bitis": bitis.strftime("%d.%m.%Y")
                }
    except Exception as e:
        return {"ssl_var": False, "hata": str(e)}


def whois_yas_kontrol(domain: str) -> dict:
    if not WHOIS_VAR:
        return {"durum": "paket_yok", "yas_gun": None}
    try:
        w = whois.whois(domain)
        tarih = w.creation_date
        if isinstance(tarih, list):
            tarih = tarih[0]
        if tarih:
            if getattr(tarih, "tzinfo", None):
                tarih = tarih.replace(tzinfo=None)
            yas_gun = (datetime.utcnow() - tarih).days
            return {"durum": "ok", "yas_gun": yas_gun, "kayit": tarih.strftime("%d.%m.%Y")}
    except Exception:
        pass
    return {"durum": "bulunamadi", "yas_gun": None}


def urlhaus_kontrol(url: str) -> dict:
    try:
        r = requests.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url}, timeout=6)
        d = r.json()
        if d.get("query_status") == "ok":
            return {"tehdit_var": True, "durum": d.get("url_status", "online"), "etiketler": d.get("tags") or []}
        return {"tehdit_var": False, "durum": "Temiz / Kayıt yok"}
    except Exception:
        return {"tehdit_var": False, "durum": "Erişilemedi"}


def virustotal_kontrol(url: str, api_key: str) -> dict:
    if not api_key:
        return {"durum": "anahtar_yok"}
    try:
        import base64
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        r = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": api_key},
            timeout=6
        )
        if r.status_code == 200:
            stats = r.json()["data"]["attributes"]["last_analysis_stats"]
            return {
                "durum": "ok",
                "zararli": stats.get("malicious", 0),
                "supheli": stats.get("suspicious", 0),
                "temiz": stats.get("harmless", 0)
            }
        return {"durum": f"HTTP {r.status_code}"}
    except Exception as e:
        return {"durum": str(e)}
