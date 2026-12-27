import csv
import io
import os
import random
import zipfile
import requests

PROJE_DIZINI = os.path.dirname(os.path.abspath(__file__))
CIKIS_CSV = os.path.join(PROJE_DIZINI, "veri_seti.csv")

HEDEF_SAYI = 2500  # Her sınıftan 2500 (Toplam 5000 URL)
HEADERS = {"User-Agent": "KAPAN-TUBITAK-2209A-Arastirma/1.0"}


def urlhaus_zararli_cek(limit=HEDEF_SAYI):
    print("[1/2] Güncel zararlı/oltalama URL'ler açık kaynaklardan çekiliyor...")
    kaynaklar = [
        ("text", "https://urlhaus.abuse.ch/downloads/text_online/"),
        ("zip_csv", "https://urlhaus.abuse.ch/downloads/csv_recent/"),
        ("text", "https://openphish.com/feed.txt"),
    ]

    urller = []
    for tip, url in kaynaklar:
        if len(urller) >= limit:
            break
        try:
            print(f"    -> Deneniyor: {url}")
            r = requests.get(url, headers=HEADERS, timeout=30)
            if r.status_code != 200:
                print(f"       (Atlandı - HTTP {r.status_code})")
                continue

            if tip == "text":
                for satir in r.text.splitlines():
                    s = satir.strip()
                    if not s or s.startswith("#"):
                        continue
                    urller.append(s)
                    if len(urller) >= limit:
                        break
            elif tip == "zip_csv":
                with zipfile.ZipFile(io.BytesIO(r.content)) as z:
                    with z.open(z.namelist()[0]) as f:
                        metin = io.TextIOWrapper(f, encoding="utf-8", errors="ignore")
                        for satir in metin:
                            if satir.startswith("#") or not satir.strip():
                                continue
                            parcalar = list(csv.reader([satir]))[0]
                            if len(parcalar) >= 3 and parcalar[2].startswith("http"):
                                urller.append(parcalar[2].strip())
                                if len(urller) >= limit:
                                    break
            print(f"       Toplam biriken zararlı URL: {len(urller)}")
        except Exception as e:
            print(f"       (Hata: {e})")

    # Tekrarlananları temizle
    urller = list(dict.fromkeys(urller))[:limit]
    print(f"    -> {len(urller)} adet benzersiz zararlı/oltalama URL alındı.")
    return urller


def tranco_guvenli_cek(limit=HEDEF_SAYI):
    print("[2/2] Tranco üzerinden güvenilir popüler siteler çekiliyor...")
    url = "https://tranco-list.eu/top-1m.csv.zip"
    r = requests.get(url, headers=HEADERS, timeout=30)
    r.raise_for_status()

    urller = []
    with zipfile.ZipFile(io.BytesIO(r.content)) as z:
        dosya_adi = z.namelist()[0]
        with z.open(dosya_adi) as f:
            metin = io.TextIOWrapper(f, encoding="utf-8")
            for satir in csv.reader(metin):
                if len(satir) < 2:
                    continue
                domain = satir[1].strip()
                if not domain:
                    continue
                on_ek = "https://www." if random.random() < 0.5 else "https://"
                urller.append(f"{on_ek}{domain}")
                if len(urller) >= limit:
                    break

    print(f"    -> {len(urller)} adet güvenli URL alındı.")
    return urller


def main():
    zararli = urlhaus_zararli_cek(HEDEF_SAYI)
    if len(zararli) == 0:
        print("HATA: Hiçbir zararlı URL kaynağından veri alınamadı. İnternet bağlantısını kontrol edin.")
        return

    guvenli = tranco_guvenli_cek(len(zararli))

    veri = [(u, 1) for u in zararli] + [(u, 0) for u in guvenli]
    random.seed(42)
    random.shuffle(veri)

    with open(CIKIS_CSV, "w", encoding="utf-8", newline="") as f:
        yazici = csv.writer(f)
        yazici.writerow(["url", "etiket"])
        yazici.writerows(veri)

    print(f"\nTAMAMLANDI! '{CIKIS_CSV}' dosyası oluşturuldu.")
    print(f"Toplam: {len(veri)} URL (Zararlı: {len(zararli)}, Güvenli: {len(guvenli)})")


if __name__ == "__main__":
    main()
