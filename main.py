from link_analiz import link_analiz_et
from qr_cozucu import qr_koddan_link_coz


def raporu_yazdir(sonuc: dict):
    print("\n--- ANALİZ RAPORU ---")
    print(f"Hedef URL : {sonuc['url']}")
    print(f"Domain    : {sonuc['domain']}")
    print(f"Sunucu IP : {sonuc['ip']}")
    print(f"Risk Puanı: {sonuc['puan']}/100")
    print(f"Karar     : {sonuc['karar']}")
    print("Bulgular  :")
    for b in sonuc["bulgular"]:
        print(f"  - {b}")
    print("-" * 21 + "\n")


print("=== TUZAK KALKANI v0.2 (Link + QR/Quishing Savunması) ===")

while True:
    print("1 - Link Analizi")
    print("2 - QR Kod Görselinden Analiz (Quishing)")
    print("q - Çıkış")
    secim = input("Seçimin: ").strip().lower()

    if secim == "q":
        print("Tuzak Kalkanı kapatılıyor...")
        break

    elif secim == "1":
        url = input("Analiz edilecek linki gir: ").strip()
        if not url:
            continue
        sonuc = link_analiz_et(url)
        raporu_yazdir(sonuc)

    elif secim == "2":
        dosya = input("QR görselinin yolunu gir (sürükle-bırak yapabilirsin): ").strip()
        if not dosya:
            continue

        qr_sonuc = qr_koddan_link_coz(dosya)
        if not qr_sonuc["basarili"]:
            print(f"\n[HATA] {qr_sonuc['hata']}\n")
            continue

        cozulen_veri = qr_sonuc["veri"]
        print(f"\n[QR ÇÖZÜLDÜ] İçerik: {cozulen_veri}")

        # Çıkan veri bir linkse doğrudan aynı savunma hattına sok
        if cozulen_veri.startswith(("http://", "https://")) or "." in cozulen_veri:
            sonuc = link_analiz_et(cozulen_veri)
            raporu_yazdir(sonuc)
        else:
            print("[BİLGİ] QR kod bir web linki içermiyor (düz metin).\n")

    else:
        print("Geçersiz seçim, tekrar dene.\n")