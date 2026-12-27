# 🛡️ KAPAN v5.0 — Hibrit Makine Öğrenmesi & İzole Aktif Savunma Platformu

**KAPAN v5.0**, oltalama (phishing) ve zararlı QR kod (quishing) saldırılarına karşı geliştirilmiş; hibrit makine öğrenmesi, tehdit istihbaratı, izole sandbox analizi ve aktif bal küpü (honeypot/tarpit) modüllerini tek bir masaüstü arayüzünde birleştiren savunma odaklı bir siber güvenlik platformudur. *(TÜBİTAK 2209-A Araştırma Projesi Prototipi)*

---

## ✨ Öne Çıkan Özellikler

* **Hibrit Risk Analizi (%60 Statik Kural + %40 Makine Öğrenmesi):**  
  `Random Forest` algoritması, Shannon entropisi ve sabit güvenlik kuralları ile URL'leri tarayıcıda açmadan analiz eder. Eğitilmiş model (`kapan_model.pkl`) ve 546 gerçek URL'lik dengeli veri seti (`veri_seti.csv`) projeye dahildir.
* **QR Kod (Quishing) Çözücü:**  
  Görsel içindeki QR kodları güvenli şekilde okuyup arka plandaki gizli bağlantıyı doğrudan hibrit analize gönderir.
* **Tehdit İstihbaratı (OSINT):**  
  GeoIP, ISP/ASN, SSL sertifika yaşı, WHOIS domain yaşı ve **URLhaus** sorgularını otomatik yapar; isteğe bağlı **VirusTotal API** desteği sunar.
* **Otomatik Yedekli İzole Sandbox Analizi:**  
  * **Docker Modu (Tam İzole):** Şüpheli linkleri geçici bir Docker konteynerinde (`Playwright Chromium`) açar, ağ isteklerini/formları analiz eder, ekran görüntüsü alır ve işlem bitince konteyneri kalıcı olarak imha eder (`--rm`).
  * **Yerel Headless Mod (Otomatik Yedek):** Kullanıcıda Docker kapalı veya kurulu değilse otomatik olarak dosya indirmeleri engellenmiş yerel *headless* Playwright moduna geçer.
* **Aktif Savunma (Honeypot & Tarpit):**  
  Yerel ağda (`127.0.0.1:8080`) sahte bir yönetici paneli başlatarak bot/saldırgan isteklerini geciktirir (Tarpit) ve kayıt altına alır.
* **Tek Tıkla USOM İhbar Entegrasyonu:**  
  Tespit edilen tehditler için teknik raporu panoya kopyalar ve `ihbar@usom.gov.tr` adresine hazır e-posta taslağı oluşturur.

---

## ⚙️ Kurulum ve Çalıştırma

### 1. Gerekli Kütüphaneleri Kurun
Proje klasöründe terminal açıp şu komutu çalıştırın:
```bash
pip install -r requirements.txt
(Docker olmadan yedek Playwright modunu kullanmak için ek olarak: python -m playwright install chromium)

2. Uygulamayı Başlatın
Bash
python arayuz.py
Not: Eğitilmiş kapan_model.pkl modeli pakete dahildir, tekrar eğitim gerektirmez. Docker Sandbox dışındaki tüm modüller ek kurulum olmadan doğrudan çalışır.

📁 Proje Yapısı
arayuz.py — Koyu siber temalı ana Tkinter masaüstü arayüzü (Kopyala/Yapıştır/Zoom destekli)

ml_analiz.py — Random Forest + Shannon entropisi modeli ve joblib kalıcılığı

link_analiz.py — Statik URL kural ve yönlendirme zinciri analizi

qr_cozucu.py — QR kod (quishing) çözümleme modülü

istihbarat.py — GeoIP, SSL, WHOIS, URLhaus ve VirusTotal sorguları

honeypot_tuzak.py — Yerel Honeypot & Tarpit sunucusu

veri_seti.csv & kapan_model.pkl — Eğitim veri seti ve hazır ML modeli

raporlar/ — Otomatik arşivlenen .txt / .json raporları ve ekran görüntüleri

⚠️ Yasal ve Etik Uyarı
Bu yazılım yalnızca savunma, analiz, eğitim ve yetkilendirilmiş güvenlik testleri amacıyla geliştirilmiştir. Karşı saldırı (hack-back) veya izinsiz sistemlere sızma işlevi içermez.
