# 🛡️ Tuzak Kalkanı v3.0

**Tuzak Kalkanı**, oltalama (phishing) ve QR kod tabanlı saldırılara (quishing) karşı geliştirilmiş; **statik risk analizi**, **Docker + Playwright izole sandbox**, **USOM ihbar otomasyonu** ve **Honeypot / Tarpit aktif savunma** modüllerini tek bir masaüstü arayüzünde birleştiren çok katmanlı siber güvenlik aracıdır.

## ✨ Özellikler
1. **Statik & Sezgisel Link Analizi (link_analiz.py):**
   - Beyaz liste kontrolü, şifresiz HTTP tespiti, doğrudan IP kullanımı, kısaltılmış link servisleri ve şüpheli anahtar kelime taraması ile 0-100 arası risk puanlama.
   - Güvenli HEAD istekleriyle yönlendirme zinciri takibi.
2. **QR Kod / Quishing Çözücü (qr_cozucu.py):**
   - OpenCV ile görseldeki QR kodu açmadan okur ve otomatik risk analizine sokar.
3. **Docker + Playwright İzole Oda (sandbox/):**
   - Şüpheli bağlantıları yerel sisteme dokunmadan geçici ve kısıtlı (--rm, 512m RAM, root olmayan kullanıcı) konteynerde açar.
   - Ekran görüntüsü (ekran.png), sayfa başlığı, arka plan ağ istekleri ve iptal edilen dosya indirme girişimlerini raporlar.
4. **Aktif Bal Küpü (Honeypot) & Tarpit (honeypot_tuzak.py):**
   - Yerel portta (8080) sahte yönetici giriş paneli açar.
   - Her isteğe gecikme (Tarpit) uygulayarak saldırgan/botları oyalar.
   - Denenen kullanıcı adı/şifreleri ve sahte musteri_sifreler.xlsx honeytoken erişimlerini canlı olarak arayüze ve raporlar/honeypot_log.txt dosyasına kaydeder.
5. **Arşivleme & USOM İhbar Modülü (arayuz.py):**
   - Tüm analiz ve sandbox çıktıları tarih-saat damgalı olarak raporlar/ klasöründe arşivlenir.
   - Tek tıkla ihbar@usom.gov.tr için hazır e-posta taslağı oluşturur.

## 🚀 Kurulum ve Çalıştırma
- pip install opencv-python requests pillow
- docker build -t tuzak-sandbox ./sandbox
- python arayuz.py

## ⚠️ Yasal Uyarı
Bu proje yalnızca **savunma amaçlı analiz, eğitim ve yetkilendirilmiş testler** için geliştirilmiştir.
