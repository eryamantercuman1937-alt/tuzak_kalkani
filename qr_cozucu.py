import os
import cv2


def qr_koddan_link_coz(dosya_yolu: str) -> dict:
    """
    Verilen görsel dosyasındaki QR kodu açmadan okur ve içindeki metni/linki döner.
    """
    dosya_yolu = dosya_yolu.strip().strip('"').strip("'")

    if not os.path.exists(dosya_yolu):
        return {
            "basarili": False,
            "veri": None,
            "hata": f"Dosya bulunamadı: {dosya_yolu}"
        }

    goruntu = cv2.imread(dosya_yolu)
    if goruntu is None:
        return {
            "basarili": False,
            "veri": None,
            "hata": "Görsel okunamadı (geçerli bir PNG/JPG olduğundan emin ol)."
        }

    dedektor = cv2.QRCodeDetector()
    veri, _, _ = dedektor.detectAndDecode(goruntu)

    if not veri:
        return {
            "basarili": False,
            "veri": None,
            "hata": "Görselde okunabilir bir QR kod bulunamadı."
        }

    return {
        "basarili": True,
        "veri": veri.strip(),
        "hata": None
    }
