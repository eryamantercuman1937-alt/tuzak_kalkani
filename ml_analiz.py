import csv
import math
import os
import re
from urllib.parse import urlparse
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix

PROJE_DIZINI = os.path.dirname(os.path.abspath(__file__))
VARSAYILAN_CSV = os.path.join(PROJE_DIZINI, "veri_seti.csv")
VARSAYILAN_MODEL = os.path.join(PROJE_DIZINI, "kapan_model.pkl")

SUPHELI_KELIMELER = [
    "login", "giris", "verify", "dogrula", "update", "guncelle", "secure",
    "bank", "banka", "bonus", "hediye", "bedava", "confirm", "account", "hesap",
    "password", "sifre", "kredi", "kart", "iban", "destek", "iade", "odeme", "takip"
]


def shannon_entropi(metin: str) -> float:
    if not metin:
        return 0.0
    frekans = {}
    for ch in metin:
        frekans[ch] = frekans.get(ch, 0) + 1
    uzunluk = len(metin)
    return -sum((c / uzunluk) * math.log2(c / uzunluk) for c in frekans.values())


def url_ozellik_cikar(url: str) -> list:
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    parsed = urlparse(url)
    host = parsed.hostname or ""
    yol = parsed.path or ""

    url_uzunluk = len(url)
    host_uzunluk = len(host)
    nokta_sayisi = url.count(".")
    tire_sayisi = url.count("-")
    at_isareti = 1 if "@" in url else 0
    https_mi = 1 if parsed.scheme == "https" else 0
    ip_var_mi = 1 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host) else 0
    rakam_sayisi = sum(c.isdigit() for c in url)
    supheli_sayisi = sum(1 for k in SUPHELI_KELIMELER if k in url.lower())
    entropi = round(shannon_entropi(host), 4)
    alt_domain = max(0, host.count(".") - 1)
    yol_uzunluk = len(yol)

    return [
        url_uzunluk, host_uzunluk, nokta_sayisi, tire_sayisi,
        at_isareti, https_mi, ip_var_mi, rakam_sayisi,
        supheli_sayisi, entropi, alt_domain, yol_uzunluk
    ]


def csv_yukle(csv_yolu: str):
    urller, etiketler = [], []
    with open(csv_yolu, "r", encoding="utf-8-sig") as f:
        okuyucu = csv.DictReader(f)
        for satir in okuyucu:
            url = (satir.get("url") or "").strip()
            etiket = (satir.get("etiket") or "").strip()
            if url and etiket in ("0", "1"):
                urller.append(url)
                etiketler.append(int(etiket))
    return urller, etiketler


class MLPhishingDedektor:
    def __init__(self, csv_yolu: str = VARSAYILAN_CSV, model_yolu: str = VARSAYILAN_MODEL, zorla_egit: bool = False):
        self.csv_yolu = csv_yolu
        self.model_yolu = model_yolu
        self.model = None
        self.egitildi = False
        self.veri_kaynagi = os.path.basename(csv_yolu)
        self.metrikler = {}

        if not zorla_egit and os.path.exists(self.model_yolu):
            self.model_yukle()
        else:
            self.egit_ve_degerlendir()

    def model_yukle(self):
        paket = joblib.load(self.model_yolu)
        self.model = paket["model"]
        self.metrikler = paket.get("metrikler", {})
        self.egitildi = True

    def model_kaydet(self):
        paket = {
            "model": self.model,
            "metrikler": self.metrikler,
        }
        joblib.dump(paket, self.model_yolu)

    def egit_ve_degerlendir(self):
        if not os.path.exists(self.csv_yolu):
            raise FileNotFoundError(f"Veri seti bulunamadı: {self.csv_yolu}")

        urller, etiketler = csv_yukle(self.csv_yolu)
        if len(urller) < 10:
            raise ValueError("veri_seti.csv içinde en az 10 geçerli (url,etiket) satırı olmalı.")

        X = np.array([url_ozellik_cikar(u) for u in urller])
        y = np.array(etiketler)

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.3, random_state=42, stratify=y
        )
        self.model = RandomForestClassifier(n_estimators=150, random_state=42)
        self.model.fit(X_train, y_train)
        self.egitildi = True

        tahmin = self.model.predict(X_test)
        self.metrikler = {
            "kaynak": self.veri_kaynagi,
            "toplam_ornek": len(urller),
            "guvenli_sayisi": int(np.sum(y == 0)),
            "zararli_sayisi": int(np.sum(y == 1)),
            "accuracy": round(accuracy_score(y_test, tahmin) * 100, 2),
            "precision": round(precision_score(y_test, tahmin, zero_division=0) * 100, 2),
            "recall": round(recall_score(y_test, tahmin, zero_division=0) * 100, 2),
            "f1": round(f1_score(y_test, tahmin, zero_division=0) * 100, 2),
            "matrix": confusion_matrix(y_test, tahmin).tolist(),
        }
        self.model_kaydet()

    def tahmin_et(self, url: str) -> dict:
        if not self.egitildi:
            self.egit_ve_degerlendir()
        ozellik = np.array([url_ozellik_cikar(url)])
        olasilik = self.model.predict_proba(ozellik)[0][1]
        risk_puani = int(round(olasilik * 100))
        return {
            "ml_risk_puani": risk_puani,
            "karar": "ZARARLI" if risk_puani >= 50 else "GÜVENLİ",
            "entropi": ozellik[0][9],
        }


if __name__ == "__main__":
    dedektor = MLPhishingDedektor(zorla_egit=True)
    m = dedektor.metrikler
    print("=== KAPAN v5.0 ML MODELİ EĞİTİLDİ & KAYDEDİLDİ ===")
    print(f"Model Dosyası        : {os.path.basename(dedektor.model_yolu)}")
    print(f"Veri Kaynağı         : {m['kaynak']} ({m['toplam_ornek']} URL | Güvenli: {m['guvenli_sayisi']}, Zararlı: {m['zararli_sayisi']})")
    print(f"Doğruluk (Accuracy)  : %{m['accuracy']}")
    print(f"Kesinlik (Precision) : %{m['precision']}")
    print(f"Duyarlılık (Recall)  : %{m['recall']}")
    print(f"F1-Score             : %{m['f1']}")
    print(f"Karmaşıklık Matrisi  : {m['matrix']}")
