import csv
import os
import time
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
from link_analiz import link_analiz_et
from ml_analiz import MLPhishingDedektor, VARSAYILAN_CSV

def degerlendir(gercek, tahmin, ad, sure_sn):
    acc = accuracy_score(gercek, tahmin) * 100
    pre = precision_score(gercek, tahmin, zero_division=0) * 100
    rec = recall_score(gercek, tahmin, zero_division=0) * 100
    f1 = f1_score(gercek, tahmin, zero_division=0) * 100
    print(f"{ad:<24} | Acc: %{acc:5.1f} | Pre: %{pre:5.1f} | Rec: %{rec:5.1f} | F1: %{f1:5.1f} | Süre: {sure_sn:.2f}s")

def main():
    if not os.path.exists(VARSAYILAN_CSV):
        print("veri_seti.csv bulunamadı!")
        return

    urller, gercek = [], []
    with open(VARSAYILAN_CSV, "r", encoding="utf-8-sig") as f:
        for s in csv.DictReader(f):
            u = (s.get("url") or "").strip()
            e = (s.get("etiket") or "").strip()
            if u and e in ("0", "1"):
                urller.append(u)
                gercek.append(int(e))

    dedektor = MLPhishingDedektor(VARSAYILAN_CSV)

    statik_tahmin, ml_tahmin, hibrit_tahmin = [], [], []
    t0 = time.time()

    print(f"\n=== TUZAK KALKANI v5.0 KIYASLAMA TESTİ ({len(urller)} URL) ===")
    print("Tarama yapılıyor, lütfen bekleyin...\n")

    t_statik_toplam = 0.0
    t_ml_toplam = 0.0

    for u in urller:
        ts = time.time()
        s_sonuc = link_analiz_et(u)
        t_statik_toplam += time.time() - ts
        s_puan = s_sonuc["puan"]

        tm = time.time()
        m_sonuc = dedektor.tahmin_et(u)
        t_ml_toplam += time.time() - tm
        m_puan = m_sonuc["ml_risk_puani"]

        h_puan = int(round((s_puan * 0.6) + (m_puan * 0.4)))

        statik_tahmin.append(1 if s_puan >= 40 else 0)
        ml_tahmin.append(1 if m_puan >= 50 else 0)
        hibrit_tahmin.append(1 if h_puan >= 45 else 0)

    print("-" * 88)
    degerlendir(gercek, statik_tahmin, "1. Sadece Statik Kural", t_statik_toplam)
    degerlendir(gercek, ml_tahmin, "2. Sadece ML (RF)", t_ml_toplam)
    degerlendir(gercek, hibrit_tahmin, "3. Hibrit (%60S + %40ML)", t_statik_toplam + t_ml_toplam)
    print("-" * 88)
    print(f"Toplam test süresi: {time.time() - t0:.2f} sn\n")

if __name__ == "__main__":
    main()
