import sys
import json
from urllib.parse import urlparse
from playwright.sync_api import sync_playwright

url = sys.argv[1]
if not url.startswith(("http://", "https://")):
    url = "http://" + url

sonuc = {
    "url": url,
    "son_url": url,
    "baslik": "",
    "durum": "basarili",
    "hata": None,
    "ag_istekleri": [],
    "indirmeler": [],
    "supheli_formlar": []
}

try:
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(viewport={"width": 1280, "height": 720}, accept_downloads=True)
        page = context.new_page()

        gorulen_domainler = set()

        def istek_yakala(request):
            try:
                domain = urlparse(request.url).netloc
                if domain and domain not in gorulen_domainler:
                    gorulen_domainler.add(domain)
                    sonuc["ag_istekleri"].append("[" + request.resource_type + "] " + request.url[:100])
            except Exception:
                pass

        def indirme_yakala(download):
            sonuc["indirmeler"].append(download.suggested_filename)
            download.cancel()

        page.on("request", istek_yakala)
        page.on("download", indirme_yakala)

        page.goto(url, timeout=15000, wait_until="domcontentloaded")
        page.wait_for_timeout(2000)

        sonuc["son_url"] = page.url
        sonuc["baslik"] = page.title()

        form_bulgulari = page.evaluate("""() => {
            const bulgular = [];
            const sifreAlani = document.querySelectorAll('input[type="password"]').length;
            if (sifreAlani > 0) {
                bulgular.push('Sifre giris alani tespit edildi (' + sifreAlani + ' adet)');
            }
            const text = document.body ? document.body.innerText.toLowerCase() : '';
            const kritik = ['kredi kart', 'card number', 'cvv', 'tc kimlik', 'sifreniz', 'iban'];
            for (const k of kritik) {
                if (text.includes(k)) {
                    bulgular.push('Hassas veri ifadesi: ' + k);
                }
            }
            const formlar = document.querySelectorAll('form[action]');
            for (const f of formlar) {
                const act = f.getAttribute('action') || '';
                if (act.startsWith('http') && !act.includes(location.hostname)) {
                    bulgular.push('Dis adrese veri gonderen form: ' + act.slice(0, 60));
                }
            }
            return bulgular;
        }""")
        sonuc["supheli_formlar"] = form_bulgulari

        page.screenshot(path="/rapor/ekran.png", full_page=False)
        browser.close()
except Exception as e:
    sonuc["durum"] = "hata"
    sonuc["hata"] = str(e)

with open("/rapor/sonuc.json", "w", encoding="utf-8") as f:
    json.dump(sonuc, f, ensure_ascii=False, indent=2)
