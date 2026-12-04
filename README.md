# PhishFind

Hedef markayı taklit edebilecek alan adlarını keşfetmek, zenginleştirmek ve önceliklendirmek için yerel bir dashboard ve CLI. Certificate Transparency kayıtları, benzer alan adı üretimi ve açık tehdit akışlarından gelen adaylar tek yerde incelenir.

![PhishFind sonuçlar ekranı — kurgusal test verileriyle gerçek uygulama ekran görüntüsü](docs/results-real.jpg)

> Ekran görüntüleri çalışan uygulamadan alınmıştır. Görünen `.test` alan adları ve risk puanları yalnızca dokümantasyon için oluşturulmuş kurgusal verilerdir; gerçek tarama sonucu veya API anahtarı içermez.

## Neler yapar?

- **Keşif:** crt.sh, dnstwist, OpenPhish, URLhaus ve anahtar tanımlanmışsa urlscan.io arama indeksi.
- **Zenginleştirme:** DNS, WHOIS/RDAP ve isteğe bağlı VirusTotal ile AbuseIPDB sinyalleri.
- **Önceliklendirme:** marka ilgisi ve kötü niyet sinyallerini ayrı değerlendirir; sonuçları risk seviyesine göre sıralar.
- **İnceleme:** filtreler, aday detayı, CSV dışa aktarımı ve whitelist.
- **İsteğe bağlı analiz:** mevcut urlscan sonuçlarından elde edilen sayfa sinyalleriyle Gemini marka taklidi değerlendirmesi.

Uygulama aday sitelere doğrudan HTTP/HTTPS isteği göndermez. urlscan.io için **yeni tarama gönderimi kapalıdır**; yalnızca mevcut arama sonuçları ve sonuç kimlikleri okunur. Otomatik takedown veya engelleme yapmaz.

## Gereksinimler

- Python 3.13 (bu sürümle doğrulandı)
- İnternet erişimi (harici keşif ve zenginleştirme kaynakları için)
- Yerel dashboard için boş bir `127.0.0.1:8000` portu

## Hızlı kurulum

Depoyu indirdikten sonra proje klasöründe:

```bash
cd Phishscan
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Windows PowerShell için sanal ortamı `py -3.13 -m venv .venv` ile oluşturup `.venv\\Scripts\\Activate.ps1` ile etkinleştirin; ardından aynı `pip` ve `uvicorn` komutlarını çalıştırın. `cp` yerine `Copy-Item .env.example .env` kullanın.

Dashboard: **[http://127.0.0.1:8000](http://127.0.0.1:8000)** · API belgeleri: **[http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)** · Sağlık kontrolü: `/api/health`

İlk açılışta boş SQLite veritabanı `data/phishscan.db` altında oluşturulur. Örnek ekranın boş görünmesi beklenen durumdur.

## İlk kullanım

1. **Hedef & Marka** bölümünde korunacak alan adını, en az dört karakterli anahtar kelimeleri ve marka metinlerini kaydedin.
2. **Tarama** bölümünden keşfi başlatın. Harici kaynaklara erişim ve kota durumuna göre işlem süresi değişir.
3. **Sonuçlar** ekranında adayları risk, DNS durumu ve kaynağa göre filtreleyin; detayları inceleyin.
4. Yanlış pozitifleri whitelist'e alın. Gerekirse CSV çıktısını dışa aktarın.

![Hedef ve marka profili — kurgusal test verileriyle gerçek uygulama ekran görüntüsü](docs/target-real.jpg)

### Aday detayı

Bir aday seçildiğinde risk bileşenleri, kaynaklar, DNS durumu ve mevcut kanıt tek ekranda gösterilir. Aşağıdaki görüntüde URLScan ve LLM alanlarının boş olması, örnek kayıtlarda bu servislerin çalıştırılmamış olmasından kaynaklanır.

![Aday detayı — kurgusal test verileriyle gerçek uygulama ekran görüntüsü](docs/detail-real.jpg)

## Yapılandırma

`.env` dosyası isteğe bağlı servis anahtarlarını barındırır. Boş bırakılan entegrasyonlar atlanır; anahtarsız keşif kaynakları kullanılmaya devam eder. Anahtarları dashboarddaki **Ayarlar** ekranından da ekleyebilirsiniz.

| Değişken | İşlev |
| --- | --- |
| `VIRUSTOTAL_API_KEY` | VirusTotal alan adı sinyalleri |
| `ABUSEIPDB_API_KEY` | IP itibarı |
| `URLSCAN_API_KEY` | Mevcut urlscan.io sonuçlarını arama ve okuma |
| `GEMINI_API_KEY` | İsteğe bağlı marka analizi; sağlayıcı kotası veya ücretlendirmesi geçerli olabilir |
| `GEMINI_MODEL` | Kullanılacak model adı |
| `ALERT_WEBHOOK_URL` | Risk uyarılarının gönderileceği webhook |
| `ALERT_MIN_LEVEL` | Uyarı eşiği: `critical`, `high` veya `medium` |

**Gizlilik:** `.env`, veritabanı, ekran görüntüleri, loglar ve sanal ortamlar Git tarafından yok sayılır. Gerçek anahtarları README'ye, issue'lara veya ekran görüntülerine koymayın. Dashboardda kullanıcı kimlik doğrulaması yoktur; sunucuyu yerel adresle çalıştırın.

## Komut satırından tarama

```bash
python scan.py
python scan.py --target-id 1
python scan.py --trigger cron
```

Dashboarddaki tarama sıklığı alanı bilgi amaçlıdır. Düzenli tarama için işletim sisteminin görev zamanlayıcısını kullanın. Örnek Linux cron girdisi:

```cron
0 9,21 * * * cd /path/to/Phishscan && /path/to/Phishscan/.venv/bin/python scan.py --trigger cron >> /path/to/Phishscan/data/scan.log 2>&1
```

## Proje yapısı

| Yol | Görev |
| --- | --- |
| `app/static/` | Dashboard arayüzü |
| `app/api/` | FastAPI uç noktaları |
| `app/services/discovery/` | Aday keşfi |
| `app/services/enrichment/` | DNS, WHOIS/RDAP ve itibar sinyalleri |
| `app/services/pipeline.py` | Ortak tarama akışı |
| `app/services/risk_scorer.py` | Risk skoru |
| `scan.py` | CLI giriş noktası |
| `data/` | Yerel çalışma verisi; Git'e eklenmez |

Testler: `python -m unittest discover -s tests -q`.
