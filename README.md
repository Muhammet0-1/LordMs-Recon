# LordMs Recon

[![CI](https://github.com/Muhammet0-1/LordMs-Recon/actions/workflows/ci.yml/badge.svg)](https://github.com/Muhammet0-1/LordMs-Recon/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Lisans: MIT](https://img.shields.io/badge/Lisans-MIT-green.svg)](LICENSE)

LordMs Recon, yetkili bug bounty ve lab çalışmaları için **kapsam kapılı** bir keşif aracıdır.
Program kapsamını bir `scope.yaml` dosyasından okur. Aktif trafik göndermeden önce bunun izinli olup
olmadığına karar verir ve yalnızca kapsam içindeki hostları yoklar. Bulduklarını kanıta dayalı
sinyallerle **araştırma değerine** göre sıralar.

> Sıralama sezgiseldir. Sinyaller bulgu değildir; önem derecesi, istismar edilebilirlik veya bir hedefi
> test etme izni anlamına gelmez. Eşleşen tarayıcı şablonları en fazla `CANDIDATE` durumundadır.

## Neden 2.0?

Sürüm 1, bir alan adını alıp hemen tarıyordu. Test izni kullanıcının sorumluluğuna bırakılmıştı;
yönlendirmeleri izlemek, `CRITICAL` etiketi ve Nuclei'nin bütün şablonlarla çalışması gibi davranışlar
yetkili bir programda kuralları kolayca çiğneyebiliyordu. Sürüm 2'de kural, kodun içinde:

| Kural | Nasıl uygulanıyor |
| --- | --- |
| Kapsam dosyası olmadan aktif trafik yok | `--active` için `--scope` zorunlu; yoksa `BLOCKED / STOP` |
| Yetki açıkça olumlu olmalı | `authorization.status` tam olarak `AUTHORIZED` değilse (`REVOKED`, `UNKNOWN`, `PASSIVE_ONLY` vb.) `BLOCKED` |
| Hız sınırı açıkça verilir | `--rate-limit` yoksa aktif iş başlamaz; programın `minimum_interval_seconds` değeri aşılırsa durur |
| Otomasyon yasaksa durur | `testing.automation` boşsa veya "no scanner", "prohibited", "yasak" gibi ifadeler içeriyorsa `BLOCKED` |
| Hariç tutulanlar her zaman kazanır | `out_of_scope` her derinlikte eşleşir, `in_scope`'tan önce bakılır |
| URL girişi hostun tamamını açmaz | Host yalnızca bir `url` girişinde geçiyorsa `URL_SCOPE_ONLY` olur ve yoklanmaz; şema, port ve yol kısıtı host düzeyinde uygulanamaz |
| Joker karakter kısıtlayıcı okunur | `*.example.com` varsayılan olarak tek seviye; derin eşleşme için `--wildcard-depth any` |
| Yönlendirme takip edilmez | httpx `-fr` olmadan çalışır; host dışı `Location` yalnızca not edilir |
| Üçüncü taraf kapsam miras almaz | CDN, SSO ve CNAME hedefleri `THIRD_PARTY_OR_UNKNOWN` olarak işaretlenir, yoklanmaz |
| Tarayıcı şablonları tek tek okunur | Nuclei yalnız tek dosya şablonlarla; OAST/Interactsh, headless, code, file, workflow reddedilir |
| Kanıt değişmez | Her koşu zaman damgalı klasörde, `run.json` manifesti ve `SHA256SUMS` ile |

## İşlem hattı

```mermaid
flowchart TD
    S[scope.yaml] --> G{Kapsam kapısı}
    G -->|PASSIVE| P[subfinder: pasif keşif]
    P --> C[Host sınıflandırma<br/>IN_SCOPE / OUT_OF_SCOPE / URL_SCOPE_ONLY / THIRD_PARTY_OR_UNKNOWN]
    G -->|ACTIVE-AUTHORIZED veya LAB| C
    G -->|BLOCKED| X[Dur: trafik yok]
    C -->|yalnız IN_SCOPE| H[httpx: yönlendirme yok, hız sınırlı]
    H --> R[Sinyaller ve araştırma değeri]
    R --> O[report.json · report.html · review-queue.md]
    O --> T[triage: tek tek okunmuş Nuclei şablonları]
    T --> K[CANDIDATE listesi]
```

## Gereksinimler

- Python 3.11+ ve PyYAML (kurulumla gelir)
- [subfinder](https://docs.projectdiscovery.io/opensource/subfinder/overview) (pasif keşif için)
- ProjectDiscovery [httpx](https://docs.projectdiscovery.io/opensource/httpx/overview) (aktif yoklama için)
- İsteğe bağlı: [nuclei](https://docs.projectdiscovery.io/opensource/nuclei/overview) (`triage` için)

httpx sırasıyla `httpx-pd`, `httpx` ve `httpx-toolkit` adlarıyla aranır. Python'un `httpx` istemcisi aynı
adı kullandığı için araç çalıştırılmadan önce ProjectDiscovery sürümü olduğu doğrulanır; değilse
hata verir. Araçları kendiliğinden kurmaz.

## Kurulum

```bash
git clone https://github.com/Muhammet0-1/LordMs-Recon.git
cd LordMs-Recon
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/lordms-recon --version
```

## Kapsam dosyası

LordMs program-intake şemasını okur. En küçük örnek [`examples/scope-lab.yaml`](examples/scope-lab.yaml),
gerçek programa benzeyen örnek [`examples/scope-program.example.yaml`](examples/scope-program.example.yaml).

```yaml
program: {name: "Example Program", platform: "HackerOne"}
authorization: {status: "AUTHORIZED", basis: "Program policy, 2026-12-08"}
scope:
  in_scope:
    - {type: wildcard, value: "*.example.com"}
    - {type: domain, value: "example.com"}
  out_of_scope:
    - {type: domain, value: "admin.example.com"}
testing:
  automation: "Automated tools allowed at low rate"
  rate_limits: "5 requests per second"
workflow: {status: "READY_FOR_SCOPE_GUARD"}
execution_profile:          # isteğe bağlı, programın kendi sınırları
  max_concurrency: 2
  minimum_interval_seconds: 0.5
```

Desteklenen giriş türleri: `domain`, `wildcard`, `url`, `ip`, `cidr`. Platformu `local`, `lab` veya `ctf`
olan programlar `LAB` durumuyla çalışır.

## Kullanım

**1. Kararı gör, trafik gönderme.** Bu komut hiçbir araç çalıştırmaz:

```bash
lordms-recon scope --scope scope.yaml --active --rate-limit 3 api.example.com admin.example.com
```

```text
Scope decision
State: ACTIVE-AUTHORIZED
Target: Example Program
Decision: PROCEED
Reason: workflow.status=READY_FOR_SCOPE_GUARD
...
IN_SCOPE                 api.example.com     wildcard:*.example.com   ...
OUT_OF_SCOPE             admin.example.com   domain:admin.example.com ...
```

**2. Pasif koşu.** Kapsamdaki joker karakter köklerini subfinder ile keşfeder ve hostları sınıflandırır.
HTTP isteği gönderilmez:

```bash
lordms-recon run --scope scope.yaml
```

**3. Aktif koşu.** Kapı `PROCEED` derse yalnızca `IN_SCOPE` hostları yoklar:

```bash
lordms-recon run --scope scope.yaml --active --rate-limit 3 --threads 2
```

Kendi lab'ında keşif olmadan, belirli host ve portlarla:

```bash
lordms-recon run --scope examples/scope-lab.yaml --no-discovery --host 127.0.0.1:8080 --active --rate-limit 2
```

**4. Triage.** Bitmiş bir koşunun `MEDIUM` ve üstü hedeflerinde, okuduğun şablonları çalıştırır.
Klasör verilirse reddedilir; her şablon ayrı `-t` ile verilir:

```bash
lordms-recon triage recon_example-program/20261208T101500Z --scope scope.yaml --rate-limit 1 -t checks/exposed-swagger.yaml
```

**5. Karşılaştırma, doğrulama, görüntüleme.**

```bash
lordms-recon diff recon_x/20261201T090000Z recon_x/20261208T090000Z --exit-code   # yeni/kaybolan host ve hedefler
lordms-recon verify recon_x/20261208T090000Z
lordms-recon serve recon_x/20261208T090000Z --port 5000   # yalnız 127.0.0.1
```

| Çıkış kodu | Anlamı |
| ---: | --- |
| 0 | Başarılı |
| 1 | `diff --exit-code` değişiklik buldu veya `verify` uyuşmazlık buldu |
| 2 | Kullanım, kapsam dosyası veya araç hatası |
| 3 | Kapsam kapısı durdurdu; trafik gönderilmedi |

## Çıktı

```text
recon_example-program/
├── 20261208T101500Z/
│   ├── run.json            # sürüm, kapsam özeti ve SHA-256, karar, komutlar, araç sürümleri, sayılar
│   ├── SHA256SUMS
│   ├── hosts.json          # her host için kapsam kararı ve gerekçesi
│   ├── passive/subfinder-example.com.txt
│   ├── active/httpx.jsonl  # ham araç çıktısı
│   ├── report.json · report.html · review-queue.md
└── 20261208T103000Z-triage/
    ├── run.json · SHA256SUMS
    ├── nuclei-targets.txt · nuclei.jsonl
    └── candidates.json     # status: CANDIDATE
```

Her sinyal `OBSERVED` (yanıtta görüldü) veya `DERIVED` (gözlemden çıkarıldı) olarak etiketlenir.

| Sinyal | Puan | Kanıt |
| --- | ---: | --- |
| Hostname etiketi: `dev`, `test`, `staging`, `stage`, `uat`, `qa`, `admin`, `api`, `beta`, `internal`, `preprod`, `old` | her biri +15 | OBSERVED |
| HTTP 401 veya 403 | +10 | OBSERVED |
| HTTP 5xx | +20 | OBSERVED |
| Başlıkta `index of` | +30 | OBSERVED |
| Başlıkta `swagger`/`openapi`, `phpmyadmin` | +25 | OBSERVED |
| Başlıkta `graphql`, `jenkins` | +20 | OBSERVED |
| Başlıkta `grafana`, `kibana` | +15 | OBSERVED |
| 403 döndüren `admin` hostname'i | +20 | DERIVED |
| Host dışına yönlendirme (takip edilmedi) | +5 | OBSERVED |
| En az altı örnekte ortalama + 2σ üzerinde içerik uzunluğu | +20 | DERIVED |
| CDN veya CNAME (bilgi amaçlı, kapsam miras almaz) | 0 | OBSERVED |

| Puan | Araştırma değeri |
| ---: | --- |
| 0–19 | LOW |
| 20–39 | MEDIUM |
| 40+ | HIGH |

## 1.x'ten geçiş

| 1.x | 2.0 |
| --- | --- |
| `lordms-recon -d example.com` | `lordms-recon run -d example.com` (pasif) veya `run --scope scope.yaml --active --rate-limit N` |
| `--run-nuclei` | `lordms-recon triage <koşu> -t <şablon> --rate-limit N` |
| `--screenshots` (Gowitness) | Kaldırıldı |
| Flask paneli | `lordms-recon serve <koşu>` (standart kütüphane, yalnız 127.0.0.1) |
| `CRITICAL` / `HIGH` öncelik | `HIGH` / `MEDIUM` / `LOW` araştırma değeri |
| `recon_example.com/report.html` | `recon_<etiket>/<UTC zaman>/report.html` |

## Geliştirme

```bash
.venv/bin/python -m pip install -e .
.venv/bin/python -m unittest discover -s tests -v
```

Testler ağ kullanmaz. `tests/fakes.py`, subfinder, httpx ve nuclei yerine geçen küçük sahte
programlar kurar; bunlar aldıkları argümanları ve stdin'i kaydeder. Böylece testler, örneğin kapsam
dışı bir hostun httpx'e **hiç gönderilmediğini** doğrudan kontrol eder.

## Sorumlu kullanım

Bu aracı yalnızca sahibi olduğun veya açıkça test izni aldığın varlıklarda kullan. Kapsam dosyası
programın yazılı kurallarının yerine geçmez; kapı yalnızca dosyada yazanı uygular. Program metni
belirsizse kısıtlayıcı yorumu seç ve `workflow.status` değerini `NEEDS_REVIEW` bırak.

Güvenlik bildirimi için [SECURITY.md](SECURITY.md), katkı rehberi için [CONTRIBUTING.md](CONTRIBUTING.md).

Bu sürümün tasarımı ve kodu yapay zekâ desteğiyle yazıldı; kapsam kuralları, kabul ölçütleri ve
doğrulama Muhammet'e aittir.

## Lisans

[MIT](LICENSE) © 2026 Muhammet (LordMs)
