# Veri hattı — Eren Yayla (`feature/data-pipeline`)

OWASP Juice Shop v20.5.0'ın CycloneDX SBOM'undan bağımlılık grafiğini çıkarır, OSV ile güvenlik açıklarını eşler, NVD/OSV'den CVSS v3.x puanlarını ekler ve ortak veri sözleşmesine (`PROJECT_SPEC.md` §3) uygun üç CSV üretir.

```text
SBOM (CycloneDX JSON) ──► sbom_parser ──► dependency_graph ──► osv_client ──► cvss_enricher ──► data/processed/*.csv
                                                                     │                │
                                                              data/raw/osv/     data/raw/nvd/   (ham yanıt önbelleği)
```

## Kurulum

Python 3.12, proje kök klasöründen:

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows (cmd)   |   source .venv/bin/activate  (Linux/macOS)
pip install pandas networkx matplotlib scipy requests cvss pytest
```

İsteğe bağlı: NVD API anahtarı istekleri hızlandırır (30 sn'de 5 yerine 50 istek). Anahtar koda yazılmaz, ortam değişkeninden okunur:

```bash
set NVD_API_KEY=anahtariniz      # Windows (cmd)   |   export NVD_API_KEY=...  (Linux/macOS)
```

## Çalıştırma

Tüm hat (önbellek doluysa internete çıkmaz, birkaç saniye sürer):

```bash
python src/sbom_risk/ingestion/pipeline.py
```

Adım adım:

| Komut | Ne yapar |
|---|---|
| `python src/sbom_risk/ingestion/sbom_parser.py` | SBOM'u ayrıştırır, veri kalitesi özetini yazar |
| `python src/sbom_risk/graph/dependency_graph.py` | Grafı kurar, bütünlük testleri, iki ağ görseli |
| `python src/sbom_risk/ingestion/osv_client.py` | OSV sorguları + sürüm doğrulama (ilk çalıştırma ~1–3 dk) |
| `python src/sbom_risk/ingestion/cvss_enricher.py` | NVD/OSV CVSS puanları (anahtarsız ilk çalıştırma ~12 dk) |
| `python -m pytest tests/test_sbom.py -v` | 28 test (yalnız sentetik fixture, ağ yok) |

## Modüller ve fonksiyonlar

| Dosya | Ana fonksiyonlar |
|---|---|
| `ingestion/sbom_parser.py` | `parse_sbom(path) -> (components_df, edges_df, report)` |
| `graph/dependency_graph.py` | `build_dependency_graph(components_df, edges_df) -> nx.DiGraph`, `keep_reachable_from_root(G) -> (G, removed)`, `validate_graph(G)`, `graph_summary(G)`, `plot_full_graph`, `plot_root_neighborhood`, `plot_vulnerable_graph` |
| `ingestion/osv_client.py` | `fetch_osv_vulnerabilities(components_df, raw_dir, refresh, session) -> (matches_df, records, report)`, `is_version_affected(record, name, version)` |
| `ingestion/cvss_enricher.py` | `score_vulnerability(record, nvd_lookup)`, `NvdClient`, `build_vulnerabilities_table(...)`, `build_nodes_table(...)` |
| `ingestion/pipeline.py` | `run()` → CSV'ler, veri kalitesi raporu, açıklı-paket görseli |

## Girdi

- `data/raw/sbom/juice-shop-server.cdx.json` — `npm run sbom` (`cyclonedx-npm --omit=dev`, CycloneDX 1.6)
- `data/raw/source_metadata.json` — commit, Node/npm sürümleri, lockfile ve SBOM SHA-256

## Çıktılar

| Dosya | Satır | Not |
|---|---|---|
| `data/processed/nodes.csv` | 587 | `node_id` = CycloneDX `bom-ref`; `cvss_max` 0–10 (normalize edilmez), puan yoksa boş |
| `data/processed/edges.csv` | 969 | Yön: `dependent_id -> dependency_id` (CycloneDX doğal yönü) |
| `data/processed/vulnerabilities.csv` | 113 | Her düğüm–OSV kaydı eşleşmesi bir satır; `aliases` JSON dizi metni |
| `data/processed/data_quality_report.md` / `.json` | — | Ayrıştırma, graf, OSV ve CVSS kontrolleri |
| `results/figures/dependency_graph_*.png` | 3 görsel | Tam ağ, root'un 53 doğrudan bağımlılığı, açıklı paketler |
| `data/raw/osv/`, `data/raw/nvd/` | — | Değiştirilmemiş ham API yanıtları (tekrar üretilebilirlik için) |

Örnek satırlar:

```csv
# nodes.csv
node_id,name,version,purl,is_root,cvss_max,vulnerability_count,scored_vulnerability_count,unscored_vulnerability_count,score_status
juice-shop@20.5.0,juice-shop,20.5.0,pkg:npm/juice-shop@20.5.0,true,,0,0,0,root
juice-shop@20.5.0|jsonwebtoken@0.4.0,jsonwebtoken,0.4.0,pkg:npm/jsonwebtoken@0.4.0,false,9.8,4,4,0,scored

# edges.csv
dependent_id,dependency_id
juice-shop@20.5.0,juice-shop@20.5.0|@ai-sdk/openai-compatible@2.0.63

# vulnerabilities.csv
node_id,osv_id,aliases,cvss_version,cvss_base_score,cvss_vector,score_source,score_status
juice-shop@20.5.0|compression@1.8.1,GHSA-vc2v-76pw-4v95,"[""CVE-2026-87776""]",3.1,7.5,CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H,NVD,scored
```

## Sonuç özeti (2026-12-09)

- 587 düğüm (root dahil), 969 kenar, root'un 53 doğrudan bağımlılığı, maksimum derinlik 7, 292 yaprak, döngü yok (DAG).
- 530 benzersiz PURL sorgulandı → 35 pakette 108 benzersiz OSV kaydı → 36 düğümde 113 eşleşme. Sürüm doğrulamasında reddedilen: 0.
- Benzersiz açıkların puan kaynağı: NVD 81, OSV vektörü 3, puansız 24.
- Düğüm `score_status`: none 550, scored 27, partially_scored 4, unscored 5, root 1.
- En yüksek `cvss_max` (9.8): jsonwebtoken 0.1.0 ve 0.4.0, handlebars 4.7.9, undici 5.29.0.

## Uygulama kararları

- **Kimlik:** `node_id` = `bom-ref`. Aynı paket/sürüm birden fazla yolda kuruluysa (aynı PURL, farklı `bom-ref`) ayrı düğümdür; OSV'ye bir kez sorulur, sonuç tüm ilgili düğümlere eşlenir.
- **İç içe bileşenler:** cyclonedx-npm, iç içe `node_modules` paketlerini `components[].components` altına yazar (141 adet); parser bunları özyinelemeli olarak düzleştirir.
- **Paket adı:** Kapsamlı paketlerde `group` + `name` birleştirilir (`@ai-sdk/openai-compatible`); OSV sorgusu tam adla yapılır.
- **Sürüm doğrulama:** OSV `querybatch` sonucu kabul edilmeden önce kaydın `affected.versions` listesi ve `SEMVER`/`ECOSYSTEM` aralıkları (`introduced`/`fixed`/`last_affected`) ile yeniden kontrol edilir. Geri çekilmiş (`withdrawn`) kayıtlar atlanır.
- **CVSS önceliği:** NVD v3.1 (`Primary` tercih) → NVD v3.0 → OSV `CVSS_V3` vektörü (`cvss` kütüphanesi) → `unscored`. CVSS v2/v4 kullanılmaz. NVD ve OSV puanı farklıysa NVD kullanılır ve `score_source` kaydedilir.
- **Puansız kayıtlar:** `cvss_base_score`, `cvss_version`, `cvss_vector` boş; `score_source=none`. `cvss_max` hiçbir zaman 0 ile doldurulmaz.
- **Hata yönetimi:** Timeout (30 sn), 429/5xx (NVD için 403 de) durumunda bekleyerek tekrar deneme; başarısız NVD istekleri rapora yazılır, sessizce atlanmaz.

## Bilinen sınırlılıklar

- 22 bileşen SBOM'da `cdx:npm:package:development=true` olarak işaretli, ancak `sqlite3 → node-gyp` zinciri üzerinden root'tan erişilebildiği için grafta tutuldu (veri kalitesi raporunda listelenir).
- OSV/NVD veritabanları zamanla güncellenir; sonuçlar ham yanıtların indirildiği tarihe (2026-12-09) aittir. Güncel veri için önbellek silinip yeniden çalıştırılmalıdır.
- Bir OSV kaydının birden fazla CVE alias'ı varsa, alias'lar sıralı gezilir ve ilk bulunan v3.1 (yoksa v3.0) puanı kullanılır.
- Puansız 24 açık (5 düğüm tamamen, 4 düğüm kısmen) nicel modele katılamaz; nümerik modelde `b_i = 0` yer tutucusu "risk sıfır" anlamına gelmez ve raporda ayrı grupta gösterilmelidir.