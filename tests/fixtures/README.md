# Test fixtures

Bu klasördeki dosyalar **tamamen sentetiktir**. Gerçek Juice Shop bağımlılıklarını veya gerçek CVE kayıtlarını temsil etmez. Amaç; üç kişinin gerçek SBOM/API çıktısını beklemeden aynı veri sözleşmesi üzerinde geliştirme ve test yapabilmesidir.

## Dosyalar

- `nodes.csv`: 10 düğümlü küçük paket grafiği; root dahil.
- `edges.csv`: CycloneDX yön kuralına uygun `dependent_id -> dependency_id` kenarları.
- `vulnerabilities.csv`: puanlı, kısmen puanlı ve tamamen puansız örnekler.
- `mini-sbom.cdx.json`: aynı grafiğin CycloneDX 1.6 JSON örneği.
- `osv_response_express.json`, `osv_response_qs.json`: OSV client için sentetik API yanıtı örnekleri.
- `nvd_response_cve_fixture_001.json`: NVD CVSS 3.1 zenginleştirme yanıtı örneği.

## Tasarlanan test durumları

1. Root düğümün tek olması ve SBOM `metadata.component` üzerinden bulunması.
2. Birden fazla doğrudan bağımlılığa sahip root ve ara düğümler.
3. Bağımlılığı olmayan yaprak düğümler.
4. Aynı paket adının farklı sürümlerinin farklı `node_id`/PURL ile tutulması (`debug@4.3.4`, `debug@3.2.7`).
5. En az üç farklı CVSS puanına sahip zafiyetli düğüm.
6. Bir düğümde hem puanlı hem puansız zafiyet bulunması (`partially_scored`).
7. Yalnız puansız zafiyeti bulunan düğüm (`unscored`).
8. Zafiyeti olmayan düğüm (`none`).
9. CVSS puanının NVD kaynağından ve OSV fallback kaynağından gelmesi.

## Küçük not

Bu fixture'lardaki CVE/OSV ID'leri ve paket-zafiyet ilişkileri örnek amaçlı uydurulmuştur. Gerçek güvenlik bulgusu olarak raporlanmamalıdır. API testlerinde canlı ağa çıkmak yerine bu JSON yanıtlarını mock olarak kullanın.
