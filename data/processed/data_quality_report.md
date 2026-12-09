# Veri kalitesi raporu

Olusturulma zamani: 2026-12-09T11:22:06+00:00

## SBOM ayristirma
- Bilesen sayisi (root dahil): 587
- Ic ice (nested) bilesen: 141
- Kenar sayisi: 969
- Benzersiz PURL: 530
- Birden fazla surumu olan paket adi: 32
- Eksik bom-ref: 0, tekrarli bom-ref: 0, eksik purl: 0
- Tanimsiz dependencies.ref: 0, tanimsiz dependsOn: 0
- Self-loop: 0, temizlenen tekrarli kenar: 0
- `cdx:npm:package:development=true` isaretli ama root'tan erisilebilen bilesen: 22 (SBOM `--omit=dev` ile uretildi; bu paketler sqlite3/node-gyp zinciri uzerinden production grafina bagli oldugu icin tutuldu)

## Graf
- Root'tan erisilemeyip cikarilan dugum: 0
- Dugum: 587, kenar: 969, root'un dogrudan bagimliligi: 53
- Maksimum derinlik: 7, yaprak dugum: 292, dongusuz (DAG): True

## OSV eslestirme
- Sorgulanan benzersiz PURL: 530, OSV sonucu donen: 35
- Benzersiz OSV kaydi: 108, acigi olan dugum: 36, dugum-acik satiri: 113
- Geri cekilmis kayit: 0, surum kontrolunde reddedilen: 0, surum kontrolu yapilamayan: 0

## CVSS
- Benzersiz aciklarin puan kaynagi: {'NVD': 81, 'none': 24, 'OSV': 3}
- Dugum score_status dagilimi: {'none': 550, 'scored': 27, 'unscored': 5, 'partially_scored': 4, 'root': 1}
- Basarisiz NVD istegi: 0
- Puansiz (unscored) kayitlar sifir risk olarak yorumlanmamalidir; ayri grupta raporlanmalidir.

## Kabul kontrolleri
- node_ids_unique: True
- exactly_one_root: True
- edge_endpoints_defined: True
- no_duplicate_edges: True
- no_self_loops: True
- vulnerability_node_ids_defined: True
- cvss_scores_in_0_10: True
- unscored_rows_have_empty_score: True
- unscored_rows_have_source_none: True
