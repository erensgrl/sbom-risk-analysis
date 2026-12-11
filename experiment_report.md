# Deneysel Araştırma Raporu

**Proje:** SBOM Tabanlı Yazılım Bağımlılık Ağlarında Güvenlik Riski Yayılımının Nümerik Analizi ve Duyarlılık Tabanlı Güncelleme Önceliklendirmesi  
**Ders:** MAT353 Nümerik Analiz — İstanbul Medeniyet Üniversitesi Bilgisayar Mühendisliği  
**Kapsam:** Sentetik Veri Ölçekleme, İteratif Çözücü Benchmark'ı, SOR Parametre Analizi, Monte Carlo Kararlılık Analizi ve CVSS–Duyarlılık Önceliklendirme Karşılaştırması

> **Veri Seti Notu:** Bu raporda sunulan tüm sayısal sonuçlar ve grafikler, paralel geliştirme protokolü gereği tekrar üretilebilir sentetik DAG bağımlılık ağları (`data/synthetic/`) ve geçici seyrek çözücü modülü (`tests/mocks/mock_numerical_model.py`) üzerinde elde edilmiştir. Gerçek OWASP Juice Shop v20.5.0 SBOM verisi (`feature/data-pipeline`) ve nihai çözücü modülü (`feature/numerical-model`) entegre edildiğinde aynı deney hattı gerçek veri üzerinde yeniden çalıştırılarak sonuçlar güncellenecektir.

---

## 1. Deneyin Amacı

Bu deneysel çalışmanın temel amacı, yazılım bağımlılık ağlarında güvenlik riski yayılımını modelleyen

$$
A x = b, \qquad A = I - \alpha W
$$

doğrusal denklem sisteminin nümerik çözüm performansını ve duyarlılık tabanlı güncelleme önceliklendirmesinin ($A^T s = e_r$, $\Delta R_j = b_j s_j$) kararlılığını nicel olarak incelemektir. Bu doğrultuda dört araştırma sorusu ele alınmıştır:

1. Jacobi, Gauss-Seidel ve SOR yöntemleri sistem boyutu ($N$) arttıkça doğruluk, iterasyon sayısı ve çalışma süresi açısından doğrudan çözücüye (`scipy.sparse.linalg.spsolve`) kıyasla nasıl ölçeklenmektedir?
2. Simetrik olmayan $A = I - \alpha W$ matrisinde SOR gevşetme parametresi $\omega \in [0.5, 1.9]$ yakınsama hızını nasıl etkilemektedir?
3. Yayılım katsayısı $\alpha$ ve kenar ağırlıklarındaki belirsizlik altında ana uygulama riski ($R_{\text{root}}$) nasıl dağılmakta ve paket öncelik sıralaması ne ölçüde kararlı kalmaktadır?
4. Duyarlılık tabanlı önceliklendirme ($\Delta R_j$), yalnızca CVSS skoruna dayalı önceliklendirmeye kıyasla ana uygulama riskini ne kadar daha fazla azaltmaktadır?

---

## 2. Deney Tasarımı ve Kullanılan Parametreler

Tüm deneyler Python 3.12 ortamında seyrek matris (CSR/CSC) formatı korunarak ve sabit rastgelelik tohumlarıyla (seed) tekrar üretilebilir biçimde yürütülmüştür.

### 2.1. Çalışma A — Sentetik Bağımlılık Ağları

Her biri tek root düğümüne sahip, root'tan %100 erişilebilir, çevrimsiz (DAG), öz-döngüsüz ve seyrek yapıda dört sentetik ağ üretilmiştir (`src/sbom_risk/experiments/synthetic_graphs.py`):

| Veri Seti | Seed | Düğüm ($N$) | Kenar ($E$) | Yoğunluk | En Uzun Yol (Derinlik) | Yaprak Oranı | Skorlu Açıklı Düğüm |
|---|---:|---:|---:|---:|---:|---:|---:|
| `synthetic_n100` | 101 | 100 | 232 | 0.02343 | 11 | %33.00 | 19 |
| `synthetic_n500` | 102 | 500 | 1203 | 0.00482 | 17 | %28.40 | 94 |
| `synthetic_n1000` | 103 | 1000 | 2465 | 0.00247 | 19 | %27.60 | 182 |
| `synthetic_n5000` | 104 | 5000 | 12429 | 0.00050 | 30 | %29.26 | 939 |

### 2.2. Çalışma B & C — Benchmark ve SOR Parametreleri

* **Ana yayılım katsayısı:** $\alpha = 0.5$
* **Başlangıç tahmini ve tolerans:** Tüm yöntemlerde ortak $x^{(0)} = 0$, durma ölçütü $\|b - Ax\|_2 / \|b\|_2 < 10^{-10}$, `max_iter = 100000`.
* **Referans çözüm:** `scipy.sparse.linalg.spsolve`
* **Zamanlama protokolü:** Veri okuma ve matris kurma süreleri hariç tutulmuş; her ölçüm için 1 ısınma çalıştırması ardından 5 tekrarın (SOR taramasında 3 tekrarın) **medyan** süresi raporlanmıştır.
* **Düğüm sıralaması:** Sentetik DAG üretiminde topolojik sıralama $L=0$ durumuna yol açtığı için, gerçek SBOM verisindeki karma düğüm sırasını yansıtmak üzere root dışındaki düğümler deterministik `seed=42` ile permüte edilmiştir.
* **SOR tarama aralığı:** $\omega \in \{0.5, 0.6, \dots, 1.9\}$ (`synthetic_n1000` üzerinde).

### 2.3. Çalışma D & E — Monte Carlo ve Sıralama Karşılaştırması Parametreleri

* **Veri seti:** `synthetic_n1000`
* **Monte Carlo:** $N_{\text{sim}} = 200$, `seed = 42`, $\alpha \sim \text{Uniform}(0.1, 0.9)$, ham kenar ağırlıkları $\text{Uniform}(0.5, 1.5)$ (satır bazında normalize edilmiş), çözücü `spsolve`.
* **CVSS vs. Duyarlılık:** $\alpha = 0.5$, aynı pozitif CVSS aday kümesi üzerinde $k \in \{1, 3, 5\}$ bileşenin başlangıç riski $b_j = 0$ yapılıp $A$ sabit tutularak risk azaltımı hesaplanmıştır:

$$
\text{Reduction}(k) = \frac{R_0 - R_k}{R_0} \times 100
$$

---

## 3. Elde Edilen Sayısal Sonuçlar

### 3.1. Çalışma B & C: Çözücü Performansı ve SOR $\omega$ Analizi

`synthetic_n1000` üzerinde yapılan SOR taramasında en düşük iterasyon sayısını veren en iyi deneysel gevşetme parametresi **$\omega = 1.0$** (Gauss-Seidel) olarak belirlenmiştir. Dört sistem boyutundaki benchmark özeti aşağıdadır (`results/tables/benchmark_scaling.csv`):

| Veri Seti ($N$, `nnz`) | Yöntem | Yakınsama | İterasyon | Medyan Süre (s) | Referansa Göre Bağıl Hata |
|---|---|---:|---:|---:|---:|
| `synthetic_n100` (100, 332) | `spsolve_ref` | Evet | 1 | 0.000107 | `0.00e+00` |
| `synthetic_n100` (100, 332) | `jacobi` | Evet | 11 | 0.000189 | `3.23e-17` |
| `synthetic_n100` (100, 332) | `gauss_seidel` | Evet | 8 | 0.002192 | `2.35e-17` |
| `synthetic_n100` (100, 332) | `sor_omega_1.0` | Evet | 8 | 0.001943 | `2.35e-17` |
| `synthetic_n500` (500, 1703) | `spsolve_ref` | Evet | 1 | 0.000733 | `0.00e+00` |
| `synthetic_n500` (500, 1703) | `jacobi` | Evet | 12 | 0.000266 | `3.81e-11` |
| `synthetic_n500` (500, 1703) | `gauss_seidel` | Evet | 9 | 0.002615 | `1.05e-11` |
| `synthetic_n500` (500, 1703) | `sor_omega_1.0` | Evet | 9 | 0.002807 | `1.05e-11` |
| `synthetic_n1000` (1000, 3465) | `spsolve_ref` | Evet | 1 | 0.001898 | `0.00e+00` |
| `synthetic_n1000` (1000, 3465) | `jacobi` | Evet | 13 | 0.000293 | `7.62e-12` |
| `synthetic_n1000` (1000, 3465) | `gauss_seidel` | Evet | 9 | 0.003244 | `6.29e-12` |
| `synthetic_n1000` (1000, 3465) | `sor_omega_1.0` | Evet | 9 | 0.003211 | `6.29e-12` |
| `synthetic_n5000` (5000, 17429) | `spsolve_ref` | Evet | 1 | 0.052080 | `0.00e+00` |
| `synthetic_n5000` (5000, 17429) | `jacobi` | Evet | 14 | 0.001251 | `1.41e-11` |
| `synthetic_n5000` (5000, 17429) | `gauss_seidel` | Evet | 9 | 0.007063 | `8.23e-11` |
| `synthetic_n5000` (5000, 17429) | `sor_omega_1.0` | Evet | 9 | 0.007047 | `8.23e-11` |

### 3.2. Çalışma E: CVSS ve Duyarlılık Sıralaması Karşılaştırması

`synthetic_n1000` ağında temel ana uygulama riski $R_0 = 0.141769$ olarak ölçülmüştür (`results/tables/cvss_vs_sensitivity_reduction.csv`):

| Strateji | Güncellenen Paket ($k$) | Başlangıç Riski ($R_0$) | Güncelleme Sonrası ($R_k$) | Risk Azaltımı (%) |
|---|---:|---:|---:|---:|
| CVSS Sıralaması | 1 | 0.141769 | 0.141081 | %0.49 |
| CVSS Sıralaması | 3 | 0.141769 | 0.140825 | %0.67 |
| CVSS Sıralaması | 5 | 0.141769 | 0.127159 | %10.31 |
| Duyarlılık ($\Delta R_j$) | 1 | 0.141769 | 0.129015 | **%9.00** |
| Duyarlılık ($\Delta R_j$) | 3 | 0.141769 | 0.110433 | **%22.10** |
| Duyarlılık ($\Delta R_j$) | 5 | 0.141769 | 0.094077 | **%33.64** |

### 3.3. Çalışma D: Monte Carlo Simülasyonu ($N_{\text{sim}}=200$, `seed=42`)

* **Temel deterministik risk ($\alpha = 0.5$):** $R_{\text{root}} = 0.141769$
* **Monte Carlo $R_{\text{root}}$ dağılımı:** Ortalama $= 0.184144$, Standart Sapma $= 0.150127$, Minimum $= 0.015523$, Maksimum $= 0.551469$
* **Temel sıralamayla Spearman korelasyonu:** Ortalama $= 0.975331$, Standart Sapma $= 0.010975$, Minimum $= 0.936903$

Simülasyonlarda ilk 5'e en sık giren ilk 5 bileşen (`results/tables/mc_package_summary.csv`):

| Düğüm | CVSS | Temel Sıra | Ortalama Sıra | İlk 5 Sayısı (200'de) | İlk 5 Sıklığı | Ortalama $\Delta R_j$ |
|---|---:|---:|---:|---:|---:|---:|
| `syn_00031` | 9.8 | 1 | 2.635 | 184 | %92.0 | 0.012681 |
| `syn_00040` | 8.6 | 3 | 4.960 | 130 | %65.0 | 0.009185 |
| `syn_00005` | 8.3 | 2 | 4.760 | 124 | %62.0 | 0.009660 |
| `syn_00035` | 7.6 | 4 | 5.700 | 109 | %54.5 | 0.008570 |
| `syn_00023` | 7.3 | 5 | 6.630 | 86 | %43.0 | 0.007860 |

---

## 4. Grafiklerin Bilimsel Yorumu

Üretilen 9 grafik (`results/figures/synthetic/01_*.png` – `09_*.png`) aşağıdaki nümerik ve yapısal bulguları desteklemektedir:

1. **Yakınsama Eğrileri (`01_convergence_curves.png`):** Tüm iteratif yöntemler $10^{-10}$ toleransına logaritmik olarak hızlı ve monoton biçimde inmektedir. Gauss-Seidel (9 iterasyon), her adımda güncellenen bileşenleri hemen kullandığı için Jacobi'ye (13 iterasyon) göre daha dik bir yakınsama eğimi sergiler.
2. **Çalışma Süresi Karşılaştırması (`02_runtime_comparison.png`):** `synthetic_n1000` boyutunda seyrek matris-vektör çarpımına dayanan Jacobi (`0.29 ms`), daha fazla iterasyon yapmasına rağmen her adımda üçgensel sistem çözen Gauss-Seidel/SOR'dan (`3.24 ms`) ve doğrudan çözücüden (`1.90 ms`) daha hızlıdır. Bu durum, iterasyon sayısının tek başına çalışma süresini belirlemediğini, iterasyon başına hesaplama maliyetinin kritik olduğunu gösterir.
3. **İterasyon Sayısı Karşılaştırması (`03_iteration_comparison.png`):** Sistem boyutu 50 kat artarken ($N=100 \to 5000$) Jacobi iterasyon sayısı yalnızca 11'den 14'e, Gauss-Seidel ise 8'den 9'a çıkmıştır. Bunun temel nedeni, $\alpha = 0.5$ seçimiyle matrisin güçlü köşegen baskın yapısını koruyarak yakınsama hızının sistem boyutundan büyük ölçüde bağımsız kalmasıdır.
4. **SOR $\omega$ Performansı (`04_sor_omega_performance.png`):** Sentetik DAG ağlarında $W$ matrisi permütasyonla kesin üst üçgensel bir matrise benzer olduğundan spektral yarıçapı $\rho(W)=0$'dır. Bu nedenle aşırı gevşetme ($\omega > 1$) yakınsamayı hızlandırmak yerine bozmakta, en iyi deneysel performans $\omega = 1.0$'da elde edilmektedir. Gerçek SBOM ağında döngüsel bağımlılıklar bulunması halinde $\omega$ davranışı yeniden test edilecektir.
5. **Sistem Büyüklüğüne Göre Süre Ölçeklenmesi (`05_scaling_runtime.png`):** Log-log ölçekte `spsolve` $N=100$'de en hızlı yöntem iken, $N=5000$'de LU ayrıştırmasındaki dolum (fill-in) etkisiyle `52.08 ms`'ye yükselmektedir. Buna karşılık seyrek Jacobi `1.25 ms` (yaklaşık 41 kat hızlı) ve Gauss-Seidel `7.06 ms` (yaklaşık 7 kat hızlı) ile neredeyse doğrusal ölçeklenme sergiler.
6. **$\alpha$ Parametresine Göre Risk İndeksi (`06_alpha_risk_index.png`):** $\alpha$ arttıkça alt katmanlardaki güvenlik açıklarının köke (root) aktarılma katsayısı büyüdüğünden $R_{\text{root}}$ doğrusal olmayan (dışbükey) bir artış gösterir.
7. **CVSS ve Duyarlılık Risk Azaltımı (`07_cvss_vs_sensitivity_reduction.png`):** Yalnızca en yüksek CVSS skoruna sahip paketi güncellemek, o paket ağın çok derin bir katmanında yer alıyorsa ana uygulama riskini neredeyse hiç etkilememektedir (%0.49). Duyarlılık analizi ($\Delta R_j = b_j s_j$) hem açık şiddetini hem de topolojik erişim etkisini birleştirdiği için ilk 1 pakette %9.00, ilk 5 pakette %33.64 azaltım sağlayarak CVSS sıralamasının (%10.31) üç katından fazla verim üretmektedir.
8. **Monte Carlo Risk Dağılımı (`08_monte_carlo_risk_distribution.png`):** $\alpha \sim U(0.1, 0.9)$ aralığındaki değişim $R_{\text{root}}$ değerini sağa çarpık geniş bir banda yaymaktadır (`0.0155` – `0.5515`). Bu, mutlak risk skorunun seçilen $\alpha$ varsayımına yüksek düzeyde duyarlı olduğunu gösterir.
9. **İlk 5'e Girme Sıklığı (`09_monte_carlo_top5_frequency.png`):** Mutlak risk değerindeki geniş dağılıma karşın, ortalama `0.9753` Spearman korelasyonu ve `syn_00031` paketinin simülasyonların %92'sinde ilk 5'te yer alması, önceliklendirme kararının parametre belirsizliğine karşı yüksek kararlılık taşıdığını göstermektedir.

---

## 5. Sınırlılıklar ve Gelecek Adımlar

* **Sentetik veri sınırlılığı:** Bu aşamadaki sonuçlar çevrimsiz sentetik DAG verilerine aittir; gerçek OWASP Juice Shop v20.5.0 SBOM ağında döngüsel bağımlılıklar ve farklı derece dağılımları bulunabilir.
* **Geçici çözücü kullanımı:** Benchmark ölçümleri `tests/mocks/mock_numerical_model.py` ile yapılmıştır. `feature/numerical-model` dalındaki nihai çözücüler teslim edildiğinde çalışma süreleri ve yakınsama eğrileri yeniden ölçülecektir.
* **Model varsayımları:** Paket güncellemesi, ilgili düğümün başlangıç riskinin sıfırlanması ($b_j = 0$) ve bağımlılık grafının ($A$) sabit kalması şeklinde modellenmiştir; gerçek dünyada sürüm yükseltmesi bağımlılık ağacını değiştirebilir.
* **CVSS yorumu:** CVSS v3.x Base Score bir şiddet göstergesidir; saldırı olasılığı olarak yorumlanmamıştır.