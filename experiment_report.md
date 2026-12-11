# Deneysel Analiz ve Değerlendirme Raporu (`experiment_report.md`)

## 1. Deneysel Kurulum ve Veri Setleri

Bu rapor, **OWASP Juice Shop v20.5.0** gerçek yazılım bağımlılık ağı (`data/processed`) ile ölçeklenebilirlik değerlendirmesi için üretilen sentetik bağımlılık ağları (`data/synthetic`) üzerinde gerçekleştirilen sayısal çözücü, parametre duyarlılığı, yama önceliklendirme ve Monte Carlo deneylerinin sonuçlarını özetler.

* **Gerçek Veri Seti (`juice_shop_v20.5.0`):** 587 düğüm, 969 kenar, döngüsüz yönlü graf (DAG), seyrek sistem matrisi $A = I - \alpha W$ üzerinde $\text{nnz}(A) = 1556$.
* **Sentetik Ölçekleme Veri Setleri:** $N \in \{100, 500, 1000, 5000\}$ boyutlarında, sabit tohumlu (`seed`) tekrar üretilebilir katmanlı DAG yapıları ($\text{nnz} \in \{332, 1703, 3465, 17429\}$).
* **Çözücüler ve Doğrulama:** `sbom_risk.numerical` modülündeki Jacobi, Gauss-Seidel ve SOR iteratif çözücüleri, SciPy `spsolve` doğrudan çözücüsüne karşı tolerans $\text{tol} = 10^{-10}$, başlangıç vektörü $x^{(0)} = 0$, ısınma (`warmup=1`) ve tekrarlı medyan süre ölçümü (`repeats=5`) ile kıyaslanmıştır.
* **Doğrulama Testleri:** Tüm veri, model, çözücü, duyarlılık ve deney modüllerini kapsayan `pytest -v` paketi **51/51 (`PASSED`)** başarıyla geçmiştir.

---

## 2. Çalışma B: Çözücü Performansı ve Ölçeklenebilirlik Benchmark'ı

Gerçek Juice Shop ağı ve sentetik ölçekleme ağları için $\alpha = 0.5$ ve $\omega = 1.0$ ayarında elde edilen yakınsama ve çalışma süresi sonuçları aşağıdadır:

| Veri Seti | $N$ | $\text{nnz}(A)$ | Yöntem | Yakınsadı | İterasyon | Medyan Süre (s) | Bağıl Hata (vs. `spsolve`) |
| :--- | ---: | ---: | :--- | :---: | ---: | ---: | ---: |
| `juice_shop_v20.5.0` | 587 | 1556 | `spsolve_ref` | Evet | 1 | 0.000275 | `0.00e+00` |
| `juice_shop_v20.5.0` | 587 | 1556 | `jacobi` | Evet | 10 | 0.000109 | `4.58e-17` |
| `juice_shop_v20.5.0` | 587 | 1556 | `gauss_seidel` | Evet | 9 | 0.001682 | `6.94e-18` |
| `juice_shop_v20.5.0` | 587 | 1556 | `sor_omega_1.0` | Evet | 9 | 0.001649 | `6.94e-18` |
| `synthetic_n100` | 100 | 332 | `spsolve_ref` | Evet | 1 | 0.000112 | `0.00e+00` |
| `synthetic_n100` | 100 | 332 | `jacobi` | Evet | 11 | 0.000088 | `6.25e-17` |
| `synthetic_n100` | 100 | 332 | `gauss_seidel` | Evet | 8 | 0.000281 | `3.23e-17` |
| `synthetic_n100` | 100 | 332 | `sor_omega_1.0` | Evet | 8 | 0.000284 | `3.23e-17` |
| `synthetic_n500` | 500 | 1703 | `spsolve_ref` | Evet | 1 | 0.000819 | `0.00e+00` |
| `synthetic_n500` | 500 | 1703 | `jacobi` | Evet | 13 | 0.000117 | `1.07e-12` |
| `synthetic_n500` | 500 | 1703 | `gauss_seidel` | Evet | 9 | 0.001404 | `1.05e-11` |
| `synthetic_n500` | 500 | 1703 | `sor_omega_1.0` | Evet | 9 | 0.001416 | `1.05e-11` |
| `synthetic_n1000` | 1000 | 3465 | `spsolve_ref` | Evet | 1 | 0.001831 | `0.00e+00` |
| `synthetic_n1000` | 1000 | 3465 | `jacobi` | Evet | 13 | 0.000191 | `7.62e-12` |
| `synthetic_n1000` | 1000 | 3465 | `gauss_seidel` | Evet | 9 | 0.002790 | `6.29e-12` |
| `synthetic_n1000` | 1000 | 3465 | `sor_omega_1.0` | Evet | 9 | 0.002925 | `6.29e-12` |
| `synthetic_n5000` | 5000 | 17429 | `spsolve_ref` | Evet | 1 | 0.054142 | `0.00e+00` |
| `synthetic_n5000` | 5000 | 17429 | `jacobi` | Evet | 15 | 0.000658 | `1.31e-12` |
| `synthetic_n5000` | 5000 | 17429 | `gauss_seidel` | Evet | 10 | 0.014433 | `7.40e-13` |
| `synthetic_n5000` | 5000 | 17429 | `sor_omega_1.0` | Evet | 10 | 0.014775 | `7.40e-13` |

**Temel Bulgular:**
* **Doğruluk:** Tüm iteratif çözücüler hem gerçek hem de sentetik ağlarda makine duyarlılığına veya tolerans sınırının çok altına ($10^{-11}$–$10^{-18}$) yakınsamıştır.
* **İterasyon vs. Çalışma Süresi:** Gauss-Seidel ve SOR ($\omega = 1.0$) her boyutta Jacobi'den daha az iterasyon gerektirmiştir (gerçek veride 9 vs. 10; $N=5000$'de 10 vs. 15). Buna karşın Jacobi'nin SciPy CSR vektörel matris-vektör çarpımı (`W @ x`) ile çalışması, Python döngüsü içeren sıralı güncellemelere göre belirgin hız avantajı sağlamıştır.
* **Ölçeklenebilirlik:** $N=5000$ düğüme çıkıldığında doğrudan çözücü `spsolve` (`0.054142 s`) belirgin biçimde yavaşlarken Jacobi (`0.000658 s`) yaklaşık **82 kat**, Gauss-Seidel (`0.014433 s`) ise **3.7 kat** daha hızlı tamamlanmıştır.

---

## 3. Çalışma C: Gerçek OWASP Juice Shop Üzerinde SOR $\omega$ Analizi

$\omega \in \{0.5, 0.6, \dots, 1.9\}$ aralığında gerçekleştirilen deneysel tarama sonuçları:

| $\omega$ | Yakınsadı | İterasyon | Medyan Süre (s) | Bağıl Hata (vs. `spsolve`) |
| :---: | :---: | ---: | ---: | ---: |
| 0.5 | Evet | 41 | 0.006192 | `4.12e-11` |
| 0.6 | Evet | 32 | 0.004923 | `2.52e-11` |
| 0.7 | Evet | 25 | 0.003805 | `2.00e-11` |
| 0.8 | Evet | 19 | 0.002953 | `2.79e-11` |
| 0.9 | Evet | 15 | 0.002341 | `5.22e-12` |
| **1.0** | **Evet** | **9** | **0.001373** | **`6.94e-18`** |
| 1.1 | Evet | 15 | 0.002329 | `1.17e-11` |
| 1.2 | Evet | 21 | 0.003128 | `8.96e-12` |
| 1.3 | Evet | 27 | 0.004300 | `2.90e-11` |
| 1.4 | Evet | 37 | 0.006355 | `1.55e-11` |
| 1.5 | Evet | 50 | 0.007655 | `2.06e-11` |
| 1.6 | Evet | 71 | 0.010976 | `2.20e-11` |
| 1.7 | Evet | 110 | 0.016173 | `1.64e-11` |
| 1.8 | Evet | 193 | 0.028807 | `1.89e-11` |
| 1.9 | Evet | 472 | 0.070966 | `2.70e-11` |

**Matematiksel Yorum:** Gerçek OWASP Juice Shop bağımlılık grafı döngüsüz (DAG) olduğu için ağırlık matrisi $W$ nilpotenttir ($\rho(W) = 0$) ve sistem matrisi $A = I - \alpha W$ uygun bir permütasyonla üst/alt üçgensel forma dönüşür. Bu nedenle en hızlı yakınsama klasik Gauss-Seidel'e karşılık gelen **$\omega = 1.0$** değerinde (**9 iterasyon**) elde edilmiştir. $\omega > 1$ (aşırı gevşetme) uygulandığında iterasyon matrisinin spektral yarıçapı $\vert{}1 - \omega\vert{}$ terimi nedeniyle büyüdüğünden yakınsama dramatik biçimde yavaşlamış ve $\omega = 1.9$'da **472 iterasyona** çıkmıştır.

---

## 4. Çalışma E: CVSS vs. Duyarlılık ($\Delta R_j$) Yama Önceliklendirmesi

Gerçek OWASP Juice Shop verisinde 4 paket `9.8`, 4 paket ise `9.1` maksimum CVSS skorunda eşitlenmektedir. Tekrar üretilebilir ve tartışmasız bir karşılaştırma sağlamak amacıyla **CVSS sıralamasında sabit eşitlik bozma kuralı** olarak `cvss_max` azalan, eşitlik durumunda `node_id` alfabetik artan sıralama kullanılmıştır.

### 4.1. İlk $k \in \{1, 3, 5\}$ Paket Yamalandığında Kök Riski Azaltımı ($\alpha = 0.5$, $R_0 = 0.098370$)

| Strateji | Yamalanan Paket ($k$) | Başlangıç Riski ($R_0$) | Yama Sonrası Risk ($R_k$) | Risk Azaltımı (%) |
| :--- | :---: | ---: | ---: | ---: |
| CVSS Sıralaması | 1 | 0.098370 | 0.093748 | %4.70 |
| CVSS Sıralaması | 3 | 0.098370 | 0.082191 | %16.45 |
| CVSS Sıralaması | 5 | 0.098370 | 0.080860 | %17.80 |
| **Duyarlılık ($\Delta R_j = b_j s_j$)** | **1** | **0.098370** | **0.089122** | **%9.40** |
| **Duyarlılık ($\Delta R_j = b_j s_j$)** | **3** | **0.098370** | **0.071292** | **%27.53** |
| **Duyarlılık ($\Delta R_j = b_j s_j$)** | **5** | **0.098370** | **0.057141** | **%41.91** |

### 4.2. İki Stratejinin Seçtiği İlk 5 Paket

| Sıra | CVSS Stratejisi (CVSS / $\Delta R_j$) | Duyarlılık Stratejisi (CVSS / $s_j$ / $\Delta R_j$) |
| :---: | :--- | :--- |
| 1 | `jsonwebtoken@0.1.0` (9.8 / 0.004623) | `zod@4.4.3` (7.5 / 0.012331 / 0.009248) |
| 2 | `handlebars@4.7.9` (9.8 / 0.002311) | `jsonwebtoken@0.4.0` (9.8 / 0.009434 / 0.009245) |
| 3 | `jsonwebtoken@0.4.0` (9.8 / 0.009245) | `express-jwt@0.1.3` (9.1 / 0.009434 / 0.008585) |
| 4 | `undici@5.29.0` (9.8 / 0.000258) | `compression@1.8.1` (7.5 / 0.009434 / 0.007075) |
| 5 | `crypto-js@3.3.0` (9.1 / 0.001073) | `js-yaml@3.15.0` (7.5 / 0.009434 / 0.007075) |

**Temel Bulgu:** İlk 5 paketin yamalanmasında duyarlılık tabanlı önceliklendirme kök riskini **%41.91** azaltırken, saf CVSS sıralaması **%17.80** azaltımda kalmıştır (**2.35 kat** daha yüksek etki). Özellikle `undici@5.29.0` (CVSS 9.8) bağımlılık zincirinde derinde kaldığı için kök riskine etkisi ihmal edilebilir düzeydeyken (`0.000258`), yalnızca `7.5` CVSS skoruna sahip `zod@4.4.3` yüksek topolojik duyarlılığı (`s_j = 0.012331`) sayesinde en kritik 1. paket olarak öne çıkmıştır.

---

## 5. Çalışma D: Monte Carlo Parametre Belirsizliği Analizi

Parametre varsayımlarının kararlılığını test etmek amacıyla `seed = 42` ile **200 Monte Carlo simülasyonu** koşturulmuş; her koşuda $\alpha \sim \text{Uniform}(0.1, 0.9)$ ve ham kenar ağırlıkları $w_{ij} \sim \text{Uniform}(0.5, 1.5)$ (satır bazında normalize) örneklenmiştir.

* **Temel Kök Riski ($\alpha=0.5$, eşit ağırlık):** `0.098370`
* **Monte Carlo Kök Riski Dağılımı:** Ortalama `0.104225` ($\pm 0.062078$), Min `0.015279`, Maks `0.273628`
* **Spearman Sıralama Korelasyonu (vs. Temel Sıralama):** Ortalama **`0.9566`** ($\pm 0.0146$), En Düşük **`0.9125`**

### İlk 5'e Girme Sıklığı En Yüksek 8 Paket

| Paket | Sürüm | CVSS | Temel Sıra | Ort. Sıra | İlk 5 Sayısı (/200) | İlk 5 Sıklığı | Ort. $\Delta R_j$ |
| :--- | :--- | ---: | :---: | ---: | ---: | ---: | ---: |
| `zod` | 4.4.3 | 7.5 | 1 | 3.29 | 162 | %81.0 | 0.009753 |
| `jsonwebtoken` | 0.4.0 | 9.8 | 2 | 3.45 | 153 | %76.5 | 0.009412 |
| `express-jwt` | 0.1.3 | 9.1 | 3 | 4.11 | 152 | %76.0 | 0.008656 |
| `sanitize-html` | 1.4.2 | 7.5 | 7 | 6.41 | 98 | %49.0 | 0.006925 |
| `compression` | 1.8.1 | 7.5 | 4 | 6.13 | 96 | %48.0 | 0.007131 |
| `multer` | 2.4.0 | 7.5 | 6 | 6.32 | 86 | %43.0 | 0.007004 |
| `js-yaml` | 3.15.0 | 7.5 | 5 | 6.48 | 83 | %41.5 | 0.006955 |
| `notevil` | 1.3.3 | 6.5 | 8 | 7.95 | 59 | %29.5 | 0.005948 |

**Temel Bulgu:** Kök riskinin mutlak değeri $\alpha$ parametresine bağlı olarak geniş bir aralıkta (`0.015–0.274`) değişse de yama önceliklendirme sıralaması son derece kararlıdır ($\bar{\rho}_s = 0.9566$). İlk üç paket (`zod@4.4.3`, `jsonwebtoken@0.4.0`, `express-jwt@0.1.3`) tüm rastgele senaryoların **%76–%81**'inde ilk 5'te kalmıştır.

---

## 6. Üretilen Görsellerin Özeti (`results/figures/`)

1. `01_convergence_curves.png` — Jacobi, Gauss-Seidel ve SOR ($\omega=1.0$) yöntemlerinin iterasyon başına logaritmik bağıl artık yakınsama eğrileri.
2. `02_runtime_comparison.png` — Gerçek ve sentetik sistemlerde çözücülerin medyan çalışma süresi karşılaştırması.
3. `03_iteration_comparison.png` — Ağ büyüklüğüne göre Jacobi, Gauss-Seidel ve SOR iterasyon sayıları.
4. `04_sor_omega_performance.png` — Gerçek Juice Shop grafında $\omega \in [0.5, 1.9]$ için iterasyon ve süre eğrisi ($\omega=1.0$ optimum noktası).
5. `05_scaling_runtime.png` — $N \in \{100, 500, 1000, 5000\}$ boyunca `spsolve` vs. iteratif çözücü ölçekleme grafiği.
6. `06_alpha_risk_index.png` — Risk yayılım katsayısı $\alpha \in [0.1, 0.9]$ arttıkça kök riskinin