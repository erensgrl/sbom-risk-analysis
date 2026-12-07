# SBOM Tabanlı Yazılım Bağımlılık Ağlarında Güvenlik Riski Yayılımının Nümerik Analizi

> **Amaç:** Üç kişilik ekibin paralel geliştirme yapabilmesi için ortak kapsamı, veri sözleşmelerini, matematiksel modeli, fonksiyon arayüzlerini, test kurallarını ve entegrasyon akışını sabitlemek.
>
> **Önemli:** `tests/fixtures/` altındaki bütün veriler yapay/sentetiktir. Gerçek OWASP Juice Shop SBOM'u veya gerçek zafiyet kayıtları değildir. Birim testleri ve paralel geliştirme içindir.

## 1. Proje amacı ve kapsam

Bu çalışma, bir npm uygulamasının CycloneDX SBOM'undan elde edilen bağımlılık grafiğinde, bilinen ve CVSS v3.x puanı bulunan zafiyetlerin başlangıç risk sinyallerini doğrusal bir yayılım modeliyle incelemeyi; kök uygulama riskine duyarlılığı hesaplamayı ve güncelleme/inceleme önceliği üretmeyi amaçlar.

Çalışma **gerçek dünyadaki istismar olasılığını veya güncelleme sonrası riski doğrudan ölçmez**. Sonuçlar, açıkça belirtilen varsayımlara dayanan model tabanlı bir önceliklendirme göstergesidir.

### Dahil olanlar

- OWASP Juice Shop `v20.5.0` sürümünün npm sunucu/production bağımlılıkları.
- Kök `package-lock.json` temel alınarak üretilen CycloneDX JSON SBOM.
- OSV üzerinden paket/sürüm eşleşmesiyle zafiyet bulma.
- OSV kayıtlarındaki CVE/GHSA benzeri alias'lar üzerinden NVD CVSS zenginleştirmesi.
- CVSS v3.1, yoksa v3.0; NVD'de uygun puan yoksa OSV `CVSS_V3` vektöründen puan.
- Bağımlılık grafiği, seyrek ağırlık matrisi, risk çözümü, duyarlılık, önceliklendirme, çözücü karşılaştırması ve Monte Carlo analizi.

### Hariç olanlar

- Frontend bağımlılıklarının bu veri kümesine katılması.
- CVSS v4.x puanlarının ana skora katılması.
- Zafiyetin istismar edilebilirliğini, çalışma zamanı erişilebilirliğini veya gerçek saldırı olasılığını ölçtüğümüz iddiası.
- Bir paketi güncelledikten sonra gerçek SBOM/topoloji değişimini yeniden üretmek. Güncelleme karşılaştırması, ana modelde grafiği sabit tutup yalnız ilgili başlangıç risk sinyalini kaldıran yaklaşık senaryodur.

## 2. Veri kümesi ve yeniden üretilebilirlik

### 2.1 Hedef veri kümesi

- Proje: OWASP Juice Shop.
- Hedef sürüm etiketi: `v20.5.0`.
- Kaynak: kök `package-lock.json` ve sunucu/production bağımlılık kapsamı.
- SBOM: CycloneDX JSON.
- Önceki planlama notlarında belirtilen araç hedefleri: Node.js 24.x ve CycloneDX NPM 4.2.1; SBOM oluşturma komutu olarak proje içindeki `npm run sbom` planlanmıştır.

**Uygulama notu:** Gerçek veri alımı başında Git etiketinin çözümlendiği commit'i (`git rev-parse v20.5.0^{commit}`), Node/npm sürümlerini, SBOM üretim komutunu ve kullanılan CycloneDX aracının gerçek sürümünü `data/raw/source_metadata.json` içine kaydedin. Önceden not edilmiş kısa commit hash'ini doğrulamadan sabit gerçek olarak kullanmayın. SBOM komutunun ve script tanımının hedef sürümde gerçekten bulunduğunu kontrol edin.

### 2.2 Kaynak dosyaları

Beklenen gerçek veri düzeni:

```text
 data/
 ├── raw/
 │   ├── source_metadata.json
 │   ├── sbom/juice-shop-server.cdx.json
 │   ├── osv/
 │   └── nvd/
 └── processed/
     ├── nodes.csv
     ├── edges.csv
     └── vulnerabilities.csv
```

Ham API yanıtları değiştirilmeden saklanmalı; dönüştürülmüş alanlar `processed/` altında üretilmelidir. İstek zamanı, endpoint/sorgu, araç sürümü ve başarısız istek bilgileri mümkün olduğunda metadata veya loglarda tutulmalıdır.

## 3. Ortak veri sözleşmesi

Aşağıdaki sütun isimleri, sıraları ve anlamları ekip onayı olmadan değiştirilmemelidir. Python tarafında `node_id` her zaman string olarak ele alınmalıdır.

### 3.1 `nodes.csv`

| Sütun | Tür | Açıklama |
|---|---|---|
| `node_id` | string | CycloneDX `bom-ref`; grafikteki benzersiz düğüm kimliği. |
| `name` | string | Paket/uygulama adı. |
| `version` | string | Tam sürüm metni; sayısal sürüme çevrilmez. |
| `purl` | string | Package URL; varsa paket/sürüm eşleştirmesinde kullanılır. |
| `is_root` | bool | Kök uygulama düğümünü işaretler. Veri kümesinde tam bir root beklenir. |
| `cvss_max` | float veya boş | Düğümde puanı bulunan zafiyetler arasındaki en yüksek CVSS v3.x Base Score. Hiç puan yoksa boş bırakılır. |
| `vulnerability_count` | int | Eşleşen toplam zafiyet kaydı sayısı. |
| `scored_vulnerability_count` | int | CVSS v3.x Base Score bulunabilen zafiyet sayısı. |
| `unscored_vulnerability_count` | int | Uygun CVSS v3.x puanı bulunamayan zafiyet sayısı. |
| `score_status` | enum | `root`, `none`, `scored`, `partially_scored`, `unscored`. |

`score_status` kuralları:

- `root`: kök uygulama.
- `none`: zafiyet kaydı yok.
- `scored`: zafiyet kaydı var ve tüm eşleşen kayıtlar puanlanmış.
- `partially_scored`: en az bir puanlı ve en az bir puansız zafiyet var.
- `unscored`: zafiyet kaydı var, fakat hiçbirinde uygun CVSS v3.x puanı yok.

`cvss_max` boş değerini `0` olarak CSV'ye yazmayın. Bu ayrım, “puanı bilinmiyor” ile “puanı sıfır” anlamlarını karıştırmamak için zorunludur.

### 3.2 `edges.csv`

| Sütun | Tür | Açıklama |
|---|---|---|
| `dependent_id` | string | Başka pakete bağımlı olan düğümün ID'si. |
| `dependency_id` | string | Bağımlılık olarak kullanılan düğümün ID'si. |

**Yön kuralı:** CycloneDX `dependencies` girdisinde `ref` alanı `dependent_id`, `dependsOn` listesindeki her eleman `dependency_id` olur. Yani ok yönü `dependent -> dependency` şeklindedir. Tüm ekip bu yönü aynen korumalıdır.

Her iki uç da `nodes.csv` içinde bulunmalıdır. Aynı yönlü kenar bir kez yer almalıdır. Self-loop beklenmez; görülürse sessizce yok saymak yerine veri hatası olarak raporlanmalıdır.

### 3.3 `vulnerabilities.csv`

| Sütun | Tür | Açıklama |
|---|---|---|
| `node_id` | string | Zafiyetin eşleştiği paket düğümünün ID'si. |
| `osv_id` | string | OSV kayıt kimliği. |
| `aliases` | string | Alias listesi; JSON dizi metni olarak saklanır. |
| `cvss_version` | string veya boş | `3.1`, `3.0` veya puan yoksa boş. |
| `cvss_base_score` | float veya boş | CVSS v3.x Base Score, 0.0–10.0. |
| `cvss_vector` | string veya boş | Kullanılan CVSS v3.x vektörü. |
| `score_source` | enum | `NVD`, `OSV`, `none`. |
| `score_status` | enum | `scored` veya `unscored`. |

Zafiyet seviyesinde puan yoksa `cvss_base_score`, `cvss_version` ve `cvss_vector` boş; `score_source=none`, `score_status=unscored` olmalıdır. Bir zafiyete birden fazla kaynaktan farklı puan gelirse bu sözleşmedeki kaynak önceliği uygulanmalı ve seçilen kaynak kaydedilmelidir.

## 4. Zafiyet eşleştirme ve CVSS kuralları

1. OSV sorgusu paket ekosistemi, adı ve **tam sürüm** üzerinden yapılır. Sadece paket adına bakarak zafiyet atamayın.
2. OSV'nin ilgili sürüm için döndürdüğü kayıtlar saklanır; eşleşme kararında OSV'nin `affected`/sürüm aralığı bilgisi dikkate alınır.
3. CVE alias mevcutsa NVD'den CVE kaydı aranır.
4. NVD'de önce CVSS 3.1, yoksa CVSS 3.0 Base Score kullanılır.
5. NVD'de uygun v3.x puanı bulunamazsa OSV içindeki `CVSS_V3` vektörü varsa ondan puan elde edilir.
6. Uygun v3.x skoru yoksa kayıt `unscored` kalır. CVSS v4 puanı, v3.x yokluğunu doldurmak için kullanılmaz.
7. Paket için `cvss_max`, puanlanmış zafiyetlerin en yüksek v3.x Base Score değeridir. `vulnerability_count` puanlı ve puansız tüm eşleşen kayıtları kapsar.

### Puanı olmayan zafiyetlerin modelde ele alınması

Lineer çözücü sayısal bir `b` vektörü gerektirir. Bu nedenle yalnızca sayısal modelin kurulabilmesi için, puanı olmayan düğümlerin model girişindeki `b_i` değeri **0 sayısal placeholder** olarak tutulabilir; ancak bu değer “risk sıfır” demek değildir. Kaynak tabloda `cvss_max` boş ve `score_status=unscored` olarak kalmalıdır. Bu düğümler sonuç raporunda “nicel puanı belirlenemeyen / manuel inceleme gerektiren” ayrı bir grupta gösterilmeli ve düşük risk diye sıralanmamalıdır.

`partially_scored` düğümlerde `b_i`, puanlanabilen kayıtların maksimumundan hesaplanır; puansız kayıtların varlığı ayrıca raporlanır. Bu yaklaşımın puansız kayıtların riskini nicel modele dahil etmediği sınırlılık bölümünde açıkça belirtilmelidir.

## 5. Matematiksel model

### 5.1 Düğüm sırası ve başlangıç risk vektörü

Tüm matris ve vektörlerde satır/düğüm sırası tek bir `node_ids` listesiyle sabitlenir. `node_ids[k]`, `A` matrisinin `k` numaralı satır/sütununa ve `b[k]` elemanına karşılık gelir.

Her düğüm için başlangıç puanı:

\[
 b_i = \frac{\max\{CVSS_v : v \in V_i,\; CVSS_v\text{ mevcut}
\}}{10}
\]

Hiç puanlı zafiyeti olmayan düğüm için sayısal model placeholder'ı `b_i=0` kullanılır; bunun unscored işaretini ortadan kaldırmasına izin verilmez.

### 5.2 Ağırlık matrisi

`d_i`, i düğümünün doğrudan bağımlılık sayısı olsun. Ana deneyde:

\[
 W_{ij}=\begin{cases}
 1/d_i, & i\text{ düğümü }j\text{ düğümüne bağımlıysa ve }d_i>0\\
 0, & \text{diğer durumlarda}
 \end{cases}
\]

Buna göre bağımlılık sayısı sıfır olan düğümün W satırı tamamen sıfırdır. W satır toplamı, bağımlılığı olan düğümlerde 1; olmayanlarda 0 olur.

### 5.3 Risk denklemi

\[
 x=b+\alpha Wx,\qquad A=I-\alpha W,\qquad Ax=b
\]

Ana deney parametresi `alpha=0.5` olarak kullanılır. Geçerli ana model aralığı `0 <= alpha < 1`'dir. `W` negatif olmayan ve satır toplamları en fazla 1 olan bir matris olduğundan `rho(alpha W) < 1`; dolayısıyla sabit nokta çözümü vardır. Ayrıca A'nın köşegen elemanı 1, köşegen dışı mutlak satır toplamı en fazla `alpha` olduğundan bu kurulumda A sıkı satır köşegen baskındır.

**Yönün yorumu:** `W[i,j]` i'nin j'ye bağımlılığını gösterir. `x_i=b_i+alpha*sum_j(W[i,j]*x_j)` olduğundan j bağımlılığındaki yüksek risk i bağımlısına yansır. Başka bir deyişle bağımlılığın riski, ona bağlı olan üst paketin riskine taşınır.

### 5.4 Kök uygulama riski

Kök düğümün indeksi `r` olmak üzere:

\[
 R_{root}=e_r^T x=x_r
\]

Kök indeksi `nodes_df.is_root` alanından bulunur; sabit satır numarası varsayılmaz.

### 5.5 Duyarlılık ve önceliklendirme

\[
 A^T s=e_r,\qquad s_j=\frac{\partial R_{root}}{\partial b_j}
\]

Öncelik puanı:

\[
 \Delta R_j=b_j s_j
\]

Bu skor, grafiği/A matrisini sabit tutup j düğümünün başlangıç risk sinyalini sıfırlamanın kök riskte oluşturacağı model tabanlı azalışı temsil eder. Bu, gerçek bir sürüm güncellemesi simülasyonu değildir. Aynı isimli farklı sürümler ayrı `node_id`/PURL düğümleridir.

Unscored düğümler `b_i=0` placeholder nedeniyle sayısal öncelik listesinde düşük görünse bile otomatik olarak düşük risk kabul edilmemeli; ayrıca manuel inceleme listesinde tutulmalıdır.

## 6. Kod arayüzleri

Önerilen paket kökü: `src/sbom_risk/`. Fonksiyon adları ve parametreleri ekip onayı olmadan değiştirilmemelidir.

### 6.1 Kullanıcının geliştireceği ana fonksiyonlar

```python
build_risk_system(nodes_df, edges_df, alpha=0.5)
# -> (A, b, node_ids, metadata)
# A: scipy.sparse.csr_matrix
# b: numpy.ndarray, shape (n,)
# node_ids: list[str], matris/vektör indeks haritası
# metadata: en az root_id, root_idx, alpha, W veya W'ye ilişkin özet

solve_jacobi(A, b, x0=None, tol=1e-10, max_iter=100000)
solve_gauss_seidel(A, b, x0=None, tol=1e-10, max_iter=100000)
solve_sor(A, b, omega, x0=None, tol=1e-10, max_iter=100000)
# Her biri -> (x, info)
# info: converged, iterations, residual_norm, relative_residual,
#       elapsed_seconds, residual_history; SOR için omega da bulunabilir.

solve_sensitivity(A, root_idx)
# -> s: numpy.ndarray; A.T @ s = e_root çözümü

rank_mitigations(nodes_df, b, s, node_ids)
# -> pandas.DataFrame; en az node_id, name, version, b, sensitivity,
#    priority_score, score_status sütunları
```

### 6.2 Deney ekibi için arayüzler

```python
generate_synthetic_graph(n, seed=42)
run_solver_benchmark(A, b, solvers)
run_monte_carlo(nodes_df, edges_df, n_trials=200, seed=42)
```

Deney fonksiyonlarının dönüş şemaları rapora ve notebook'a uygun, açık kolon isimleri olan `pandas.DataFrame` veya belgelenmiş sözlükler olmalıdır. Deney ekibi, ana çözücü modülü hazır değilse geçici mock/stub kullanabilir; gerçek kod gelince adaptörünü günceller.

## 7. Nümerik çözücü sözleşmesi

- Temel teknoloji: Python 3.12, NumPy, SciPy sparse (`csr_matrix`), Pandas, NetworkX, Matplotlib, Pytest; geliştirme/demo ortamı Google Colab olabilir.
- `x0=None` ise başlangıç tahmini sıfır vektörüdür.
- `tol=1e-10`, `max_iter=100000` varsayılanları kullanılır.
- Durdurma ölçütü:

\[
 \frac{\|Ax_k-b\|_\infty}{\max(\|b\|_\infty,10^{-15})}\le 10^{-10}
\]

- `residual_history`, her iterasyonda veya belgelenmiş sabit aralıkta hesaplanan göreli residual değerlerini içerir. Üç çözücüde aynı kayıt politikası kullanılmalıdır.
- `max_iter` dolarsa sessizce başarılı dönülmez; `converged=False` ve son residual döndürülür.
- Sıfır köşegen, boyut uyumsuzluğu, NaN/Inf ve geçersiz `omega` gibi durumlar açık hata üretmelidir.
- Matris sparse kalmalı; sırf kolaylık için büyük matrisi dense'e çevirmeyin.
- Referans çözüm `scipy.sparse.linalg.spsolve(A, b)` ile alınır. Hata karşılaştırması, doğrudan çözümün sıfıra çok yakın elemanlarında bölme sorununa karşı güvenli bir normla tanımlanmalıdır.
- SOR için `omega=0.5`–`1.9` aralığı `0.1` adımla taranır. Her omega için yakınsama durumu ölçülür; tüm omega değerlerinin yakınsayacağı varsayılmaz. A genel olarak simetrik olmayabileceğinden teorik yakınsama garantisi iddia etmeyin.

## 8. Deney tasarımı

### 8.1 Çözücü karşılaştırması

Jacobi, Gauss-Seidel ve SOR; SciPy `spsolve` referansına karşı karşılaştırılır. En az yakınsama durumu, iterasyon sayısı, çalışma süresi, son residual ve referans çözüme göre hata raporlanır. Küçük matrislerde süre ölçümünün gürültülü olabileceği belirtilir; zamanlamalar tekrarlı ölçülüyorsa medyan raporlanır.

### 8.2 Monte Carlo sağlamlık analizi

- Senaryo sayısı: `200`.
- Seed: `42`.
- `alpha ~ Uniform(0.1, 0.9)`.
- Her mevcut directed edge için ham pozitif ağırlık `Uniform(0.5, 1.5)` örneklenir ve her satırın kenar ağırlıkları satır toplamı 1 olacak şekilde normalize edilir. Bağımlılığı olmayan satır sıfır kalır.
- Her senaryoda kök risk ve duyarlılık hesaplanır.
- Tercih edilen çözüm: bu deneyde SciPy sparse doğrudan çözücüsü; bu, özel iteratif çözücü benchmark'ından ayrı tutulur.
- Rapor metrikleri: ortalama, standart sapma, top-5 görülme sıklığı, ortalama duyarlılık/öncelik, temel sıralamayla Spearman korelasyonu.

### 8.3 CVSS ve duyarlılık tabanlı sıralama

CVSS maksimumuna göre sıralama ile `b_i*s_i` öncelik sıralaması karşılaştırılır. Yalnız puanlı bileşenler nicel kıyaslamaya alınır; unscored/partially-scored bayrakları görünür tutulur. Sabit grafik varsayımı ve gerçek update simülasyonu yapılmadığı açıkça yazılır.

## 9. Sentetik fixture kullanımı

`tests/fixtures/` aşağıdaki ortak örnekleri içerir:

- `nodes.csv`, `edges.csv`, `vulnerabilities.csv`: birbiriyle tutarlı küçük grafik ve işlenmiş veri sözleşmesi.
- `mini-sbom.cdx.json`: aynı grafiğin CycloneDX temsili.
- `osv_response_express.json`, `osv_response_qs.json`: API client testleri için sentetik OSV yanıtları.
- `nvd_response_cve_fixture_001.json`: CVSS zenginleştirme testleri için sentetik NVD yanıtı.
- `README.md`: fixture varsayımları ve test senaryoları.

Testlerde gerçek ağa/API'ye çıkılmamalıdır. HTTP yanıtları mock'lanmalı veya fixture JSON dosyalarından okunmalıdır. Sentetik fixture CVE/OSV kimlikleri gerçek açık kaydı gibi sunulmamalıdır.

## 10. Paralel çalışma ve ekip entegrasyon protokolü

### 10.1 Çalışma ilkesi

Herkes kendi modülünde bağımsız ilerler. Başka bir kişinin kodu hazır değilse beklenmez; sentetik fixture, mock veya geçici stub ile geliştirme ve test yapılır. Mock/stub üretim kodundan ayrı tutulur ve entegrasyonda kaldırılır ya da test kapsamına taşınır.

### 10.2 Önerilen Git dalları

- `main`: entegre ve test edilmiş sürüm.
- `feature/data-pipeline`: SBOM, OSV/NVD, CVSS ve graph ingestion (Kişi A).
- `feature/numerical-model`: W, risk sistemi, çözücüler, duyarlılık, önceliklendirme (Kullanıcı).
- `feature/experiments`: benchmark, sentetik grafikler, Monte Carlo, görselleştirme (Kişi B).

Herkes kendi dalında anlamlı ve küçük commit'ler yapar. `main` doğrudan değiştirilmez. Birleştirmeden önce testler çalıştırılır ve pull request/merge request açıklamasına değişen arayüzler yazılır.

### 10.3 Kişi bazında sınırlar

- **Kişi A – Veri hattı:** `ingestion/`, `graph/dependency_graph.py`, SBOM/OSV/NVD parser testleri ve `nodes.csv`, `edges.csv`, `vulnerabilities.csv` üretimi.
- **Kullanıcı – Nümerik model:** `graph/weight_matrix.py`, `numerical/`, bunların testleri, ana notebook entegrasyonu ve nihai rapor.
- **Kişi B – Deneyler:** `experiments/`, `visualization/`, deney tabloları/grafikleri ve deney raporu.

Dosya sahipliği, ortak entegrasyon için diğer modüllere hiç dokunulmayacağı anlamına gelmez; ortak arayüz değişiklikleri önce ekipçe kararlaştırılır.

### 10.4 Entegrasyon aşamaları

1. **Bağımsız geliştirme:** Herkes sentetik fixture/mock ile modülünü çalıştırır.
2. **Arayüz kontrolü:** Kolon isimleri, veri tipleri, ID'ler, kenar yönü ve fonksiyon imzaları karşılaştırılır.
3. **Gerçek veri entegrasyonu:** A'nın ürettiği gerçek CSV/SBOM, nümerik model girişine verilir.
4. **Uçtan uca test:** SBOM → zafiyet eşleştirme → CSV → grafik/matris → çözüm → duyarlılık → öncelik → deney çıktıları akışı çalıştırılır.
5. **Teslim:** Colab/demo, rapor, kaynakça, çalıştırma yönergeleri ve sınırlılıklar son kez kontrol edilir.

### 10.5 Modül teslim kontrol listesi

Her kişi teslim ederken şunları paylaşır:

- Oluşturduğu/değiştirdiği dosyalar.
- Sağladığı fonksiyonlar ve tam imzaları.
- Girdi/çıktı şemaları ve örnek kullanım.
- Çalıştırma komutu.
- Çalıştırdığı testler ve sonuçları.
- Bilinen sınırlılıklar ve entegrasyon notları.

### 10.6 Değişiklik yönetimi

CSV kolonları, `node_id` anlamı, edge yönü, `score_status` değerleri, matematiksel model, fonksiyon imzaları ve çözücü dönüş şeması ekip onayı olmadan değiştirilmez. Bir değişiklik gerekirse önce bu dosya güncellenir, sonra tüm modüller aynı değişikliğe geçirilir.

## 11. Önerilen proje dizin yapısı

```text
SBOM-Risk-Analysis/
├── README.md
├── PROJECT_SPEC.md
├── requirements.txt
├── .gitignore
├── data/
│   ├── raw/
│   │   ├── source_metadata.json
│   │   ├── sbom/juice-shop-server.cdx.json
│   │   ├── osv/
│   │   └── nvd/
│   └── processed/
│       ├── nodes.csv
│       ├── edges.csv
│       └── vulnerabilities.csv
├── src/sbom_risk/
│   ├── ingestion/
│   ├── graph/
│   ├── numerical/
│   ├── experiments/
│   └── visualization/
├── tests/
│   ├── fixtures/
│   ├── test_sbom.py
│   ├── test_graph.py
│   ├── test_model.py
│   ├── test_solvers.py
│   └── test_sensitivity.py
├── results/
│   ├── tables/
│   └── figures/
├── notebooks/final_demo.ipynb
└── report/
    ├── references.bib
    └── final_report.docx
```

## 12. Minimum kabul testleri

Entegrasyona geçmeden önce en az şu kontroller geçmelidir:

1. `node_id` değerleri benzersizdir; tam bir root vardır.
2. Her edge ucu tanımlı bir node'a işaret eder; edge yönü `dependent -> dependency` şeklindedir.
3. Her zafiyet satırındaki `node_id` tanımlıdır.
4. CVSS puanları boş değilse 0–10 aralığındadır; puansız kayıtlar boş alanlarla temsil edilir.
5. `W` boyutu `n x n`, negatif olmayan ve satır toplamları en fazla 1'dir.
6. `A = I - alpha*W` ve `b` aynı düğüm sırasını kullanır.
7. Ana model için `alpha=0.5`; `A` beklenen sıkı satır köşegen baskınlığı özelliğini sağlar.
8. Küçük fixture'da iteratif çözücü sonuçları `spsolve` referansıyla tolerans dahilinde uyuşur.
9. Duyarlılık çözümü `A.T @ s = e_root` denklemini sağlar.
10. Unscored düğümler raporda görünür kalır ve sıfır risk diye yorumlanmaz.
11. Güncelleme önceliği açıklaması, grafiğin sabit tutulduğu varsayımını açıkça belirtir.

---

**Bu dosya ortak sözleşmedir.** Kişi A, B ve nümerik model prompt'larıyla birlikte paylaşılmalı; çelişki halinde sessizce kodu değiştirmek yerine önce ekipçe bu dosya güncellenmelidir.
