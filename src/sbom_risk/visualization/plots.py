"""
Proje Görselleştirme Modülü (9 Zorunlu Grafik).

results/tables/ altındaki ham deney CSV dosyalarını okuyarak
results/figures/ klasörüne 300 DPI PNG grafikler üretir.
Her grafiğin altında deney adı ve kullanılan parametreler açıkça belirtilir.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd


plt.rcParams.update(
    {
        "figure.dpi": 150,
        "savefig.dpi": 300,
        "axes.grid": True,
        "grid.alpha": 0.3,
        "font.size": 10,
    }
)


def _format_method_label(method: str) -> str:
    if method == "jacobi":
        return "Jacobi"
    if method == "gauss_seidel":
        return "Gauss-Seidel"
    if method == "spsolve_ref":
        return "SciPy spsolve (Ref)"
    if method.startswith("sor_omega_"):
        omega_str = method.replace("sor_omega_", "")
        return f"SOR (ω={omega_str})"
    return method


def _save_with_caption(fig: plt.Figure, out_path: Path, caption: str) -> None:
    fig.text(
        0.5,
        0.01,
        caption,
        ha="center",
        va="bottom",
        fontsize=8.5,
        color="#333333",
        style="italic",
    )
    fig.tight_layout(rect=(0.0, 0.05, 1.0, 1.0))
    fig.savefig(out_path, bbox_inches="tight")
    plt.close(fig)
    print(f"[OK] Grafik kaydedildi: {out_path}")

def plot_01_convergence_curves(
    history_df: pd.DataFrame,
    figures_dir: Path,
    dataset_name: str = "juice_shop_v20.5.0",
    alpha: float = 0.5,
    tol: float = 1e-10,
    node_order: str | None = None,
) -> None:
    """1. Jacobi, Gauss-Seidel ve SOR yakınsama eğrileri."""
    sub = history_df[history_df["dataset"] == dataset_name]
    fig, ax = plt.subplots(figsize=(8, 5))

    styles = {
        "jacobi": ("-o", "#1f77b4"),
        "gauss_seidel": ("-s", "#2ca02c"),
    }
    for method, grp in sub.groupby("method", sort=False):
        fmt, color = styles.get(method, ("--^", "#d62728"))
        vals = np.maximum(grp["relative_residual"].to_numpy(dtype=float), 1e-18)
        ax.semilogy(
            grp["iteration"],
            vals,
            fmt,
            label=_format_method_label(method),
            color=color,
            linewidth=2,
            markersize=4,
            alpha=0.9,
        )

    ax.axhline(tol, color="gray", linestyle=":", linewidth=1.3, label=f"Tolerans ({tol:.0e})")
    ax.set_title(f"İteratif Yöntemlerin Yakınsama Eğrileri ({dataset_name})")
    ax.set_xlabel("İterasyon Sayısı (k)")
    ax.set_ylabel("Göreli Artık Hata ||Ax_k - b||∞ / max(||b||∞, 10⁻¹⁵) (Log)")
    ax.legend()

    order_label = node_order or (
        "natural (SBOM sırası)" if dataset_name == "juice_shop_v20.5.0" else "shuffled (seed=42)"
    )
    caption = (
        f"Deney: Çalışma B (Yakınsama Analizi) | Veri: {dataset_name} | "
        f"α={alpha}, x₀=0, tol={tol:.0e}, düğüm sırası: {order_label}"
    )
    _save_with_caption(fig, figures_dir / "01_convergence_curves.png", caption)


def plot_02_runtime_comparison(
    scaling_df: pd.DataFrame,
    figures_dir: Path,
    dataset_name: str = "synthetic_n1000",
) -> None:
    """2. Çalışma süresi karşılaştırması."""
    sub = scaling_df[scaling_df["dataset"] == dataset_name].copy()
    sub["label"] = sub["method"].map(_format_method_label)
    sub["ms"] = sub["median_elapsed_seconds"] * 1000.0
    sub["std_ms"] = sub["std_elapsed_seconds"] * 1000.0

    fig, ax = plt.subplots(figsize=(8, 5))
    colors = ["#7f7f7f", "#1f77b4", "#2ca02c", "#d62728"][: len(sub)]
    bars = ax.bar(
        sub["label"],
        sub["ms"],
        yerr=sub["std_ms"],
        capsize=4,
        color=colors,
        edgecolor="black",
        alpha=0.88,
    )
    for bar, val in zip(bars, sub["ms"]):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height(),
            f"{val:.2f} ms",
            ha="center",
            va="bottom",
            fontsize=9,
        )

    ax.set_title(f"Çözücü Çalışma Süresi Karşılaştırması ({dataset_name})")
    ax.set_ylabel("Medyan Çalışma Süresi (ms)")
    ax.set_xlabel("Yöntem")

    alpha = float(sub["alpha"].iloc[0])
    tol = float(sub["tol"].iloc[0])
    caption = (
        f"Deney: Çalışma B (Süre Benchmark) | Veri: {dataset_name} | "
        f"α={alpha}, tol={tol:.0e}, 1 ısınma + 5 tekrar medyanı (±std)"
    )
    _save_with_caption(fig, figures_dir / "02_runtime_comparison.png", caption)


def plot_03_iteration_comparison(
    scaling_df: pd.DataFrame,
    figures_dir: Path,
) -> None:
    """3. İterasyon sayısı karşılaştırması (gerçek ve sentetik boyutlar)."""
    iter_df = scaling_df[scaling_df["method"] != "spsolve_ref"].copy()
    ds_meta = (
        iter_df[["dataset", "n_nodes"]]
        .drop_duplicates()
        .assign(is_syn=lambda d: d["dataset"].str.startswith("synthetic_"))
        .sort_values(["is_syn", "n_nodes"], ascending=[True, True])
    )
    datasets = ds_meta["dataset"].tolist()
    methods = list(iter_df["method"].unique())

    x = np.arange(len(datasets))
    width = 0.25
    fig, ax = plt.subplots(figsize=(9.5, 5))
    palette = ["#1f77b4", "#2ca02c", "#d62728"]

    for idx, method in enumerate(methods):
        sub = iter_df[iter_df["method"] == method].set_index("dataset").loc[datasets]
        offset = (idx - (len(methods) - 1) / 2) * width
        bars = ax.bar(
            x + offset,
            sub["iterations"],
            width,
            label=_format_method_label(method),
            color=palette[idx % len(palette)],
            edgecolor="black",
            alpha=0.88,
        )
        for bar, val in zip(bars, sub["iterations"]):
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                bar.get_height() + 0.2,
                str(int(val)),
                ha="center",
                va="bottom",
                fontsize=8.5,
            )

    tick_labels = [
        f"Juice Shop\n(N={int(n_val)})" if ds == "juice_shop_v20.5.0" else f"Sentetik\nN={int(n_val)}"
        for ds, n_val in zip(ds_meta["dataset"], ds_meta["n_nodes"])
    ]
    if "juice_shop_v20.5.0" in datasets and len(datasets) > 1:
        ax.axvline(0.5, color="gray", linestyle="--", linewidth=1.0, alpha=0.6)

    ax.set_xticks(x)
    ax.set_xticklabels(tick_labels)
    ax.set_title("Sistem Boyutuna Göre İterasyon Sayısı Karşılaştırması")
    ax.set_xlabel("Veri Seti ve Sistem Boyutu (Düğüm Sayısı)")
    ax.set_ylabel("Yakınsama İterasyon Sayısı")
    ax.legend()

    alpha = float(iter_df["alpha"].iloc[0])
    tol = float(iter_df["tol"].iloc[0])
    caption = (
        f"Deney: Çalışma B (İterasyon Karşılaştırması) | Gerçek (Juice Shop, N=587) ve "
        f"Sentetik (N ∈ {{100, 500, 1000, 5000}}) | α={alpha}, tol={tol:.0e}, x₀=0"
    )
    _save_with_caption(fig, figures_dir / "03_iteration_comparison.png", caption)

def plot_04_sor_omega_performance(
    sor_df: pd.DataFrame,
    figures_dir: Path,
) -> None:
    """4. Farklı omega değerlerine göre SOR performansı (iterasyon ve süre)."""
    conv = sor_df[sor_df["converged"] == True].copy()  # noqa: E712
    non_conv = sor_df[sor_df["converged"] == False].copy()  # noqa: E712

    fig, ax1 = plt.subplots(figsize=(9, 5))
    ax1.plot(
        conv["omega"],
        conv["iterations"],
        "-o",
        color="#1f77b4",
        linewidth=2,
        label="İterasyon Sayısı",
    )
    ax1.set_xlabel("Gevşetme Parametresi (ω)")
    ax1.set_ylabel("Yakınsama İterasyon Sayısı", color="#1f77b4")
    ax1.tick_params(axis="y", labelcolor="#1f77b4")

    if not conv.empty:
        best_row = conv.sort_values(["iterations", "median_elapsed_seconds"]).iloc[0]
        ax1.axvline(
            best_row["omega"],
            color="#2ca02c",
            linestyle="--",
            linewidth=1.5,
            label=f"En iyi deneysel ω={best_row['omega']:.1f} ({int(best_row['iterations'])} iter)",
        )

    if not non_conv.empty:
        for w in non_conv["omega"]:
            ax1.axvline(w, color="red", linestyle=":", alpha=0.5)

    ax2 = ax1.twinx()
    ax2.plot(
        conv["omega"],
        conv["median_elapsed_seconds"] * 1000.0,
        "--s",
        color="#ff7f0e",
        linewidth=1.8,
        alpha=0.85,
        label="Medyan Süre (ms)",
    )
    ax2.set_ylabel("Medyan Çalışma Süresi (ms)", color="#ff7f0e")
    ax2.tick_params(axis="y", labelcolor="#ff7f0e")
    ax2.grid(False)

    lines1, labels1 = ax1.get_legend_handles_labels()
    lines2, labels2 = ax2.get_legend_handles_labels()
    ax1.legend(lines1 + lines2, labels1 + labels2, loc="upper left")

    ds = str(sor_df["dataset"].iloc[0])
    alpha = float(sor_df["alpha"].iloc[0])
    tol = float(sor_df["tol"].iloc[0])
    ax1.set_title(f"SOR Gevşetme Parametresi (ω) Performans Analizi ({ds})")

    caption = (
        f"Deney: Çalışma C (SOR ω Taraması) | Veri: {ds} | ω ∈ [0.5, 1.9] (adım 0.1), "
        f"α={alpha}, tol={tol:.0e}"
    )
    _save_with_caption(fig, figures_dir / "04_sor_omega_performance.png", caption)


def plot_05_scaling_runtime(
    scaling_df: pd.DataFrame,
    figures_dir: Path,
) -> None:
    """5. Sistem büyüklüğüne göre çalışma süresi (sentetik ölçekleme, log-log)."""
    syn_df = scaling_df[scaling_df["dataset"].str.startswith("synthetic_")].copy()
    plot_df = syn_df if not syn_df.empty else scaling_df.copy()

    fig, ax = plt.subplots(figsize=(8.5, 5))
    styles = {
        "spsolve_ref": ("-D", "#7f7f7f"),
        "jacobi": ("-o", "#1f77b4"),
        "gauss_seidel": ("-s", "#2ca02c"),
    }

    for method, grp in plot_df.groupby("method", sort=False):
        grp_s = grp.sort_values("n_nodes")
        fmt, color = styles.get(method, ("--^", "#d62728"))
        ax.loglog(
            grp_s["n_nodes"],
            grp_s["median_elapsed_seconds"] * 1000.0,
            fmt,
            color=color,
            linewidth=2,
            markersize=6,
            label=_format_method_label(method),
        )

    real_df = scaling_df[scaling_df["dataset"] == "juice_shop_v20.5.0"]
    if not real_df.empty:
        n_real = int(real_df["n_nodes"].iloc[0])
        ax.axvline(
            n_real,
            color="#9467bd",
            linestyle=":",
            linewidth=1.4,
            label=f"Juice Shop boyutu (N={n_real})",
        )

    ax.set_title("Sistem Büyüklüğüne Göre Çalışma Süresi Ölçeklenmesi (Sentetik DAG)")
    ax.set_xlabel("Sistem Boyutu N (Log Ölçek)")
    ax.set_ylabel("Medyan Çalışma Süresi (ms, Log Ölçek)")
    ax.legend()

    alpha = float(plot_df["alpha"].iloc[0])
    tol = float(plot_df["tol"].iloc[0])
    caption = (
        f"Deney: Çalışma B (Ölçeklenebilirlik) | Sentetik DAG: N ∈ {{100, 500, 1000, 5000}} | "
        f"α={alpha}, tol={tol:.0e}, 1 ısınma + 5 tekrar medyanı, seyrek CSR/CSC"
    )
    _save_with_caption(fig, figures_dir / "05_scaling_runtime.png", caption)


def plot_06_alpha_risk_index(
    alpha_df: pd.DataFrame,
    figures_dir: Path,
    dataset_label: str = "synthetic_n1000",
) -> None:
    """6. Farklı alfa değerlerine göre ana uygulama risk indeksi."""
    fig, ax = plt.subplots(figsize=(8, 5))
    ax.plot(
        alpha_df["alpha"],
        alpha_df["root_risk"],
        "-o",
        color="#d62728",
        linewidth=2.2,
        markersize=6,
        label="Ana Uygulama Riski (R_root)",
    )
    ax.axvline(0.5, color="gray", linestyle="--", linewidth=1.2, label="Ana α = 0.5")
    ax.set_title(f"Yayılım Katsayısına (α) Göre Ana Uygulama Risk İndeksi ({dataset_label})")
    ax.set_xlabel("Yayılım Katsayısı (α)")
    ax.set_ylabel("Ana Uygulama Risk İndeksi (R_root)")
    ax.legend()

    caption = (
        f"Deney: Parametre Duyarlılığı (Alfa Taraması) | Veri: {dataset_label} | "
        f"α ∈ {{0.1, 0.2, ..., 0.9}}, eşit kenar ağırlıkları, SciPy spsolve"
    )
    _save_with_caption(fig, figures_dir / "06_alpha_risk_index.png", caption)


def plot_07_cvss_vs_sensitivity(
    comp_df: pd.DataFrame,
    figures_dir: Path,
    dataset_label: str = "synthetic_n1000",
) -> None:
    """7. CVSS ve duyarlılık sıralamasının risk azaltımı karşılaştırması."""
    ks = sorted(comp_df["k"].unique())
    x = np.arange(len(ks))
    width = 0.34

    cvss_vals = comp_df[comp_df["strategy"] == "cvss"].set_index("k").loc[ks, "reduction_pct"]
    sens_vals = (
        comp_df[comp_df["strategy"] == "sensitivity_delta_r"]
        .set_index("k")
        .loc[ks, "reduction_pct"]
    )

    fig, ax = plt.subplots(figsize=(8, 5))
    b1 = ax.bar(
        x - width / 2,
        cvss_vals,
        width,
        label="CVSS Sıralaması",
        color="#ff7f0e",
        edgecolor="black",
        alpha=0.88,
    )
    b2 = ax.bar(
        x + width / 2,
        sens_vals,
        width,
        label="Duyarlılık Sıralaması (ΔR_j = b_j·s_j)",
        color="#1f77b4",
        edgecolor="black",
        alpha=0.88,
    )

    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                h + 0.5,
                f"%{h:.2f}",
                ha="center",
                va="bottom",
                fontsize=9,
            )

    ax.set_xticks(x)
    ax.set_xticklabels([f"İlk {k} Paket" for k in ks])
    ax.set_title(f"CVSS ve Duyarlılık Önceliklendirmesinin Risk Azaltımı ({dataset_label})")
    ax.set_ylabel("Ana Uygulama Risk Azaltımı (%)")
    ax.set_xlabel("Güncellenen Paket Sayısı (k)")
    ax.legend()

    alpha = float(comp_df["alpha"].iloc[0])
    caption = (
        f"Deney: Çalışma E (CVSS vs. Duyarlılık) | Veri: {dataset_label} | "
        f"α={alpha}, k ∈ {{1, 3, 5}}, A sabit, seçilen bileşenlerde b_j=0"
    )
    _save_with_caption(fig, figures_dir / "07_cvss_vs_sensitivity_reduction.png", caption)


def plot_08_monte_carlo_risk_dist(
    sim_df: pd.DataFrame,
    figures_dir: Path,
    dataset_label: str = "synthetic_n1000",
) -> None:
    """8. Monte Carlo risk dağılımı."""
    risks = sim_df["root_risk"].to_numpy(dtype=float)
    mean_val = float(np.mean(risks))
    std_val = float(np.std(risks, ddof=1))
    med_val = float(np.median(risks))

    fig, ax = plt.subplots(figsize=(8.5, 5))
    ax.hist(risks, bins=24, color="#4c72b0", edgecolor="black", alpha=0.78)
    ax.axvline(mean_val, color="#d62728", linestyle="--", linewidth=2, label=f"Ortalama = {mean_val:.4f}")
    ax.axvline(med_val, color="#2ca02c", linestyle=":", linewidth=2, label=f"Medyan = {med_val:.4f}")
    ax.axvspan(
        max(0.0, mean_val - std_val),
        mean_val + std_val,
        color="#d62728",
        alpha=0.12,
        label=f"±1 Std ({std_val:.4f})",
    )

    ax.set_title(f"Monte Carlo Simülasyonu Ana Uygulama Risk Dağılımı ({dataset_label})")
    ax.set_xlabel("Ana Uygulama Risk İndeksi (R_root)")
    ax.set_ylabel("Simülasyon Frekansı")
    ax.legend()

    n_sim = len(sim_df)
    seed = int(sim_df["seed"].iloc[0])
    caption = (
        f"Deney: Çalışma D (Monte Carlo) | Veri: {dataset_label} | "
        f"N_sim={n_sim}, seed={seed}, α~U(0.1, 0.9), ham ağırlık~U(0.5, 1.5)"
    )
    _save_with_caption(fig, figures_dir / "08_monte_carlo_risk_distribution.png", caption)


def plot_09_top5_frequency(
    pkg_df: pd.DataFrame,
    figures_dir: Path,
    dataset_label: str = "juice_shop_v20.5.0",
    top_n: int = 10,
    n_sim: int = 200,
) -> None:
    """9. İlk 5'e girme sıklığı grafiği."""
    sub = pkg_df.head(top_n).iloc[::-1]
    labels = [
        f"{row['name']}@{row['version']} (CVSS {row['cvss_max']:.1f}, #{int(row['baseline_rank'])})"
        if {"name", "version"}.issubset(sub.columns)
        else f"{row['node_id']} (CVSS {row['cvss_max']:.1f}, #{int(row['baseline_rank'])})"
        for _, row in sub.iterrows()
    ]
    freqs_pct = sub["top5_freq"].to_numpy(dtype=float) * 100.0

    fig, ax = plt.subplots(figsize=(9.5, 5.5))
    bars = ax.barh(labels, freqs_pct, color="#2ca02c", edgecolor="black", alpha=0.85)
    for bar, val, cnt in zip(bars, freqs_pct, sub["top5_count"]):
        ax.text(
            bar.get_width() + 1.0,
            bar.get_y() + bar.get_height() / 2,
            f"%{val:.1f} ({int(cnt)}/{n_sim})",
            va="center",
            fontsize=8.5,
        )

    ax.set_xlim(0, min(115, max(freqs_pct) + 18))
    ax.set_title(f"Monte Carlo Simülasyonlarında İlk 5'e Girme Sıklığı ({dataset_label})")
    ax.set_xlabel("İlk 5'e Girme Oranı (%)")
    ax.set_ylabel("Paket (CVSS ve Temel Deterministik Sıra)")

    caption = (
        f"Deney: Çalışma D (Sıralama Kararlılığı) | Veri: {dataset_label} | "
        f"N_sim={n_sim}, seed=42, α~U(0.1, 0.9), ham ağırlık~U(0.5, 1.5)"
    )
    _save_with_caption(fig, figures_dir / "09_monte_carlo_top5_frequency.png", caption)


def generate_all_plots(
    tables_dir: Path = Path("results/tables"),
    figures_dir: Path = Path("results/figures"),
    dataset_label: str = "juice_shop_v20.5.0",
) -> None:
    """Tüm 9 zorunlu grafiği tek seferde üretir."""
    figures_dir.mkdir(parents=True, exist_ok=True)

    history_df = pd.read_csv(tables_dir / "benchmark_convergence_history.csv")
    scaling_df = pd.read_csv(tables_dir / "benchmark_scaling.csv")
    sor_df = pd.read_csv(tables_dir / "sor_omega_analysis.csv")
    alpha_df = pd.read_csv(tables_dir / "alpha_sweep.csv")
    comp_df = pd.read_csv(tables_dir / "cvss_vs_sensitivity_reduction.csv")
    sim_df = pd.read_csv(tables_dir / "mc_simulations.csv")
    pkg_df = pd.read_csv(tables_dir / "mc_package_summary.csv")

    ds_rows = scaling_df[scaling_df["dataset"] == dataset_label]
    node_order = (
        str(ds_rows["node_order"].iloc[0])
        if (not ds_rows.empty and "node_order" in ds_rows.columns)
        else None
    )

    plot_01_convergence_curves(
        history_df, figures_dir, dataset_name=dataset_label, node_order=node_order
    )
    plot_02_runtime_comparison(scaling_df, figures_dir, dataset_name=dataset_label)
    plot_03_iteration_comparison(scaling_df, figures_dir)
    plot_04_sor_omega_performance(sor_df, figures_dir)
    plot_05_scaling_runtime(scaling_df, figures_dir)
    plot_06_alpha_risk_index(alpha_df, figures_dir, dataset_label=dataset_label)
    plot_07_cvss_vs_sensitivity(comp_df, figures_dir, dataset_label=dataset_label)
    plot_08_monte_carlo_risk_dist(sim_df, figures_dir, dataset_label=dataset_label)
    plot_09_top5_frequency(
        pkg_df, figures_dir, dataset_label=dataset_label, n_sim=len(sim_df)
    )

    print(f"\nToplam 9 grafik başarıyla oluşturuldu: {figures_dir}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="9 zorunlu deney grafiğini üretir.")
    parser.add_argument("--tables-dir", type=Path, default=Path("results/tables"))
    parser.add_argument("--figures-dir", type=Path, default=Path("results/figures"))
    parser.add_argument("--dataset-label", type=str, default="juice_shop_v20.5.0")
    args = parser.parse_args()

    generate_all_plots(
        tables_dir=args.tables_dir,
        figures_dir=args.figures_dir,
        dataset_label=args.dataset_label,
    )