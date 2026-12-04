"""Statistics and black-and-white figures for Sections 6-8.

Reads results/e1_latency.csv, e2_concurrency.csv, e3_batch.csv, e4_*.csv and
writes:
  results/summary_e1.csv      median / p95 per model, size, operation
  results/stats_e1.csv        Shapiro-Wilk, Kruskal-Wallis, Mann-Whitney (Holm), Cliff's delta
  results/summary_e4.csv      detection rates with Wilson 95% CIs
  figs/Fig3_latency.svg|png   E1 write and read latency vs file size
  figs/Fig4_concurrency.svg|png
  figs/Fig5_batching.svg|png
  figs/Fig6_tradeoff.svg|png  security vs cost per model
All figures are black and white with no fills (markers, line styles, hatching).
"""
import math
import os
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt          # noqa: E402
import numpy as np                       # noqa: E402
import pandas as pd                      # noqa: E402
from scipy import stats                  # noqa: E402

HERE = Path(__file__).resolve().parent
RES = Path(os.environ.get("TECS_RESULTS", HERE.parent / "results"))
FIG = Path(os.environ.get("TECS_FIGS", HERE.parent / "figs"))
FIG.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({
    "font.family": "serif", "font.serif": ["Times New Roman", "Liberation Serif", "DejaVu Serif"],
    "font.size": 10.5, "axes.linewidth": 0.8, "lines.linewidth": 1.0, "lines.markersize": 4.5,
    "axes.edgecolor": "black", "axes.labelcolor": "black", "xtick.color": "black",
    "ytick.color": "black", "text.color": "black", "legend.frameon": False,
    "svg.fonttype": "none", "savefig.dpi": 600,
})
SIZE_ORDER = ["1KB", "10KB", "100KB", "1MB", "10MB", "100MB"]
SIZE_BYTES = {"1KB": 1 << 10, "10KB": 10 << 10, "100KB": 100 << 10, "1MB": 1 << 20, "10MB": 10 << 20,
              "100MB": 100 << 20}
STYLE = {  # black only: marker + line style per model
    "M1 AES-GCM": ("o", "-", "M1 AES-GCM"),
    "M2 AES+Ed25519": ("s", "--", "M2 AES+Ed25519"),
    "M3 AES+ECDSA": ("^", "-.", "M3 AES+ECDSA"),
    "M4 AES+RSA": ("v", ":", "M4 AES+RSA"),
    "M5 Fabric-only": ("D", "--", "M5 Fabric-only"),
    "M6 Proposed (single)": ("x", "-", "M6 Proposed (single)"),
    "M6 Proposed (b=64)": ("+", ":", "M6 Proposed (b = 64)"),
}


def save(fig, name):
    for ext in ("svg", "png"):
        fig.savefig(FIG / f"{name}.{ext}", bbox_inches="tight", facecolor="white")
    plt.close(fig)


def cliffs_delta(a, b):
    a, b = np.asarray(a), np.asarray(b)
    gt = (a[:, None] > b[None, :]).sum()
    lt = (a[:, None] < b[None, :]).sum()
    return (gt - lt) / (len(a) * len(b))


def holm(pvals):
    order = np.argsort(pvals)
    m = len(pvals)
    adj = np.empty(m)
    running = 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (m - rank) * pvals[i]))
        adj[i] = running
    return adj


def wilson(k, n, z=1.959964):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return max(0.0, c - h), min(1.0, c + h)


# ---------------------------------------------------------------------- E1
def e1():
    df = pd.read_csv(RES / "e1_latency.csv")
    g = df.groupby(["model", "size", "op"])["total_ms"]
    summ = pd.DataFrame({"n": g.size(), "median_ms": g.median(), "p95_ms": g.quantile(0.95),
                         "mean_ms": g.mean(), "std_ms": g.std()}).reset_index()
    summ["size"] = pd.Categorical(summ["size"], SIZE_ORDER, ordered=True)
    summ = summ.sort_values(["op", "size", "model"])
    summ.to_csv(RES / "summary_e1.csv", index=False, float_format="%.4f")

    rows = []
    for (size, op), sub in df.groupby(["size", "op"]):
        groups = {m: s["total_ms"].values for m, s in sub.groupby("model")}
        sw_non_normal = sum(stats.shapiro(v).pvalue < 0.05 for v in groups.values() if len(v) >= 3)
        kw = stats.kruskal(*groups.values())
        ref = groups["M6 Proposed (single)"]
        others = [m for m in groups if m != "M6 Proposed (single)"]
        ps = [stats.mannwhitneyu(ref, groups[m], alternative="two-sided").pvalue for m in others]
        for m, p, padj in zip(others, ps, holm(np.array(ps))):
            rows.append({"size": size, "op": op, "models": len(groups), "shapiro_non_normal": sw_non_normal,
                         "kruskal_H": round(kw.statistic, 2), "kruskal_p": kw.pvalue,
                         "vs": m, "mwu_p_holm": padj, "cliffs_delta_M6_vs": round(cliffs_delta(ref, groups[m]), 3),
                         "median_M6": round(np.median(ref), 3), "median_vs": round(np.median(groups[m]), 3)})
    pd.DataFrame(rows).to_csv(RES / "stats_e1.csv", index=False)

    fig, axes = plt.subplots(1, 2, figsize=(7.2, 3.1))
    for ax, op, title in zip(axes, ("write", "read"), ("(a) Write", "(b) Read")):
        for m, (mk, ls, lab) in STYLE.items():
            s = summ[(summ.model == m) & (summ.op == op)].sort_values("size")
            if s.empty:
                continue
            x = [SIZE_BYTES[z] for z in s["size"]]
            ax.plot(x, s["median_ms"], color="black", marker=mk, linestyle=ls, label=lab,
                    markerfacecolor="none" if mk not in "x+" else "black")
        ax.set_xscale("log", base=2)
        ax.set_yscale("log")
        ax.set_xticks([SIZE_BYTES[z] for z in SIZE_ORDER])
        ax.set_xticklabels(["1 KB", "10 KB", "100 KB", "1 MB", "10 MB", "100 MB"], rotation=0, fontsize=10)
        ax.minorticks_off()
        ax.set_xlabel("File size")
        ax.set_ylabel("Median latency (ms, log scale)")
        ax.set_title(title, fontsize=10)
        ax.grid(True, which="major", color="black", linewidth=0.3, linestyle=(0, (1, 3)))
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", ncol=3, fontsize=9.5, bbox_to_anchor=(0.5, -0.03))
    fig.tight_layout(rect=(0, 0.12, 1, 1))
    save(fig, "Fig3_latency")
    return summ


# ---------------------------------------------------------------------- E2
def e2():
    df = pd.read_csv(RES / "e2_concurrency.csv")
    fig, axes = plt.subplots(1, 2, figsize=(7.2, 3.0))
    for m, (mk, ls, lab) in STYLE.items():
        s = df[(df.model == m) & (df.op == "write")].sort_values("clients")
        if s.empty:
            continue
        kw = dict(color="black", marker=mk, linestyle=ls, label=lab,
                  markerfacecolor="none" if mk not in "x+" else "black")
        axes[0].plot(s["clients"], s["throughput_fps"], **kw)
        axes[1].plot(s["clients"], s["p95_ms"], **kw)
    for ax, yl, t in zip(axes, ("Write throughput (files/s)", "p95 write latency (ms)"),
                         ("(a) Throughput", "(b) Tail latency")):
        ax.set_xscale("log")
        ax.set_xticks([1, 10, 50, 100, 200])
        ax.set_xticklabels(["1", "10", "50", "100", "200"])
        ax.minorticks_off()
        ax.set_xlabel("Concurrent clients")
        ax.set_ylabel(yl)
        ax.set_title(t, fontsize=10)
        ax.grid(True, color="black", linewidth=0.3, linestyle=(0, (1, 3)))
    axes[1].set_yscale("log")
    axes[0].legend(fontsize=9, loc="upper left")
    fig.tight_layout()
    save(fig, "Fig4_concurrency")
    return df


# ---------------------------------------------------------------------- E3
def e3():
    df = pd.read_csv(RES / "e3_batch.csv")
    g = df.groupby("batch").agg(tx_ms=("tx_ms", "median"), tx_p95=("tx_ms", lambda x: x.quantile(.95)),
                                per_file_ms=("per_file_ms", "median"), endorse_ms=("endorse_ms", "median"),
                                order_ms=("order_ms", "median"), commit_ms=("commit_ms", "median"),
                                payload_bytes=("payload_bytes", "median"),
                                proof_bytes=("proof_bytes_per_file", "first")).reset_index()
    g.to_csv(RES / "summary_e3.csv", index=False, float_format="%.3f")
    fig, ax = plt.subplots(figsize=(4.2, 3.1))
    ax.plot(g["batch"], g["per_file_ms"], color="black", marker="o", markerfacecolor="none",
            label="Ledger cost per file (ms)")
    ax.plot(g["batch"], g["tx_ms"], color="black", marker="s", linestyle="--", markerfacecolor="none",
            label="Latency of one transaction (ms)")
    ax.set_xscale("log", base=2)
    ax.set_yscale("log")
    ax.set_xticks(list(g["batch"]))
    ax.set_xticklabels([str(b) for b in g["batch"]], fontsize=10)
    ax.minorticks_off()
    ax.set_xlabel("Batch size b (manifests per transaction)")
    ax.set_ylabel("Time (ms, log scale)")
    ax.grid(True, color="black", linewidth=0.3, linestyle=(0, (1, 3)))
    ax.legend(fontsize=9, loc="lower left")
    fig.tight_layout()
    save(fig, "Fig5_batching")
    return g


# ---------------------------------------------------------------------- E4
def e4():
    df = pd.read_csv(RES / "e4_summary.csv")
    out = []
    for _, r in df.iterrows():
        if r["rate"] == "n/a":
            lo = hi = float("nan")
        else:
            lo, hi = wilson(int(r["rejected"]), int(r["trials"]))
        out.append({**r.to_dict(), "ci_low": round(lo, 4), "ci_high": round(hi, 4)})
    pd.DataFrame(out).to_csv(RES / "summary_e4.csv", index=False)
    return pd.DataFrame(out)


# ---------------------------------------------------------------------- Fig. 6
def fig6(summ, att):
    """Attacks detected (of A1-A6) vs median 1 MB write latency for each model."""
    det = {}
    for m in ["M1", "M2", "M3", "M4", "M5", "M6"]:
        s = att[(att.model == m) & (att.attack.str.startswith("A"))]
        det[m] = sum(1 for _, r in s.iterrows() if r["rate"] != "n/a" and float(r["rate"]) >= 0.999)
    names = {"M1": "M1 AES-GCM", "M2": "M2 AES+Ed25519", "M3": "M3 AES+ECDSA", "M4": "M4 AES+RSA",
             "M5": "M5 Fabric-only", "M6": "M6 Proposed (single)"}
    fig, ax = plt.subplots(figsize=(4.2, 3.1))
    for m, full in names.items():
        lat = summ[(summ.model == full) & (summ.op == "write") & (summ["size"] == "1MB")]["median_ms"].iloc[0]
        mk = STYLE[full][0]
        ax.plot([lat], [det[m]], marker=mk, color="black", linestyle="none", markersize=6,
                markerfacecolor="none" if mk not in "x+" else "black")
        if m in ("M3", "M4"):
            continue
        ax.annotate("M2\u2013M4" if m == "M2" else m, (lat, det[m]), textcoords="offset points",
                    xytext=(4, 6), fontsize=10)
    ax.set_xscale("log")
    ax.set_xlabel("Median write latency at 1 MB (ms, log scale)")
    ax.set_ylabel("Attacks detected (of 6)")
    ax.set_ylim(-0.4, 6.7)
    ax.set_xlim(0.7, 1000)
    ax.set_yticks(range(7))
    ax.grid(True, color="black", linewidth=0.3, linestyle=(0, (1, 3)))
    fig.tight_layout()
    save(fig, "Fig6_tradeoff")


if __name__ == "__main__":
    summ = e1()
    print(summ[summ["size"].isin(["1KB", "1MB", "100MB"])].to_string(index=False))
    if (RES / "e2_concurrency.csv").exists():
        print(e2().to_string(index=False))
    if (RES / "e3_batch.csv").exists():
        print(e3().to_string(index=False))
    if (RES / "e4_summary.csv").exists():
        att = e4()
        print(att.to_string(index=False))
        fig6(summ, att)
