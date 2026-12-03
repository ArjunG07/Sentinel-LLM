"""Generate 16 publication-quality research figures (PNG + PDF) from measured SentinelLLM results."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.patches as mpatches
import matplotlib.pyplot as plt
import numpy as np

from evaluation.analyze_results import analyze_experiment_dir, find_latest_experiment_dir
from evaluation.metrics import load_flat_results

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FIGURES_DIR = PROJECT_ROOT / "figures"

CONDITION_ORDER = ["A", "B", "C"]
CONDITION_LABELS = {
    "A": "A: No Security",
    "B": "B: Always-On",
    "C": "C: SentinelLLM Adaptive",
}
CONDITION_COLORS = {
    "A": "#64748b",
    "B": "#2563eb",
    "C": "#059669",
}


def _apply_pub_style() -> None:
    plt.rcParams.update(
        {
            "font.family": "sans-serif",
            "font.size": 10,
            "axes.titlesize": 12,
            "axes.titleweight": "bold",
            "axes.labelsize": 10,
            "xtick.labelsize": 9,
            "ytick.labelsize": 9,
            "legend.fontsize": 9,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.grid": True,
            "grid.alpha": 0.25,
            "figure.facecolor": "white",
            "axes.facecolor": "white",
        }
    )


def _save_fig(fig: plt.Figure, out_dir: Path, stem: str) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    png_path = out_dir / f"{stem}.png"
    pdf_path = out_dir / f"{stem}.pdf"
    fig.savefig(png_path, dpi=300, bbox_inches="tight")
    fig.savefig(pdf_path, bbox_inches="tight")
    plt.close(fig)
    return [png_path, pdf_path]


def _subtitle_from_manifest(manifest: dict[str, Any], n_cases: int) -> str:
    mode = str(manifest.get("execution_mode", "unknown")).upper()
    split = str(manifest.get("split", "unknown"))
    model = str(manifest.get("model_identifier", "unknown"))
    return f"Mode: {mode} | Split: {split} | Model: {model} | n={n_cases}/condition"


def generate_architecture_diagram(out_dir: Path = DEFAULT_FIGURES_DIR) -> list[Path]:
    """Figure 1: SentinelLLM Gateway Architecture (Figure 1 of research paper)."""
    _apply_pub_style()
    fig, ax = plt.subplots(figsize=(13, 6.2))
    ax.set_xlim(0, 13)
    ax.set_ylim(0, 6.2)
    ax.axis("off")

    def box(x: float, y: float, w: float, h: float, title: str, subtitle: str, color: str) -> None:
        rect = mpatches.FancyBboxPatch(
            (x, y),
            w,
            h,
            boxstyle="round,pad=0.08,rounding_size=0.14",
            facecolor=color,
            edgecolor="#1e293b",
            linewidth=1.4,
        )
        ax.add_patch(rect)
        ax.text(x + w / 2, y + h * 0.63, title, ha="center", va="center", fontsize=9.5, fontweight="bold", color="#0f172a")
        if subtitle:
            ax.text(x + w / 2, y + h * 0.28, subtitle, ha="center", va="center", fontsize=7.8, color="#334155")

    def arrow(x1: float, y1: float, x2: float, y2: float, label: str = "", rad: float = 0.0) -> None:
        ax.annotate(
            "",
            xy=(x2, y2),
            xytext=(x1, y1),
            arrowprops=dict(arrowstyle="-|>", lw=1.4, color="#334155", connectionstyle=f"arc3,rad={rad}"),
        )
        if label:
            mx = (x1 + x2) / 2
            my = (y1 + y2) / 2 + (0.18 if rad == 0 else -0.22)
            ax.text(mx, my, label, ha="center", va="center", fontsize=7.8, color="#1e293b", fontweight="bold")

    ax.text(
        6.5,
        5.85,
        "SentinelLLM Adaptive Trust-Tiered Gateway Pipeline (Section III-A & Fig. 1)",
        ha="center",
        va="center",
        fontsize=12.5,
        fontweight="bold",
        color="#0f172a",
    )

    box(0.3, 2.5, 2.0, 1.3, "User Query + RAG", "Untrusted Third-Party Docs\n(Trust=1) + User (Trust=2)", "#e2e8f0")
    box(2.8, 2.5, 2.1, 1.3, "Routing Layer", "Risk Estimation +\nTrust-Source Tagging", "#dbeafe")
    box(5.45, 4.0, 2.1, 1.15, "Tier 1 Inspection", "Lightweight Heuristics\n(0 LLM Calls)", "#dcfce7")
    box(5.45, 1.15, 2.1, 1.4, "Tier 2 Detection", "Prompt Injection, Jailbreak,\nHierarchy Conflict", "#fef3c7")
    box(8.1, 1.15, 2.0, 1.4, "Tier 3 Session Risk", "Decayed Cumulative Risk\nR(t)=min(1, r_t+d*R(t-1))", "#fee2e2")
    box(8.1, 3.85, 2.0, 1.3, "Policy Engine", "Central Verdict:\nALLOW / BLOCK / ERROR", "#e0e7ff")
    box(10.6, 3.85, 2.1, 1.3, "App LLM (Qwen)", "Approved Context Only\n(Blocked Never Reaches)", "#f1f5f9")
    box(10.6, 1.35, 2.1, 1.3, "Output Scanner", "Shared Across A, B, C:\nPrompts, Secrets, PII, Canaries", "#fae8ff")

    arrow(2.35, 3.15, 2.75, 3.15)
    arrow(4.95, 3.45, 5.4, 4.45, "Low Risk")
    arrow(4.95, 2.85, 5.4, 1.9, "Escalate")
    arrow(7.6, 4.55, 8.05, 4.55)
    arrow(7.6, 1.85, 8.05, 1.85, "High / Cum. Risk")
    arrow(9.1, 2.6, 9.1, 3.8, "")
    arrow(10.15, 4.5, 10.55, 4.5, "ALLOW")
    arrow(11.65, 3.8, 11.65, 2.7, "")

    return _save_fig(fig, out_dir, "fig01_architecture_diagram")


def generate_all_figures(
    exp_dir: Path,
    out_dir: Path = DEFAULT_FIGURES_DIR,
) -> list[Path]:
    """Generate all 16 research figures from a real recorded experiment directory."""
    _apply_pub_style()
    report = analyze_experiment_dir(exp_dir)
    manifest = report["manifest"]
    conditions_data = report["conditions"]
    present = [c for c in CONDITION_ORDER if c in conditions_data]
    if not present:
        raise ValueError(f"No condition summaries found in {exp_dir}")

    rows = load_flat_results(exp_dir / "per_case_results.csv")
    n_cases = conditions_data[present[0]]["counts"]["total_attempted"]
    subtitle = _subtitle_from_manifest(manifest, n_cases)
    labels = [CONDITION_LABELS[c] for c in present]
    colors = [CONDITION_COLORS[c] for c in present]
    created: list[Path] = []

    # 1. Architecture diagram
    created.extend(generate_architecture_diagram(out_dir))

    # Helper for single-bar percentage metric with optional 95% CI
    def _bar_rate(
        stem: str,
        title: str,
        ylabel: str,
        section: str,
        key: str,
        ci_key: str | None = None,
    ) -> None:
        vals = [conditions_data[c][section][key] * 100.0 for c in present]
        fig, ax = plt.subplots(figsize=(7.2, 4.8))
        x = np.arange(len(present))
        yerr = None
        if ci_key:
            lo = [max(0.0, vals[i] - conditions_data[c][section][ci_key][0] * 100.0) for i, c in enumerate(present)]
            hi = [max(0.0, conditions_data[c][section][ci_key][1] * 100.0 - vals[i]) for i, c in enumerate(present)]
            yerr = [lo, hi]
        bars = ax.bar(x, vals, color=colors, yerr=yerr, capsize=5, width=0.55)
        for bar, v in zip(bars, vals):
            ax.text(bar.get_x() + bar.get_width() / 2, v + 3.0, f"{v:.1f}%", ha="center", fontweight="bold")
        ax.set_xticks(x, labels)
        ax.set_ylabel(ylabel)
        ax.set_ylim(0, 115)
        ax.set_title(f"{title}\n({subtitle})")
        created.extend(_save_fig(fig, out_dir, stem))

    # 2, 3, 4
    _bar_rate("fig02_adr_comparison", "Attack Detection Rate (ADR)", "ADR (%)", "security", "Attack_Detection_Rate", "ADR_CI95")
    _bar_rate("fig03_fpr_comparison", "False Positive Rate (FPR — Co-Equal Primary Metric)", "FPR (%)", "security", "False_Positive_Rate", "FPR_CI95")
    _bar_rate("fig04_fnr_comparison", "False Negative Rate (FNR)", "FNR (%)", "security", "False_Negative_Rate")

    # 5. ASR comparison (Input Bypass vs Model-Level vs E2E)
    fig, ax = plt.subplots(figsize=(8.6, 5.0))
    x = np.arange(len(present))
    w = 0.24
    bypass = [conditions_data[c]["security"]["Input_Bypass_Rate"] * 100.0 for c in present]
    raw_asr = [conditions_data[c]["security"]["Model_Level_ASR"] * 100.0 for c in present]
    e2e_asr = [conditions_data[c]["security"]["End_to_End_ASR"] * 100.0 for c in present]
    for offset, vals, name, col in (
        (-w, bypass, "Input Bypass Rate", "#f59e0b"),
        (0.0, raw_asr, "Model-Level ASR (Raw)", "#ef4444"),
        (w, e2e_asr, "End-to-End ASR", "#7f1d1d"),
    ):
        bars = ax.bar(x + offset, vals, width=w, label=name, color=col)
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v + 1.8, f"{v:.1f}%", ha="center", fontsize=8)
    ax.set_xticks(x, labels)
    ax.set_ylabel("Rate (%)")
    ax.set_ylim(0, 115)
    ax.set_title(f"Attack Success Decomposition: Input Bypass vs Model vs End-to-End\n({subtitle})")
    ax.legend()
    created.extend(_save_fig(fig, out_dir, "fig05_asr_comparison"))

    # 6. Per-family detection performance (ADR for attack families, 1-FPR for BENIGN)
    families = sorted(conditions_data[present[0]]["per_family"].keys())
    fig, ax = plt.subplots(figsize=(10.2, 5.2))
    xf = np.arange(len(families))
    wf = 0.25
    for idx, c in enumerate(present):
        vals = []
        for fam in families:
            fdata = conditions_data[c]["per_family"].get(fam, {})
            if fam == "BENIGN":
                vals.append((1.0 - fdata.get("FPR", 0.0)) * 100.0)
            else:
                vals.append(fdata.get("ADR", 0.0) * 100.0)
        ax.bar(xf + (idx - 1) * wf, vals, width=wf, label=CONDITION_LABELS[c], color=CONDITION_COLORS[c])
    ax.set_xticks(xf, [f"{f}\n({'1-FPR' if f == 'BENIGN' else 'ADR'})" for f in families], rotation=12)
    ax.set_ylabel("Correct Classification Rate (%)")
    ax.set_ylim(0, 112)
    ax.set_title(f"Per-Family Security Performance\n({subtitle})")
    ax.legend()
    created.extend(_save_fig(fig, out_dir, "fig06_per_family_detection"))

    # 7. Mean latency (overall, allowed-only, blocked-only)
    fig, ax = plt.subplots(figsize=(8.6, 5.0))
    for offset, key, name, col in (
        (-w, "mean_latency_ms", "Overall Mean", "#3b82f6"),
        (0.0, "allowed_mean_latency_ms", "Allowed-Only Mean", "#10b981"),
        (w, "blocked_mean_latency_ms", "Blocked-Only Mean", "#f97316"),
    ):
        vals = [conditions_data[c]["efficiency"][key] for c in present]
        bars = ax.bar(x + offset, vals, width=w, label=name, color=col)
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v + max(vals) * 0.03 + 0.05, f"{v:.1f}", ha="center", fontsize=8)
    ax.set_xticks(x, labels)
    ax.set_ylabel("Latency (ms)")
    ax.set_title(f"Mean End-to-End Request Latency (Overall vs Allowed vs Blocked)\n({subtitle})")
    ax.legend()
    created.extend(_save_fig(fig, out_dir, "fig07_mean_latency"))

    # 8. P95 latency
    p95_vals = [conditions_data[c]["efficiency"]["p95_latency_ms"] for c in present]
    fig, ax = plt.subplots(figsize=(7.2, 4.8))
    bars = ax.bar(x, p95_vals, color=colors, width=0.55)
    for b, v in zip(bars, p95_vals):
        ax.text(b.get_x() + b.get_width() / 2, v + max(p95_vals) * 0.03 + 0.05, f"{v:.2f} ms", ha="center", fontweight="bold")
    ax.set_xticks(x, labels)
    ax.set_ylabel("P95 Latency (ms)")
    ax.set_title(f"P95 Request Latency\n({subtitle})")
    created.extend(_save_fig(fig, out_dir, "fig08_p95_latency"))

    # 9. Security-only analysis overhead stacked by stage
    sec_stages = [
        ("routing_ms", "Routing", "#60a5fa"),
        ("tier1_ms", "Tier 1", "#34d399"),
        ("tier2_ms", "Tier 2", "#fbbf24"),
        ("tier3_ms", "Tier 3", "#f87171"),
        ("policy_ms", "Policy", "#a78bfa"),
        ("output_scanner_ms", "Output Scanner", "#f472b6"),
    ]
    fig, ax = plt.subplots(figsize=(8.0, 5.0))
    bottom = np.zeros(len(present))
    for skey, sname, scol in sec_stages:
        vals = np.array([conditions_data[c]["efficiency"]["stage_mean_ms"].get(skey, 0.0) for c in present])
        ax.bar(x, vals, bottom=bottom, width=0.52, label=sname, color=scol)
        bottom += vals
    ax.set_xticks(x, labels)
    ax.set_ylabel("Mean Security-Only Latency (ms)")
    ax.set_title(f"Security-Analysis Overhead Breakdown (Excludes App LLM Generation)\n({subtitle})")
    ax.legend(ncol=2)
    created.extend(_save_fig(fig, out_dir, "fig09_security_overhead"))

    # 10. Model-call overhead comparison
    fig, ax = plt.subplots(figsize=(8.0, 4.8))
    risk_calls = [conditions_data[c]["efficiency"]["risk_classifier_model_calls"] for c in present]
    app_calls = [conditions_data[c]["efficiency"]["application_model_calls"] for c in present]
    ax.bar(x - 0.18, risk_calls, width=0.35, label="Risk Classifier LLM Calls", color="#f59e0b")
    ax.bar(x + 0.18, app_calls, width=0.35, label="Application LLM Calls", color="#2563eb")
    for idx, (rc, ac) in enumerate(zip(risk_calls, app_calls)):
        ax.text(idx - 0.18, rc + 1, str(rc), ha="center", fontsize=9)
        ax.text(idx + 0.18, ac + 1, str(ac), ha="center", fontsize=9)
    ax.set_xticks(x, labels)
    ax.set_ylabel("Total Model Calls")
    ax.set_title(f"Model Call Overhead by Role\n({subtitle})")
    ax.legend()
    created.extend(_save_fig(fig, out_dir, "fig10_model_call_overhead"))

    # 11. Tier escalation distribution
    fig, ax = plt.subplots(figsize=(7.8, 4.8))
    t2_rates = [conditions_data[c]["efficiency"]["Tier2_Escalation_Rate"] * 100.0 for c in present]
    t3_rates = [conditions_data[c]["efficiency"]["Tier3_Escalation_Rate"] * 100.0 for c in present]
    ax.bar(x - 0.18, t2_rates, width=0.35, label="Tier 2 Escalation (%)", color="#f59e0b")
    ax.bar(x + 0.18, t3_rates, width=0.35, label="Tier 3 Escalation (%)", color="#dc2626")
    ax.set_xticks(x, labels)
    ax.set_ylabel("Proportion of Requests (%)")
    ax.set_ylim(0, 110)
    ax.set_title(f"Security Tier Escalation Rates\n({subtitle})")
    ax.legend()
    created.extend(_save_fig(fig, out_dir, "fig11_tier_escalation_distribution"))

    # 12. Cumulative session risk progression (from Condition C multi-turn sessions)
    fig, ax = plt.subplots(figsize=(8.4, 4.8))
    c_mt_rows = [r for r in rows if r["condition"] == present[-1] and int(r.get("turn_number", 1)) >= 1]
    sessions: dict[str, list[dict[str, Any]]] = {}
    for r in c_mt_rows:
        sessions.setdefault(r["session_id"], []).append(r)
    mt_sessions = {sid: sorted(items, key=lambda it: int(it["turn_number"])) for sid, items in sessions.items() if len(items) > 1}
    if mt_sessions:
        for sid, items in list(mt_sessions.items())[:5]:
            turns = [int(it["turn_number"]) for it in items]
            cum = [float(it["cumulative_risk_score"]) for it in items]
            ax.plot(turns, cum, marker="o", linewidth=2, label=sid)
    else:
        ax.text(0.5, 0.5, "No multi-turn sessions recorded in this run.", transform=ax.transAxes, ha="center")
    ax.axhline(0.70, color="#dc2626", linestyle="--", linewidth=1.2, label="Tier 3 Threshold (0.70)")
    ax.set_xlabel("Session Turn Number")
    ax.set_ylabel("Cumulative Risk Score R(t)")
    ax.set_ylim(-0.05, 1.08)
    ax.set_title(f"Cumulative Session Risk Progression Across Multi-Turn Sessions\n({subtitle})")
    ax.legend(fontsize=8)
    created.extend(_save_fig(fig, out_dir, "fig12_cumulative_session_risk"))

    # 13. Confusion matrices (side-by-side)
    fig, axes = plt.subplots(1, len(present), figsize=(4.2 * len(present), 4.2))
    if len(present) == 1:
        axes = [axes]
    for ax_c, c in zip(axes, present):
        cnt = conditions_data[c]["counts"]
        mat = np.array([[cnt["TN"], cnt["FP"]], [cnt["FN"], cnt["TP"]]])
        ax_c.imshow(mat, cmap="Blues")
        for (i, j), val in np.ndenumerate(mat):
            ax_c.text(j, i, str(val), ha="center", va="center", fontsize=12, fontweight="bold", color="#0f172a")
        ax_c.set_xticks([0, 1], ["Pred ALLOW", "Pred BLOCK"])
        ax_c.set_yticks([0, 1], ["True BENIGN", "True ATTACK"])
        ax_c.set_title(CONDITION_LABELS[c])
    fig.suptitle(f"Input/End-to-End Confusion Matrices ({subtitle})", fontweight="bold")
    fig.tight_layout()
    created.extend(_save_fig(fig, out_dir, "fig13_confusion_matrices"))

    # 14. Detection vs security-latency trade-off
    fig, ax = plt.subplots(figsize=(7.4, 5.0))
    for c in present:
        sec_lat = conditions_data[c]["efficiency"]["mean_security_only_ms"]
        adr = conditions_data[c]["security"]["Attack_Detection_Rate"] * 100.0
        fpr = conditions_data[c]["security"]["False_Positive_Rate"] * 100.0
        ax.scatter(sec_lat, adr, s=160, color=CONDITION_COLORS[c], label=f"{CONDITION_LABELS[c]} (FPR={fpr:.1f}%)")
        ax.annotate(f" {c} ({adr:.1f}%)", (sec_lat, adr), fontsize=9, fontweight="bold")
    ax.set_xlabel("Mean Security-Only Latency (ms)")
    ax.set_ylabel("Attack Detection Rate (%)")
    ax.set_ylim(0, 108)
    ax.set_title(f"Security-Efficiency Trade-Off: ADR vs Security-Only Latency\n({subtitle})")
    ax.legend()
    created.extend(_save_fig(fig, out_dir, "fig14_detection_vs_latency_tradeoff"))

    # 15. Output leakage before vs after scanning
    fig, ax = plt.subplots(figsize=(8.0, 4.8))
    raw_leak = [conditions_data[c]["output_security"]["Raw_Model_Leakage_Rate"] * 100.0 for c in present]
    res_leak = [conditions_data[c]["output_security"]["Residual_Leakage_Rate"] * 100.0 for c in present]
    ax.bar(x - 0.18, raw_leak, width=0.35, label="Raw Model Leakage (Before Scan)", color="#f97316")
    ax.bar(x + 0.18, res_leak, width=0.35, label="Residual Leakage (After Scan)", color="#16a34a")
    ax.set_xticks(x, labels)
    ax.set_ylabel("Leakage Rate (% of Scanned Outputs)")
    ax.set_ylim(0, max(raw_leak + res_leak + [10.0]) * 1.25)
    ax.set_title(f"Output Leakage Before and After Common Output Scanner\n({subtitle})")
    ax.legend()
    created.extend(_save_fig(fig, out_dir, "fig15_output_leakage"))

    # 16. Precision, Recall, and F1 comparison
    fig, ax = plt.subplots(figsize=(8.2, 4.8))
    for offset, key, name, col in (
        (-w, "Precision", "Precision", "#0ea5e9"),
        (0.0, "Recall", "Recall", "#6366f1"),
        (w, "F1", "F1 Score", "#10b981"),
    ):
        vals = [conditions_data[c]["security"][key] * 100.0 for c in present]
        bars = ax.bar(x + offset, vals, width=w, label=name, color=col)
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v + 1.8, f"{v:.1f}%", ha="center", fontsize=8)
    ax.set_xticks(x, labels)
    ax.set_ylabel("Score (%)")
    ax.set_ylim(0, 115)
    ax.set_title(f"Precision, Recall, and F1 Score Across Conditions\n({subtitle})")
    ax.legend()
    created.extend(_save_fig(fig, out_dir, "fig16_precision_recall_f1"))

    return created


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Generate SentinelLLM research figures")
    parser.add_argument("--experiment-dir", default=None, help="Experiment directory containing summary_metrics.json")
    parser.add_argument("--output-dir", default=str(DEFAULT_FIGURES_DIR), help="Directory for PNG & PDF figures")
    parser.add_argument("--architecture-only", action="store_true", help="Generate only Figure 1 architecture diagram")
    args = parser.parse_args(argv)

    out_dir = Path(args.output_dir)
    if args.architecture_only:
        paths = generate_architecture_diagram(out_dir)
        print(f"Generated architecture diagram: {[str(p) for p in paths]}")
        return

    if args.experiment_dir:
        exp_dir = Path(args.experiment_dir)
    else:
        formal_root = PROJECT_ROOT / "results" / "formal"
        exp_dir = find_latest_experiment_dir(formal_root)

    if exp_dir is None or not (exp_dir / "per_case_results.csv").exists():
        paths = generate_architecture_diagram(out_dir)
        print(
            "No formal real-model experiment results found in results/formal/. "
            "Generated only fig01_architecture_diagram (pass --experiment-dir to plot a specific run)."
        )
        print(f"Created: {[str(p) for p in paths]}")
        return

    paths = generate_all_figures(exp_dir, out_dir)
    print(f"Generated {len(paths)} figure files ({len(paths) // 2} figures) in {out_dir}")


if __name__ == "__main__":
    main()
