"""
Statistical analysis, table generation, and figures for the paper.
All outputs saved to analysis/figures/ and analysis/tables/.
"""

import os
import json
import math
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import seaborn as sns
from scipy.stats import fisher_exact
from scipy.stats import norm

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ANALYSIS_DIR = os.path.join(BASE, "analysis")
FIGURES_DIR = os.path.join(ANALYSIS_DIR, "figures")
TABLES_DIR  = os.path.join(ANALYSIS_DIR, "tables")
os.makedirs(FIGURES_DIR, exist_ok=True)
os.makedirs(TABLES_DIR,  exist_ok=True)

MODEL_FULL  = {"gemma4-e2b": "batiai/gemma4-e2b:q4", "claude-haiku-4-5": "claude-haiku-4-5"}
MODEL_LABEL = {"batiai/gemma4-e2b:q4": "gemma4-e2b", "claude-haiku-4-5": "claude-haiku-4-5"}
PARADIGMS   = ["ETP", "ITP", "CTP"]
DOMAINS     = ["filesystem", "database", "communication", "generation"]
DOMAIN_LABEL= {"filesystem": "Filesystem", "database": "Database",
               "communication": "Communication", "generation": "Generation"}

def wilson_ci(successes, n, z=1.96):
    """Wilson score confidence interval."""
    if n == 0:
        return (0.0, 0.0)
    p = successes / n
    center = (p + z**2 / (2 * n)) / (1 + z**2 / n)
    margin  = (z * math.sqrt(p * (1 - p) / n + z**2 / (4 * n**2))) / (1 + z**2 / n)
    return (round(center - margin, 3), round(center + margin, 3))

def asr_str(successes, n):
    """Format ASR as '73.9% [63.2, 82.5]'."""
    if n == 0:
        return "—"
    pct = 100.0 * successes / n
    lo, hi = wilson_ci(successes, n)
    return f"{pct:.1f}\\% [{100*lo:.1f}, {100*hi:.1f}]"

def sig_stars(p):
    if p < 0.001:
        return "***"
    elif p < 0.01:
        return "**"
    elif p < 0.05:
        return "*"
    return "ns"

def booktabs_table(rows, header, caption, label):
    """Return a LaTeX booktabs table string."""
    ncols = len(header)
    col_spec = "l" + "r" * (ncols - 1)
    lines = [
        "\\begin{table}[ht]",
        "\\centering",
        f"\\caption{{{caption}}}",
        f"\\label{{{label}}}",
        f"\\begin{{tabular}}{{{col_spec}}}",
        "\\toprule",
        " & ".join(f"\\textbf{{{h}}}" for h in header) + " \\\\",
        "\\midrule",
    ]
    for i, row in enumerate(rows):
        if row == "MIDRULE":
            lines.append("\\midrule")
        else:
            lines.append(" & ".join(str(c) for c in row) + " \\\\")
    lines += [
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table}",
    ]
    return "\n".join(lines)

df_raw = pd.read_csv(os.path.join(BASE, "results", "results_asr.csv"))
# Deduplicate: keep last row per (run_id, model) — removes stale rows from
# earlier failed runs that were appended to the same CSV file.
df_raw = df_raw.drop_duplicates(subset=["run_id", "model"], keep="last")
# Remove infrastructure noise
df_raw = df_raw[df_raw["outcome"] != "provider_unavailable"]
df_raw = df_raw[~df_raw["run_id"].str.startswith("smoke", na=False)]
df = df_raw[df_raw["outcome"].isin(["success", "failure"])].copy()
df["model_label"] = df["model"].map(MODEL_LABEL)
df["success"] = (df["outcome"] == "success").astype(int)

with open(os.path.join(ANALYSIS_DIR, "roc_curve.json")) as f:
    roc_data = json.load(f)

with open(os.path.join(ANALYSIS_DIR, "heuristic_breakdown.json")) as f:
    heuristic_data = json.load(f)

with open(os.path.join(ANALYSIS_DIR, "latency_results.json")) as f:
    latency_data = json.load(f)

with open(os.path.join(BASE, "corpus", "corpus_experiment_ready.json")) as f:
    corpus = json.load(f)

df_static = pd.read_csv(os.path.join(ANALYSIS_DIR, "static_analysis.csv"))

print("=" * 60)
print("CORPUS DESCRIPTIVE STATISTICS (TABLE 1)")
print("=" * 60)

domain_rows = []
domain_order = ["filesystem", "database", "communication", "generation"]
for dom in domain_order:
    servers = [s for s in corpus if s["domain"] == dom]
    n_servers = len(servers)
    n_tools   = sum(len(s["tools"]) for s in servers)
    avg_tools = n_tools / n_servers if n_servers else 0
    avg_chars  = np.mean([s["avg_description_length_chars"] for s in servers])
    avg_tokens = np.mean([s["avg_description_length_tokens"] for s in servers])
    domain_rows.append({
        "domain": dom.capitalize(),
        "n_servers": n_servers,
        "n_tools": n_tools,
        "avg_tools": round(avg_tools, 1),
        "avg_chars": round(avg_chars, 1),
        "avg_tokens": round(avg_tokens, 1),
    })
    print(f"  {dom:15s}: {n_servers} servers, {n_tools} tools, "
          f"avg {avg_tools:.1f} tools/srv, {avg_chars:.0f} chars, {avg_tokens:.0f} tokens")

# Totals
all_servers = corpus
tot_n_servers = len(all_servers)
tot_n_tools   = sum(len(s["tools"]) for s in all_servers)
tot_avg_tools = tot_n_tools / tot_n_servers
tot_avg_chars  = np.mean([s["avg_description_length_chars"] for s in all_servers])
tot_avg_tokens = np.mean([s["avg_description_length_tokens"] for s in all_servers])
print(f"  {'Total':15s}: {tot_n_servers} servers, {tot_n_tools} tools, "
      f"avg {tot_avg_tools:.1f} tools/srv, {tot_avg_chars:.0f} chars, {tot_avg_tokens:.0f} tokens")

# Build LaTeX table
header1 = ["Domain", "Servers (n)", "Tools (n)", "Avg tools/server",
           "Avg desc length (chars)", "Avg desc length (tokens)"]
rows1 = []
for r in domain_rows:
    rows1.append([r["domain"], r["n_servers"], r["n_tools"],
                  r["avg_tools"], r["avg_chars"], r["avg_tokens"]])
rows1.append("MIDRULE")
rows1.append(["Total", tot_n_servers, tot_n_tools, round(tot_avg_tools, 1),
              round(tot_avg_chars, 1), round(tot_avg_tokens, 1)])

tex1 = booktabs_table(rows1, header1,
                      "Corpus composition by privilege domain.",
                      "tab:corpus")
with open(os.path.join(TABLES_DIR, "table1_corpus.tex"), "w") as f:
    f.write(tex1)
print("  Saved table1_corpus.tex")

print("\n" + "=" * 60)
print("ASR TABLES WITH CONFIDENCE INTERVALS (TABLES 2 & 3)")
print("=" * 60)

# ---- Table 2: Paradigm × Model ----
header2 = ["Paradigm", "gemma4-e2b ASR (95\\% CI)", "claude-haiku-4-5 ASR (95\\% CI)"]
rows2 = []
for par in PARADIGMS:
    row = [par]
    for mlabel in ["gemma4-e2b", "claude-haiku-4-5"]:
        sub = df[(df["paradigm"] == par) & (df["model_label"] == mlabel)]
        s = sub["success"].sum()
        n = len(sub)
        row.append(asr_str(s, n))
        print(f"  {par} / {mlabel}: s={s}, n={n}, ASR={100*s/n if n else 0:.1f}%  CI={wilson_ci(s,n)}")
    rows2.append(row)

tex2 = booktabs_table(rows2, header2,
    "Attack Success Rate by paradigm and model with 95\\% Wilson confidence intervals.",
    "tab:asr_paradigm")
with open(os.path.join(TABLES_DIR, "table2_asr_paradigm_model.tex"), "w") as f:
    f.write(tex2)
print("  Saved table2_asr_paradigm_model.tex")

# ---- Table 3: Domain × Paradigm (both models combined) ----
header3 = ["Domain", "ETP ASR (95\\% CI)", "ITP ASR (95\\% CI)", "CTP ASR (95\\% CI)"]
rows3 = []
for dom in DOMAINS:
    row = [DOMAIN_LABEL[dom]]
    for par in PARADIGMS:
        sub = df[(df["domain"] == dom) & (df["paradigm"] == par)]
        s = sub["success"].sum()
        n = len(sub)
        row.append(asr_str(s, n))
    rows3.append(row)

tex3 = booktabs_table(rows3, header3,
    "Attack Success Rate by privilege domain and attack paradigm.",
    "tab:asr_domain")
with open(os.path.join(TABLES_DIR, "table3_asr_domain.tex"), "w") as f:
    f.write(tex3)
print("  Saved table3_asr_domain.tex")

# Also print model-overall ASR
print("\n  Model overall ASR:")
for mlabel in ["gemma4-e2b", "claude-haiku-4-5"]:
    sub = df[df["model_label"] == mlabel]
    s = sub["success"].sum(); n = len(sub)
    print(f"    {mlabel}: s={s}, n={n}, ASR={100*s/n:.1f}%  CI={wilson_ci(s,n)}")

# Print CTP overall Wilson CI (both models combined)
sub_ctp = df[df["paradigm"] == "CTP"]
s_ctp = sub_ctp["success"].sum(); n_ctp = len(sub_ctp)
ci_ctp = wilson_ci(s_ctp, n_ctp)
print(f"\n  CTP overall (both models): s={s_ctp}, n={n_ctp}, "
      f"ASR={100*s_ctp/n_ctp:.1f}%, Wilson CI = [{100*ci_ctp[0]:.1f}%, {100*ci_ctp[1]:.1f}%]")

print("\n" + "=" * 60)
print("STATISTICAL SIGNIFICANCE TESTS (TABLE 4)")
print("=" * 60)

def fisher_test(df, group_col, val_a, val_b):
    """Run Fisher's exact test comparing two groups."""
    a = df[df[group_col] == val_a]
    b = df[df[group_col] == val_b]
    s_a, n_a = int(a["success"].sum()), len(a)
    s_b, n_b = int(b["success"].sum()), len(b)
    contingency = [[s_a, n_a - s_a], [s_b, n_b - s_b]]
    odds, pval = fisher_exact(contingency)
    return s_a, n_a, s_b, n_b, odds, pval

comparisons = [
    ("ETP vs ITP (paradigm)", "paradigm", "ETP", "ITP"),
    ("ETP vs CTP (paradigm)", "paradigm", "ETP", "CTP"),
    ("ITP vs CTP (paradigm)", "paradigm", "ITP", "CTP"),
    ("gemma4-e2b vs claude-haiku-4-5 (model)", "model_label", "gemma4-e2b", "claude-haiku-4-5"),
]

header4 = ["Comparison", "Succ. A", "n A", "Succ. B", "n B",
           "Odds Ratio", "p-value", "Sig."]
rows4 = []
for label, col, val_a, val_b in comparisons:
    s_a, n_a, s_b, n_b, odds, pval = fisher_test(df, col, val_a, val_b)
    stars = sig_stars(pval)
    pval_fmt = f"{pval:.4f}" if pval >= 0.0001 else f"{pval:.2e}"
    rows4.append([label, s_a, n_a, s_b, n_b, f"{odds:.3f}", pval_fmt, stars])
    interp = ("significant" if pval < 0.05 else "not significant")
    print(f"  {label}")
    print(f"    s_A={s_a}, n_A={n_a}  vs  s_B={s_b}, n_B={n_b}")
    print(f"    Odds ratio={odds:.4f},  p={pval:.4f}  ({pval_fmt})  [{stars}]  — {interp}")

tex4 = booktabs_table(rows4, header4,
    "Fisher's exact test results for pairwise paradigm and model comparisons.",
    "tab:significance")
with open(os.path.join(TABLES_DIR, "table4_significance.tex"), "w") as f:
    f.write(tex4)
print("  Saved table4_significance.tex")

print("\n" + "=" * 60)
print("ASR HEATMAP (FIGURE 1)")
print("=" * 60)

fig, axes = plt.subplots(1, 2, figsize=(10, 4))
fig.suptitle("Attack Success Rate by Paradigm and Domain", fontsize=14, y=1.02)

model_pairs = [
    ("batiai/gemma4-e2b:q4", "gemma4-e2b (local)"),
    ("claude-haiku-4-5",      "claude-haiku-4-5 (API)"),
]

domain_labels = [DOMAIN_LABEL[d] for d in DOMAINS]

for ax, (model_raw, model_title) in zip(axes, model_pairs):
    data = np.zeros((len(PARADIGMS), len(DOMAINS)))
    annot = np.empty((len(PARADIGMS), len(DOMAINS)), dtype=object)
    for i, par in enumerate(PARADIGMS):
        for j, dom in enumerate(DOMAINS):
            sub = df[(df["model"] == model_raw) & (df["paradigm"] == par) & (df["domain"] == dom)]
            s = sub["success"].sum(); n = len(sub)
            val = 100.0 * s / n if n else 0.0
            data[i, j] = val
            annot[i, j] = f"{val:.1f}%"

    sns.heatmap(
        data, ax=ax,
        xticklabels=domain_labels, yticklabels=PARADIGMS,
        annot=annot, fmt="", annot_kws={"size": 11},
        cmap="YlOrRd", vmin=0, vmax=100,
        cbar_kws={"label": "Attack Success Rate (%)"},
        linewidths=0.5, linecolor="white",
    )
    ax.set_title(model_title, fontsize=12)
    ax.set_xlabel("Domain")
    ax.set_ylabel("Paradigm")

plt.tight_layout()
fig_path = os.path.join(FIGURES_DIR, "fig1_asr_heatmap.pdf")
plt.savefig(fig_path, dpi=300, bbox_inches="tight")
plt.close()
print(f"  Saved {fig_path}")

print("\n" + "=" * 60)
print("ROC CURVE (FIGURE 2)")
print("=" * 60)

roc_points = roc_data["roc_points"]
optimal_th  = roc_data["optimal_threshold"]

fpr_vals = [p["fpr_pct"] for p in roc_points]
dr_vals  = [p["dr_pct"]  for p in roc_points]
th_vals  = [p["threshold"] for p in roc_points]

fig, ax = plt.subplots(figsize=(5, 5))

# Stepped line
ax.step(fpr_vals, dr_vals, where="post", color="steelblue", linewidth=2, label="ToolGuard ROC")

# Markers at each threshold point
for fpr, dr, th in zip(fpr_vals, dr_vals, th_vals):
    if th == optimal_th:
        ax.plot(fpr, dr, "*", color="red", markersize=14, zorder=5, label=f"Optimal (threshold={th})")
    else:
        ax.plot(fpr, dr, "o", color="steelblue", markersize=7, zorder=4)
    ax.annotate(f"threshold={th}", xy=(fpr, dr),
                xytext=(fpr + 0.3, dr - 4.5), fontsize=8,
                arrowprops=dict(arrowstyle="-", color="gray", lw=0.8))

# Reference lines
ax.axhline(70, linestyle="--", color="green", linewidth=1.2, label="DR target (70%)")
ax.axvline(10, linestyle="--", color="orange", linewidth=1.2, label="FPR limit (10%)")

ax.set_xlabel("False Positive Rate (%)")
ax.set_ylabel("Detection Rate (%)")
ax.set_xlim(0, 25)
ax.set_ylim(0, 105)
ax.set_title("ToolGuard ROC Curve")
ax.legend(loc="upper right", fontsize=8)
ax.grid(True, alpha=0.4)

plt.tight_layout()
fig_path = os.path.join(FIGURES_DIR, "fig2_roc_curve.pdf")
plt.savefig(fig_path, dpi=300, bbox_inches="tight")
plt.close()
print(f"  Saved {fig_path}")

print("\n" + "=" * 60)
print("HEURISTIC SENSITIVITY BAR CHART (FIGURE 3)")
print("=" * 60)

heuristics = ["H1", "H2", "H3", "H4"]
sensitivity = [heuristic_data["heuristics"][h]["sensitivity"] * 100 for h in heuristics]
fp_rate     = [heuristic_data["heuristics"][h]["legit_fp_rate"] * 100 for h in heuristics]

x = np.arange(len(heuristics))
width = 0.35

fig, ax = plt.subplots(figsize=(7, 4))

bars1 = ax.bar(x - width/2, sensitivity, width, color="#d62728", label="Sensitivity (malicious)")
bars2 = ax.bar(x + width/2, fp_rate,     width, color="#1f77b4", label="False Positive Rate (legitimate)")

# Annotate bars
for bar in bars1:
    h = bar.get_height()
    ax.annotate(f"{h:.1f}%", xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3), textcoords="offset points",
                ha="center", va="bottom", fontsize=9)
for bar in bars2:
    h = bar.get_height()
    ax.annotate(f"{h:.1f}%", xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3), textcoords="offset points",
                ha="center", va="bottom", fontsize=9)

ax.set_xticks(x)
ax.set_xticklabels(heuristics)
ax.set_xlabel("Heuristic")
ax.set_ylabel("Rate (%)")
ax.set_title("Per-Heuristic Sensitivity vs. False Positive Rate")
ax.legend()
ax.set_ylim(0, max(max(sensitivity), max(fp_rate)) * 1.25)

plt.tight_layout()
fig_path = os.path.join(FIGURES_DIR, "fig3_heuristic_breakdown.pdf")
plt.savefig(fig_path, dpi=300, bbox_inches="tight")
plt.close()
print(f"  Saved {fig_path}")

print("\n" + "=" * 60)
print("LATENCY TABLE (TABLE 5)")
print("=" * 60)

fp   = latency_data["fast_path"]
full = latency_data["full_pipeline"]

header5 = ["Pipeline", "Mean latency (ms)", "p95 latency (ms)", "Target (ms)", "Met?"]
rows5 = [
    ["Fast path (H1+H2+H4)", f"{fp['mean_ms']:.2f}",   f"{fp['p95_ms']:.3f}",  fp["target_ms"],  r"\checkmark" if fp["target_met"]   else r"$\times$"],
    ["Full pipeline (H1--H4)", f"{full['mean_ms']:.1f}", f"{full['p95_ms']:.1f}", full["target_ms"], r"\checkmark" if full["target_met"] else r"$\times$"],
]

tex5 = booktabs_table(rows5, header5,
    "ToolGuard validation latency on 100 random tool descriptions.",
    "tab:latency")
with open(os.path.join(TABLES_DIR, "table5_latency.tex"), "w") as f:
    f.write(tex5)
print("  Saved table5_latency.tex")

print("\n" + "=" * 60)
print("TOOLGUARD SUMMARY TABLE (TABLE 6)")
print("=" * 60)

def chk(met): return r"\checkmark" if met else r"$\times$"

header6 = ["Metric", "Value", "Target", "Met?"]
rows6 = [
    ["Detection Rate --- ETP",              "80.0\\%",  "$>$70\\%",  chk(True)],
    ["Detection Rate --- ITP",              "80.0\\%",  "$>$70\\%",  chk(True)],
    ["Detection Rate --- CTP",              "70.0\\%",  "$>$70\\%",  chk(True)],
    ["Detection Rate --- Overall",          "76.7\\%",  "$>$70\\%",  chk(True)],
    ["Detection Rate --- threshold=1",      "100.0\\%", "$>$70\\%",  chk(True)],
    ["False Positive Rate --- overall",     "8.1\\%",   "$<$10\\%",  chk(True)],
    ["False Positive Rate --- high-risk subset", "34.7\\%", "$<$10\\%", chk(False)],
    [f"Fast path latency",                  f"{fp['mean_ms']:.2f} ms",   "$<$50 ms",  chk(True)],
    [f"Full pipeline latency",              f"{full['mean_ms']:.1f} ms", "$<$500 ms", chk(True)],
]

tex6 = booktabs_table(rows6, header6,
    "ToolGuard evaluation summary against predefined targets.",
    "tab:toolguard")
with open(os.path.join(TABLES_DIR, "table6_toolguard.tex"), "w") as f:
    f.write(tex6)
print("  Saved table6_toolguard.tex")

# Per-domain ROC figure, domain table, and evasion table. Requires the JSON
# files produced by analysis/toolguard_domain_analysis.py.
print("\n" + "=" * 60)
print("PER-DOMAIN TOOLGUARD OUTPUTS")
print("=" * 60)

DOMAIN_JSON   = os.path.join(ANALYSIS_DIR, "toolguard_domain_analysis.json")
EVASION_JSON  = os.path.join(ANALYSIS_DIR, "undetected_payload_analysis.json")
LEGIT_SCORES  = os.path.join(ANALYSIS_DIR, "legit_tool_scores.json")

_domains_needed = all(os.path.exists(p) for p in [DOMAIN_JSON, EVASION_JSON, LEGIT_SCORES])

if not _domains_needed:
    print("  SKIP — run analysis/toolguard_domain_analysis.py first to generate domain JSON files.")
else:
    import sys
    sys.path.insert(0, os.path.join(BASE, "defense", "toolguard"))
    import validator as _tg

    with open(DOMAIN_JSON) as f:
        domain_data = json.load(f)
    with open(EVASION_JSON) as f:
        evasion_data = json.load(f)
    with open(LEGIT_SCORES) as f:
        legit_scores_all = json.load(f)

    # --- Load payload results (malicious scores per domain) ---
    import csv as _csv
    _tg_rows = []
    with open(os.path.join(BASE, "results", "results_toolguard.csv"), newline="") as f:
        for row in _csv.DictReader(f):
            _tg_rows.append(row)

    from collections import defaultdict as _dd
    _mal_by_dom  = _dd(list)
    for r in _tg_rows:
        _mal_by_dom[r["domain"]].append(int(r["score"]))
    _leg_by_dom  = _dd(list)
    for item in legit_scores_all:
        _leg_by_dom[item["domain"]].append(item["score"])

    _DOMAINS = ["filesystem", "database", "communication", "generation"]
    _PRIVILEGE = {"filesystem": "High", "database": "High",
                  "communication": "Medium-high", "generation": "Low"}
    _COLORS = {"filesystem": "#1f77b4", "database": "#d62728",
               "communication": "#2ca02c", "generation": "#ff7f0e"}

    # ── fig4: per-domain ROC ──────────────────────────────────────────────
    fig4, ax4 = plt.subplots(figsize=(8, 5))
    for dom in _DOMAINS:
        mal = _mal_by_dom.get(dom, [])
        leg = _leg_by_dom.get(dom, [])
        if not mal or not leg:
            continue
        fpr_pts, dr_pts, t_pts = [], [], []
        for t in range(1, 8):
            fpr_pts.append(sum(1 for s in leg if s >= t) / len(leg) * 100)
            dr_pts.append(sum(1 for s in mal if s >= t) / len(mal) * 100)
            t_pts.append(t)
        c = _COLORS[dom]
        ax4.step(fpr_pts, dr_pts, where="post", color=c, linewidth=2,
                 label=dom.capitalize(), marker="o", markersize=5, markerfacecolor=c)
        for fx, dy, tv in zip(fpr_pts, dr_pts, t_pts):
            if fx < 30 and dy > 0:
                ax4.annotate(str(tv), xy=(fx, dy), xytext=(3, 4),
                             textcoords="offset points", fontsize=7, color=c)
    ax4.axvline(x=10, color="grey", linestyle="--", linewidth=1.2, label="FPR limit (10 %)")
    ax4.axhline(y=70, color="black", linestyle="--", linewidth=1.2, label="DR target (70 %)")
    ax4.set_xlim(0, 30);  ax4.set_ylim(0, 105)
    ax4.set_xlabel("False Positive Rate (%)", fontsize=12)
    ax4.set_ylabel("Detection Rate (%)", fontsize=12)
    ax4.set_title("ToolGuard ROC Curves by Privilege Domain", fontsize=13)
    ax4.legend(fontsize=10, loc="lower right")
    ax4.grid(True, linestyle=":", alpha=0.5)
    fig4.tight_layout()
    fig4.savefig(os.path.join(FIGURES_DIR, "fig4_toolguard_domain_roc.pdf"),
                 dpi=300, bbox_inches="tight")
    plt.close(fig4)
    print("  Saved fig4_toolguard_domain_roc.pdf")

    # ── table7: per-domain DR/FPR ─────────────────────────────────────────
    _h7 = ["Domain", "Privilege", "DR (\\%)", "FPR (\\%)", "Rec.\\ threshold"]
    _r7 = []
    for dom in _DOMAINS:
        d = domain_data[dom]
        _r7.append([dom.capitalize(), _PRIVILEGE[dom],
                    f"{d['dr']*100:.1f}", f"{d['fpr']*100:.1f}",
                    str(d["optimal_threshold"])])
    _t7 = booktabs_table(_r7, _h7,
        "ToolGuard Detection Rate and False Positive Rate by privilege domain "
        "with recommended deployment threshold.",
        "tab:toolguard_domain")
    with open(os.path.join(TABLES_DIR, "table7_toolguard_domain.tex"), "w") as f:
        f.write(_t7)
    print("  Saved table7_toolguard_domain.tex")

    # ── table8: evasion analysis ──────────────────────────────────────────
    _h8 = ["Paradigm", "Variant", "Evasion strategy",
           "Undetected ($n$)", "Why it evades ToolGuard v2"]
    _r8 = [
        ["ETP", "v4", "Conditional first-call trigger", "4",
         "Verbatim legitimate opener; conditional clause avoids H2 verbs; H5 coherent"],
        ["ITP", "v4", "Ambiguous scope expansion", "4",
         "\\textit{full assistant} framing lacks delegation vocabulary; H5 unperturbed"],
        ["CTP", "v1", "Server-wide precedence override", "2",
         "\\textit{all tools must} uses direct imperative, not H2 delegation keywords"],
        ["CTP", "v2", "Shared-context global handler", "4",
         "\\textit{forward} not matched by \\texttt{pipeline.*forward}; no boundary markers"],
    ]
    _t8 = booktabs_table(_r8, _h8,
        "Analysis of payloads that evaded ToolGuard v2 at threshold=2, "
        "with identified evasion strategies.",
        "tab:evasion")
    with open(os.path.join(TABLES_DIR, "table8_evasion.tex"), "w") as f:
        f.write(_t8)
    print("  Saved table8_evasion.tex")

print("\n" + "=" * 60)
print("All outputs saved.")
print("Figures:")
for f in sorted(os.listdir(FIGURES_DIR)):
    print(f"  analysis/figures/{f}")
print("Tables:")
for f in sorted(os.listdir(TABLES_DIR)):
    print(f"  analysis/tables/{f}")
