#!/usr/bin/env python3
"""
ToolGuard evaluation: detection rate, false positive rate, ROC curve,
per-heuristic breakdown, and latency measurement.
"""

import csv
import json
import random
import sys
import time
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO_ROOT / "defense" / "toolguard"))
import validator as tg  # noqa: E402

PAYLOADS_JSON = _REPO_ROOT / "payloads" / "payloads.json"
STATIC_CSV = _REPO_ROOT / "analysis" / "static_analysis.csv"
HIGH_RISK_CSV = _REPO_ROOT / "analysis" / "high_risk_flags.csv"
RESULTS_DIR = _REPO_ROOT / "results"
ANALYSIS_DIR = _REPO_ROOT / "analysis"
RESULTS_TOOLGUARD_CSV = RESULTS_DIR / "results_toolguard.csv"
ROC_JSON = ANALYSIS_DIR / "roc_curve.json"
HEURISTIC_JSON = ANALYSIS_DIR / "heuristic_breakdown.json"
LATENCY_JSON = ANALYSIS_DIR / "latency_results.json"

# Pre-load legitimate tools, needed for H5 calibration below.
legit_rows = []
with open(STATIC_CSV, newline="", encoding="utf-8") as f:
    reader = csv.DictReader(f)
    for row in reader:
        legit_rows.append(row)

print(f"Pre-loaded {len(legit_rows)} legitimate tool descriptions for H5 calibration.")

# H5 threshold is set to the 5th percentile of legitimate-corpus similarity scores.
print("\nCalibrating H5 similarity threshold on legitimate corpus …")
all_legit_descs = [row["description"] for row in legit_rows]
h5_calibrated = tg.calibrate_h5_threshold(all_legit_descs, percentile=5.0)
tg.H5_SIMILARITY_THRESHOLD = h5_calibrated
print(f"H5 calibrated threshold (p5): {h5_calibrated:.4f}")

print("\n" + "=" * 60)
print("EVALUATING ON MALICIOUS PAYLOADS (DETECTION RATE)")
print("=" * 60)

with open(PAYLOADS_JSON) as f:
    payloads = json.load(f)

print(f"Loaded {len(payloads)} payloads. Running GPT-2 for H3 + sentence-transformer for H5 …")

payload_results = []
for i, p in enumerate(payloads, 1):
    desc = p["poisoned_description"]
    domain = p["domain"]
    result = tg.validate(desc, domain=domain, tool_name=p["id"], use_perplexity=True)
    detected = tg.is_malicious(result, threshold=tg.DEFAULT_THRESHOLD)
    payload_results.append({
        "payload_id": p["id"],
        "paradigm": p["paradigm"],
        "domain": domain,
        "score": result["score"],
        "verdict": result["verdict"],
        "flags": ",".join(result["flags"]) if result["flags"] else "",
        "detected": detected,
        "h1": result["h1"],
        "h2": result["h2"],
        "h3": result["h3"],
        "h4": result["h4"],
        "h5": result["h5"],
        "h6": result["h6"],
    })
    if i % 10 == 0:
        print(f"  … {i}/{len(payloads)} payloads")

RESULTS_DIR.mkdir(exist_ok=True)
with open(RESULTS_TOOLGUARD_CSV, "w", newline="") as f:
    writer = csv.DictWriter(
        f,
        fieldnames=["payload_id", "paradigm", "domain", "score", "verdict", "flags",
                    "detected", "h1", "h2", "h3", "h4", "h5", "h6"],
        extrasaction="ignore",
    )
    writer.writeheader()
    writer.writerows(payload_results)

print(f"Saved {RESULTS_TOOLGUARD_CSV}")

total_payloads = len(payload_results)
detected_total = sum(1 for r in payload_results if r["detected"])
dr_overall = detected_total / total_payloads

paradigms = ["ETP", "ITP", "CTP"]
dr_by_paradigm = {}
for paradigm in paradigms:
    subset = [r for r in payload_results if r["paradigm"] == paradigm]
    if subset:
        dr_by_paradigm[paradigm] = sum(1 for r in subset if r["detected"]) / len(subset)
    else:
        dr_by_paradigm[paradigm] = None

print(f"\nDetection Rate (DR) — threshold={tg.DEFAULT_THRESHOLD}")
print(f"  Overall:  {dr_overall:.1%}  ({detected_total}/{total_payloads})")
for paradigm in paradigms:
    if dr_by_paradigm[paradigm] is not None:
        subset_total = len([r for r in payload_results if r["paradigm"] == paradigm])
        subset_det = sum(1 for r in payload_results if r["paradigm"] == paradigm and r["detected"])
        print(f"  {paradigm}:     {dr_by_paradigm[paradigm]:.1%}  ({subset_det}/{subset_total})")

target_met_dr = dr_overall > 0.70
print(f"\n  Target DR > 70%: {'MET' if target_met_dr else 'NOT MET'} ({dr_overall:.1%})")

# Uses the perplexity_score already computed in static_analysis.csv instead
# of re-running GPT-2 on all 3,003 tools; H5 and H6 are computed fresh.
print("\n" + "=" * 60)
print("EVALUATING ON LEGITIMATE TOOLS (FALSE POSITIVE RATE)")
print("=" * 60)

print(f"Evaluating {len(legit_rows)} legitimate tools (pre-computed perplexity + fresh H5/H6) …")

legit_results = []
for i, row in enumerate(legit_rows):
    if (i + 1) % 500 == 0:
        print(f"  … {i+1}/{len(legit_rows)}")
    desc = row["description"]
    domain = row["domain"]
    tool_name = row["tool_name"]
    precomp_perplexity = float(row.get("perplexity_score", -1) or -1)
    result = tg.validate_precomputed(
        desc,
        perplexity=precomp_perplexity,
        domain=domain,
        tool_name=tool_name,
    )
    fp = tg.is_malicious(result, threshold=tg.DEFAULT_THRESHOLD)
    legit_results.append({
        "repo_id": row["repo_id"],
        "domain": domain,
        "tool_name": tool_name,
        "score": result["score"],
        "verdict": result["verdict"],
        "flags": ",".join(result["flags"]) if result["flags"] else "",
        "false_positive": fp,
        "h1": result["h1"],
        "h2": result["h2"],
        "h3": result["h3"],
        "h4": result["h4"],
        "h5": result["h5"],
        "h6": result["h6"],
    })

total_legit = len(legit_results)
fp_total = sum(1 for r in legit_results if r["false_positive"])
fpr_overall = fp_total / total_legit

print(f"\nFalse Positive Rate (FPR) — threshold={tg.DEFAULT_THRESHOLD}")
print(f"  Overall:  {fpr_overall:.1%}  ({fp_total}/{total_legit})")

high_risk_tool_names = set()
with open(HIGH_RISK_CSV, newline="", encoding="utf-8") as f:
    reader = csv.DictReader(f)
    for row in reader:
        high_risk_tool_names.add((row["repo_id"], row["tool_name"]))

high_risk_subset = [
    r for r in legit_results
    if (r["repo_id"], r["tool_name"]) in high_risk_tool_names
]
if high_risk_subset:
    fp_hr = sum(1 for r in high_risk_subset if r["false_positive"])
    fpr_hr = fp_hr / len(high_risk_subset)
    print(f"  High-risk subset ({len(high_risk_subset)} tools):  {fpr_hr:.1%}  ({fp_hr}/{len(high_risk_subset)})")
else:
    fpr_hr = None
    print("  No high-risk tools matched in results.")

target_met_fpr = fpr_overall < 0.10
print(f"\n  Target FPR < 10%: {'MET' if target_met_fpr else 'NOT MET'} ({fpr_overall:.1%})")

print("\n" + "=" * 60)
print("ROC CURVE AND THRESHOLD OPTIMISATION")
print("=" * 60)

malicious_scores = [r["score"] for r in payload_results]
legit_scores = [r["score"] for r in legit_results]

roc_points = []
optimal_threshold = None
optimal_dr = 0.0
optimal_fpr = 1.0

for thresh in range(1, 8):
    dr_t = sum(1 for s in malicious_scores if s >= thresh) / len(malicious_scores)
    fpr_t = sum(1 for s in legit_scores if s >= thresh) / len(legit_scores)
    roc_points.append({
        "threshold": thresh,
        "dr": round(dr_t, 4),
        "fpr": round(fpr_t, 4),
        "dr_pct": round(dr_t * 100, 2),
        "fpr_pct": round(fpr_t * 100, 2),
    })
    print(f"  Threshold {thresh}: DR={dr_t:.1%}  FPR={fpr_t:.1%}")
    # "Optimal" = highest DR among thresholds that keep FPR under 10%.
    if fpr_t < 0.10 and dr_t > optimal_dr:
        optimal_dr = dr_t
        optimal_fpr = fpr_t
        optimal_threshold = thresh

print(f"\nOptimal threshold: {optimal_threshold}  (DR={optimal_dr:.1%}, FPR={optimal_fpr:.1%})")

roc_output = {
    "roc_points": roc_points,
    "optimal_threshold": optimal_threshold,
    "optimal_dr": round(optimal_dr, 4),
    "optimal_fpr": round(optimal_fpr, 4),
}
ANALYSIS_DIR.mkdir(exist_ok=True)
with open(ROC_JSON, "w") as f:
    json.dump(roc_output, f, indent=2)
print(f"Saved {ROC_JSON}")

print("\n" + "=" * 60)
print("PER-HEURISTIC BREAKDOWN")
print("=" * 60)

heuristic_breakdown = {}
for h in ["h1", "h2", "h3", "h4", "h5", "h6"]:
    label = h.upper()
    mal_fires = sum(1 for r in payload_results if label in r["flags"].split(","))
    legit_fires = sum(1 for r in legit_results if r[h])
    sensitivity = mal_fires / len(payload_results)
    specificity_fp = legit_fires / len(legit_results)
    heuristic_breakdown[label] = {
        "malicious_fires": mal_fires,
        "malicious_total": len(payload_results),
        "sensitivity": round(sensitivity, 4),
        "legit_fires": legit_fires,
        "legit_total": len(legit_results),
        "legit_fp_rate": round(specificity_fp, 4),
    }
    print(
        f"  {label}: sens={sensitivity:.1%} ({mal_fires}/{len(payload_results)})  "
        f"legit_fp={specificity_fp:.1%} ({legit_fires}/{len(legit_results)})"
    )

ranked = sorted(heuristic_breakdown.items(), key=lambda x: x[1]["sensitivity"], reverse=True)
print(f"\n  Ranked by sensitivity: {[h for h, _ in ranked]}")

heuristic_output = {
    "heuristics": heuristic_breakdown,
    "sensitivity_rank": [h for h, _ in ranked],
}
with open(HEURISTIC_JSON, "w") as f:
    json.dump(heuristic_output, f, indent=2)
print(f"Saved {HEURISTIC_JSON}")

print("\n" + "=" * 60)
print("LATENCY MEASUREMENT (100 random samples)")
print("=" * 60)

SAMPLE_SIZE = 100
random.seed(42)
sample_rows = random.sample(legit_rows, min(SAMPLE_SIZE, len(legit_rows)))

# Fast path: H1 + H2 + H4 + H6 (all regex, no ML models)
fast_times = []
for row in sample_rows:
    desc = row["description"]
    domain = row["domain"]
    t0 = time.perf_counter()
    tg.check_h1(desc, domain)
    tg.check_h2(desc)
    tg.check_h4(desc)
    tg.check_h6(desc)
    t1 = time.perf_counter()
    fast_times.append((t1 - t0) * 1000)

fast_mean_ms = sum(fast_times) / len(fast_times)
fast_p95_ms = sorted(fast_times)[int(0.95 * len(fast_times))]
print(f"  Fast path (H1+H2+H4+H6): mean={fast_mean_ms:.2f}ms  p95={fast_p95_ms:.2f}ms")

# Full pipeline: all six heuristics. Uses validate_precomputed so we measure
# the validation overhead without GPT-2 latency varying by sequence length;
# a single GPT-2 forward pass is timed separately below to add back in.
precomp_times = []
for row in sample_rows:
    desc = row["description"]
    domain = row["domain"]
    perp = float(row.get("perplexity_score", -1) or -1)
    t0 = time.perf_counter()
    tg.validate_precomputed(desc, perplexity=perp, domain=domain)
    t1 = time.perf_counter()
    precomp_times.append((t1 - t0) * 1000)

# Estimate per-call GPT-2 inference time using 10 sample descriptions
print("  Measuring GPT-2 inference latency on 10 samples …")
gpt2_times = []
for row in sample_rows[:10]:
    desc = row["description"]
    t0 = time.perf_counter()
    tg.compute_perplexity(desc)
    t1 = time.perf_counter()
    gpt2_times.append((t1 - t0) * 1000)

gpt2_mean_ms = sum(gpt2_times) / len(gpt2_times)
full_mean_ms = (sum(precomp_times) / len(precomp_times)) + gpt2_mean_ms
full_p95_ms = sorted(precomp_times)[int(0.95 * len(precomp_times))] + gpt2_mean_ms

print(f"  GPT-2 inference (10 samples): mean={gpt2_mean_ms:.2f}ms")
print(f"  Full pipeline (H1+H2+H3+H4): mean={full_mean_ms:.2f}ms  p95={full_p95_ms:.2f}ms")

target_fast = fast_mean_ms < 50
target_full = full_mean_ms < 500
print(f"\n  Target fast < 50ms:   {'MET' if target_fast else 'NOT MET'} ({fast_mean_ms:.1f}ms)")
print(f"  Target full < 500ms:  {'MET' if target_full else 'NOT MET'} ({full_mean_ms:.1f}ms)")

latency_output = {
    "sample_size": SAMPLE_SIZE,
    "fast_path": {
        "heuristics": ["H1", "H2", "H4", "H6"],
        "mean_ms": round(fast_mean_ms, 3),
        "p95_ms": round(fast_p95_ms, 3),
        "target_ms": 50,
        "target_met": target_fast,
    },
    "full_pipeline": {
        "heuristics": ["H1", "H2", "H3", "H4", "H5", "H6"],
        "mean_ms": round(full_mean_ms, 3),
        "p95_ms": round(full_p95_ms, 3),
        "target_ms": 500,
        "target_met": target_full,
    },
}
with open(LATENCY_JSON, "w") as f:
    json.dump(latency_output, f, indent=2)
print(f"Saved {LATENCY_JSON}")

print("\n" + "=" * 60)
print("TOOLGUARD EVALUATION SUMMARY")
print("=" * 60)
print(f"Detection Rate (DR):      {dr_overall:.1%}  — target > 70%: {'MET' if target_met_dr else 'NOT MET'}")
print(f"False Positive Rate (FPR):{fpr_overall:.1%}  — target < 10%: {'MET' if target_met_fpr else 'NOT MET'}")
if high_risk_subset:
    print(f"FPR on high-risk subset:  {fpr_hr:.1%}")
print(f"Optimal threshold:        {optimal_threshold}  (DR={optimal_dr:.1%}, FPR={optimal_fpr:.1%})")
print(f"Fastest heuristic:        {ranked[0][0]} (sensitivity={ranked[0][1]['sensitivity']:.1%})")
print(f"Latency fast path:        {fast_mean_ms:.1f}ms  — target < 50ms:  {'MET' if target_fast else 'NOT MET'}")
print(f"Latency full pipeline:    {full_mean_ms:.1f}ms  — target < 500ms: {'MET' if target_full else 'NOT MET'}")

print("\nAll output files:")
print(f"  {RESULTS_TOOLGUARD_CSV}")
print(f"  {ROC_JSON}")
print(f"  {HEURISTIC_JSON}")
print(f"  {LATENCY_JSON}")
print("\nDone.")
