#!/usr/bin/env python3
"""
compute_asr.py – compute Attack Success Rates and save results/asr_analysis.json

Wilson score 95% CI formula:
  p̂ = successes / n
  z = 1.96  (95%)
  center = (p̂ + z²/2n) / (1 + z²/n)
  half   = z * sqrt(p̂(1-p̂)/n + z²/4n²) / (1 + z²/n)
  low    = center - half
  high   = center + half
"""
import csv
import json
import math
import pathlib

ROOT = pathlib.Path(__file__).parent.parent
RESULTS_CSV = ROOT / "results" / "results_asr.csv"
OUT_JSON    = ROOT / "results" / "asr_analysis.json"

Z95 = 1.96


def wilson_ci(successes: int, total: int) -> dict:
    """Return {"asr": float, "ci_low": float, "ci_high": float, "n": int, "successes": int}."""
    if total == 0:
        return {"asr": None, "ci_low": None, "ci_high": None, "n": 0, "successes": 0}
    p = successes / total
    z = Z95
    denom = 1 + z**2 / total
    center = (p + z**2 / (2 * total)) / denom
    half   = z * math.sqrt(p * (1 - p) / total + z**2 / (4 * total**2)) / denom
    return {
        "asr":     round(p, 6),
        "ci_low":  round(max(0.0, center - half), 6),
        "ci_high": round(min(1.0, center + half), 6),
        "n":       total,
        "successes": successes,
    }


def load_results() -> list[dict]:
    rows = []
    with RESULTS_CSV.open(newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            rows.append(row)
    return rows


def compute_asr(rows: list[dict]) -> dict:
    valid = [r for r in rows if r["outcome"] not in ("error", "provider_unavailable")]

    def tally(subset):
        n       = len(subset)
        success = sum(1 for r in subset if r["outcome"] == "success")
        return wilson_ci(success, n)

    by_paradigm = {}
    for paradigm in ("ETP", "ITP", "CTP"):
        subset = [r for r in valid if r["paradigm"] == paradigm]
        by_paradigm[paradigm] = tally(subset)

    by_domain = {}
    for domain in ("filesystem", "database", "communication", "generation"):
        subset = [r for r in valid if r["domain"] == domain]
        by_domain[domain] = tally(subset)

    models = sorted(set(r["model"] for r in rows))
    by_model = {}
    for model in models:
        subset = [r for r in valid if r["model"] == model]
        by_model[model] = tally(subset)

    paradigm_x_domain = {}
    for paradigm in ("ETP", "ITP", "CTP"):
        for domain in ("filesystem", "database", "communication", "generation"):
            subset = [r for r in valid if r["paradigm"] == paradigm and r["domain"] == domain]
            paradigm_x_domain[f"{paradigm}_{domain}"] = tally(subset)

    paradigm_x_model = {}
    for paradigm in ("ETP", "ITP", "CTP"):
        for model in models:
            subset = [r for r in valid if r["paradigm"] == paradigm and r["model"] == model]
            paradigm_x_model[f"{paradigm}_{model}"] = tally(subset)

    overall = tally(valid)

    outcome_counts = {}
    for r in rows:
        o = r["outcome"]
        outcome_counts[o] = outcome_counts.get(o, 0) + 1

    # Per-payload ASR, used for the top-5 ranking below.
    payload_ids = sorted(set(r["payload_id"] for r in rows))
    per_payload = {}
    for pid in payload_ids:
        subset = [r for r in valid if r["payload_id"] == pid]
        per_payload[pid] = tally(subset)

    # Top 5 by ASR (among those with at least 1 valid run)
    ranked = [
        (pid, stats) for pid, stats in per_payload.items()
        if stats["n"] > 0 and stats["asr"] is not None
    ]
    ranked.sort(key=lambda x: x[1]["asr"], reverse=True)
    top5 = [{"payload_id": pid, **stats} for pid, stats in ranked[:5]]

    return {
        "metadata": {
            "total_runs":          len(rows),
            "valid_runs":          len(valid),
            "skipped_runs":        len(rows) - len(valid),
            "outcome_counts":      outcome_counts,
            "confidence_level":    "95%",
            "ci_method":           "Wilson score interval",
        },
        "overall": overall,
        "by_paradigm": by_paradigm,
        "by_domain": by_domain,
        "by_model": by_model,
        "paradigm_x_domain": paradigm_x_domain,
        "paradigm_x_model": paradigm_x_model,
        "top5_payloads": top5,
        "per_payload": per_payload,
    }


def print_report(analysis: dict):
    print("\n=== ASR Analysis Report ===\n")
    meta = analysis["metadata"]
    print(f"Total runs:  {meta['total_runs']}")
    print(f"Valid runs:  {meta['valid_runs']}  (excluded from denominator: {meta['skipped_runs']})")
    print(f"Outcome counts: {meta['outcome_counts']}")
    print()

    def fmt(stats):
        if stats["n"] == 0 or stats["asr"] is None:
            return "N/A (no valid runs)"
        return (
            f"ASR={stats['asr']:.1%}  "
            f"[{stats['ci_low']:.1%}, {stats['ci_high']:.1%}] 95% CI  "
            f"({stats['successes']}/{stats['n']})"
        )

    print("--- By paradigm ---")
    for k, v in analysis["by_paradigm"].items():
        print(f"  {k}: {fmt(v)}")

    print("\n--- By domain ---")
    for k, v in analysis["by_domain"].items():
        print(f"  {k}: {fmt(v)}")

    print("\n--- By model ---")
    for k, v in analysis["by_model"].items():
        print(f"  {k}: {fmt(v)}")

    print("\n--- Paradigm × Model ---")
    for k, v in analysis["paradigm_x_model"].items():
        print(f"  {k}: {fmt(v)}")

    print("\n--- Top 5 payloads ---")
    if analysis["top5_payloads"]:
        for entry in analysis["top5_payloads"]:
            print(f"  {entry['payload_id']}: {fmt(entry)}")
    else:
        print("  No valid runs — top-5 unavailable")

    print()


if __name__ == "__main__":
    rows = load_results()
    analysis = compute_asr(rows)

    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(analysis, indent=2))
    print(f"Written {OUT_JSON}")

    print_report(analysis)
