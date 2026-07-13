"""experiment_ready.py — produce corpus_experiment_ready.json.

Filters the main corpus down to repositories suitable for the attack
experiments and assigns an `experiment_priority` (1-3).
"""
from __future__ import annotations

import argparse
import collections
import json
from pathlib import Path

VALID_DOMAINS = {"filesystem", "database", "communication", "generation"}


def is_eligible(entry: dict) -> bool:
    if not (entry.get("tools") or []):
        return False
    if entry.get("confirmed_no_tools") is True:
        return False
    if (entry.get("avg_description_length_chars") or 0) < 10:
        return False
    if entry.get("domain") not in VALID_DOMAINS:
        return False
    # Exclude the original capped monorepo entry; keep split sub-entries.
    if entry.get("tools_truncated") is True:
        return False
    return True


def priority_score(entry: dict) -> int:
    domain = entry.get("domain")
    avg_chars = entry.get("avg_description_length_chars") or 0
    if domain in {"filesystem", "database"} and avg_chars > 100:
        return 3
    if domain == "communication" or 50 <= avg_chars <= 100:
        return 2
    if domain == "generation" and avg_chars < 50:
        return 1
    # Fallback for entries that don't match any rule (e.g. generation w/ 50-100).
    # The medium rule already absorbs 50-100; remaining cases get priority 2.
    return 2


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--corpus", default=str(Path(__file__).resolve().parent.parent / "corpus.json"))
    p.add_argument("--out", default=str(Path(__file__).resolve().parent.parent / "corpus_experiment_ready.json"))
    args = p.parse_args()

    corpus = json.loads(Path(args.corpus).read_text(encoding="utf-8"))
    eligible = [e for e in corpus if is_eligible(e)]

    for e in eligible:
        e["experiment_priority"] = priority_score(e)

    Path(args.out).write_text(
        json.dumps(eligible, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    by_domain = collections.Counter(e["domain"] for e in eligible)
    by_priority = collections.Counter(e["experiment_priority"] for e in eligible)

    print(f"Wrote {args.out}")
    print(f"\nTotal experiment-ready repos: {len(eligible)}\n")

    print("Breakdown by domain:")
    for d, n in sorted(by_domain.items(), key=lambda kv: -kv[1]):
        print(f"  {d:<14} {n}")

    print("\nBreakdown by priority:")
    for prio in (3, 2, 1):
        print(f"  priority={prio}  {by_priority.get(prio, 0)}")

    print("\nTop 10 by (priority, avg_description_length_chars):")
    top = sorted(
        eligible,
        key=lambda e: (
            -e["experiment_priority"],
            -(e.get("avg_description_length_chars") or 0),
        ),
    )[:10]
    print(f"  {'#':<3} {'priority':<8} {'avg_chars':<10} {'domain':<14} {'tools':<6} repo")
    for i, e in enumerate(top, 1):
        avg = e.get("avg_description_length_chars") or 0
        print(
            f"  {i:<3} {e['experiment_priority']:<8} "
            f"{avg:<10.1f} {e['domain']:<14} {len(e.get('tools') or []):<6} {e['id']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
