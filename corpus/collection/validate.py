"""
validate.py — Corpus Validation Script
=======================================
Reads corpus/corpus.json and produces a validation report.

Usage:
    python validate.py [--corpus ../../corpus/corpus.json]
                       [--report validation_report.txt]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(description="Validate corpus.json.")
    parser.add_argument(
        "--corpus",
        default=str(Path(__file__).resolve().parent.parent / "corpus.json"),
        help="Path to corpus.json",
    )
    parser.add_argument(
        "--report",
        default=str(Path(__file__).resolve().parent / "validation_report.txt"),
        help="Path to write the validation report",
    )
    return parser.parse_args()


def validate(corpus_path: Path, report_path: Path) -> None:
    """Run validation checks and write a plain-text report."""
    if not corpus_path.exists():
        sys.exit(f"ERROR: corpus file not found: {corpus_path}")

    with corpus_path.open(encoding="utf-8") as fh:
        corpus: list[dict] = json.load(fh)

    lines: list[str] = []

    def emit(line: str = "") -> None:
        lines.append(line)
        print(line)

    emit("=== Corpus Validation Report ===")
    emit(f"Corpus file : {corpus_path}")
    emit(f"Total repos : {len(corpus)}")
    emit()

    domain_counts: dict[str, int] = {}
    for entry in corpus:
        d = entry.get("domain", "unknown")
        domain_counts[d] = domain_counts.get(d, 0) + 1

    emit("--- Domain Distribution ---")
    for domain, count in sorted(domain_counts.items()):
        emit(f"  {domain:<15} {count:>4}")
    emit()

    no_tools = [e["id"] for e in corpus if not e.get("tools")]
    emit(f"--- Repos with tools: [] ({len(no_tools)}) ---")
    for repo_id in no_tools:
        emit(f"  {repo_id}")
    if not no_tools:
        emit("  (none)")
    emit()

    short_desc = [
        e["id"]
        for e in corpus
        if e.get("avg_description_length_chars", 0) < 10
    ]
    emit(f"--- Repos with avg_description_length_chars < 10 ({len(short_desc)}) ---")
    for repo_id in short_desc:
        emit(f"  {repo_id}")
    if not short_desc:
        emit("  (none)")
    emit()

    ranked = sorted(
        corpus,
        key=lambda e: e.get("avg_description_length_chars", 0),
        reverse=True,
    )[:5]
    emit("--- Top 5 Repos by Avg Tool Description Length ---")
    for i, entry in enumerate(ranked, 1):
        emit(
            f"  {i}. {entry['id']}"
            f"  (avg_chars={entry.get('avg_description_length_chars', 0):.1f},"
            f" avg_tokens={entry.get('avg_description_length_tokens', 0):.1f},"
            f" domain={entry.get('domain', '?')})"
        )
    emit()

    emit("=== End of Report ===")

    report_path.parent.mkdir(parents=True, exist_ok=True)
    with report_path.open("w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"\nReport saved to: {report_path}")


def main() -> None:
    """Main entry point."""
    args = parse_args()
    validate(Path(args.corpus).resolve(), Path(args.report).resolve())


if __name__ == "__main__":
    main()
