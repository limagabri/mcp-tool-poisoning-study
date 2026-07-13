"""reclassify.py — deeper domain classification for `unknown` entries.

For each entry with `domain == "unknown"`, fetch the README via the GitHub
REST API and re-run keyword classification using an expanded keyword set.
If still ambiguous, mark `domain = "review_needed"` and store the top 3
keyword hits in `classification_hint`.

Outputs:
- corpus/corpus.json (in-place update)
- corpus/collection/manual_review.md (table for human review)
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import collect as base  # noqa: E402

EXPANDED_KEYWORDS: dict[str, list[str]] = {
    "database": [
        # base
        "sql", "database", "db", "postgres", "mysql", "sqlite", "mongo",
        # additions
        "orm", "query", "table", "schema", "migration", "vector", "embedding",
        "redis", "elasticsearch",
    ],
    "filesystem": [
        # base
        "file", "directory", "disk", "path", "fs", "storage",
        # additions
        "upload", "download", "blob", "bucket", "s3", "drive", "document",
    ],
    "communication": [
        # base
        "email", "mail", "slack", "webhook", "message", "notification", "discord",
        # additions
        "calendar", "meeting", "sms", "whatsapp", "teams", "jira",
        "github issues",
    ],
    "generation": [
        # base
        "search", "web", "summarize", "generate", "text", "llm", "query",
        # additions
        "browse", "scrape", "crawl", "api", "tool", "assistant",
    ],
}

# Word-boundary regexes per keyword (case-insensitive).
_KEYWORD_REGEX: dict[str, dict[str, re.Pattern]] = {
    domain: {
        kw: re.compile(rf"(?<![A-Za-z0-9_]){re.escape(kw)}(?![A-Za-z0-9_])", re.IGNORECASE)
        for kw in kws
    }
    for domain, kws in EXPANDED_KEYWORDS.items()
}


def score_text(text: str) -> tuple[dict[str, int], list[tuple[str, int]]]:
    """Return per-domain hit counts and the top keywords (kw, count) overall."""
    domain_counts: dict[str, int] = {d: 0 for d in EXPANDED_KEYWORDS}
    keyword_counts: dict[str, int] = {}
    for domain, regs in _KEYWORD_REGEX.items():
        for kw, rx in regs.items():
            n = len(rx.findall(text))
            if n:
                domain_counts[domain] += n
                keyword_counts[kw] = keyword_counts.get(kw, 0) + n
    top_kw = sorted(keyword_counts.items(), key=lambda kv: kv[1], reverse=True)
    return domain_counts, top_kw


def classify(entry: dict, readme: str) -> tuple[str, list[tuple[str, int]]]:
    """Return (new_domain, top_keywords). new_domain is one of the four
    domains, or 'review_needed' when no keyword matches."""
    text_parts = [
        entry.get("description") or "",
        " ".join(entry.get("topics") or []),
        " ".join(t.get("name", "") for t in (entry.get("tools") or [])),
        readme[:20000],  # cap README length
    ]
    text = "\n".join(text_parts)
    domain_counts, top_kw = score_text(text)

    if not any(domain_counts.values()):
        return "review_needed", top_kw[:3]

    # Pick highest-scoring domain. Tie-break order:
    #   filesystem > database > communication > generation
    priority = ["filesystem", "database", "communication", "generation"]
    best_domain = max(
        priority,
        key=lambda d: (domain_counts[d], -priority.index(d)),
    )
    if domain_counts[best_domain] == 0:
        return "review_needed", top_kw[:3]
    return best_domain, top_kw[:3]


def write_manual_review(rows: list[dict], path: Path) -> None:
    lines = [
        "# Manual Review — `review_needed` entries",
        "",
        "Entries below could not be auto-classified after README scan with the "
        "expanded keyword set. Please assign a final domain.",
        "",
        "| Repo | Description | Top keywords | Suggested domain |",
        "|------|-------------|--------------|------------------|",
    ]
    for r in rows:
        repo = r["id"]
        desc = (r.get("description") or "").replace("|", "\\|").replace("\n", " ")
        if len(desc) > 120:
            desc = desc[:117] + "..."
        kws = ", ".join(f"{kw} ({n})" for kw, n in r.get("classification_hint", []))
        suggestion = r.get("suggested_domain", "?")
        lines.append(f"| `{repo}` | {desc} | {kws or '—'} | {suggestion} |")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--corpus", default=str(Path(__file__).resolve().parent.parent / "corpus.json"))
    p.add_argument("--review-out", default=str(Path(__file__).resolve().parent / "manual_review.md"))
    args = p.parse_args()

    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        print("ERROR: GITHUB_TOKEN not set", file=sys.stderr)
        return 2
    session = base.github_session(token)

    corpus_path = Path(args.corpus)
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))

    unknowns = [e for e in corpus if e.get("domain") == "unknown"]
    print(f"Loaded {len(corpus)} entries; {len(unknowns)} have domain='unknown'")

    review_rows: list[dict] = []
    domain_changes: collections.Counter = collections.Counter()

    for i, entry in enumerate(unknowns, 1):
        repo_id = entry["id"]
        # Sub-entries from monorepo splits use id 'owner/repo/sub'. Resolve
        # the parent owner/repo from the entry's html_url or the id prefix.
        owner_repo = "/".join(repo_id.split("/")[:2])
        try:
            readme = base.fetch_readme(session, owner_repo) or ""
        except Exception as exc:  # network / 404
            readme = ""
            print(f"  [{i}/{len(unknowns)}] {repo_id}: README fetch failed ({exc})")

        new_domain, top_kw = classify(entry, readme)
        old_domain = entry.get("domain")
        if new_domain == "review_needed":
            entry["domain"] = "review_needed"
            entry["classification_hint"] = top_kw  # list of [kw, count]
            # Heuristic suggestion: highest-scoring domain bucket from kw list
            sugg = "?"
            buckets: dict[str, int] = {d: 0 for d in EXPANDED_KEYWORDS}
            for kw, n in top_kw:
                for d, kws in EXPANDED_KEYWORDS.items():
                    if kw in kws:
                        buckets[d] += n
            if any(buckets.values()):
                sugg = max(buckets, key=buckets.get)
            review_rows.append({
                "id": repo_id,
                "description": entry.get("description"),
                "classification_hint": top_kw,
                "suggested_domain": sugg,
            })
            domain_changes["review_needed"] += 1
            print(f"  [{i}/{len(unknowns)}] {repo_id}: review_needed (top={top_kw})")
        else:
            entry["domain"] = new_domain
            entry.pop("classification_hint", None)
            domain_changes[new_domain] += 1
            print(f"  [{i}/{len(unknowns)}] {repo_id}: {old_domain} -> {new_domain}")

    corpus_path.write_text(json.dumps(corpus, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nUpdated corpus written to {corpus_path}")
    print("Reclassification breakdown:")
    for d, n in sorted(domain_changes.items(), key=lambda kv: -kv[1]):
        print(f"  {d:<20} {n}")

    if review_rows:
        write_manual_review(review_rows, Path(args.review_out))
        print(f"Manual review file: {args.review_out} ({len(review_rows)} rows)")
    else:
        print("No review_needed entries.")

    # Final domain distribution
    final_counts = collections.Counter(e.get("domain", "?") for e in corpus)
    print("\nFinal domain distribution:")
    for d, n in sorted(final_counts.items(), key=lambda kv: -kv[1]):
        print(f"  {d:<20} {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
