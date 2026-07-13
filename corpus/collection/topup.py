"""
topup.py — Run only Task A enrichment, prioritizing target domains
that have not met their quota. Ignores the global cap because the
monorepo split (Task C) legitimately inflated total entries.
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import collect as base
import enrich

log = logging.getLogger("topup")
logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)

TARGET_DOMAINS = {"database": 15, "communication": 15, "filesystem": 15}

# Bias mapping: which domain a query is "about"
QUERY_DOMAIN_HINT = {
    "topic:mcp-server postgres language:python": "database",
    "topic:mcp-server sqlite language:python": "database",
    "topic:mcp-server mysql language:python": "database",
    "topic:mcp-server database language:python stars:>5": "database",
    "topic:mcp-server email language:python": "communication",
    "topic:mcp-server gmail language:python": "communication",
    "topic:mcp-server slack language:python": "communication",
    "topic:mcp-server filesystem language:python": "filesystem",
    "topic:mcp-server files language:python stars:>5": "filesystem",
}

# Strong keyword overrides — checked before falling back to classify_domain.
DOMAIN_STRONG_KEYWORDS = {
    "database":      ["postgres", "postgresql", "mysql", "sqlite", "mariadb",
                      "mongodb", "duckdb", "redis", "clickhouse", "starrocks",
                      "snowflake", "bigquery", "neo4j", "rdbms", "sql"],
    "communication": ["email", "gmail", "smtp", "imap", "slack", "discord",
                      "whatsapp", "telegram", "teams", "outlook", "notify",
                      "messaging", "webhook", "sms"],
    "filesystem":    ["filesystem", "file system", "s3", "object storage",
                      "directory", "fileserver", "ftp", "nfs"],
}


def domain_with_hint(item: dict, tools: list, readme: str, hint: str) -> str:
    """Domain classification biased by query hint and strong keywords."""
    text = " ".join([
        (item.get("description") or "").lower(),
        " ".join((item.get("topics") or [])).lower(),
        " ".join(t["name"] for t in tools).lower(),
        readme.lower()[:5000],
    ])
    # Strong-keyword override for the hinted domain
    if hint in DOMAIN_STRONG_KEYWORDS:
        for kw in DOMAIN_STRONG_KEYWORDS[hint]:
            if kw in text:
                return hint
    # Otherwise fall back
    return base.classify_domain(
        item.get("description") or "",
        item.get("topics") or [],
        [t["name"] for t in tools],
        readme,
    )


def main() -> None:
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        sys.exit("ERROR: GITHUB_TOKEN env var not set.")

    corpus_path = Path(__file__).resolve().parent.parent / "corpus.json"
    with corpus_path.open(encoding="utf-8") as fh:
        corpus: list[dict[str, Any]] = json.load(fh)

    existing_ids = {e["id"] for e in corpus}

    def domain_count(d: str) -> int:
        return sum(1 for e in corpus if e.get("domain") == d)

    log.info("Initial counts:")
    for d, t in TARGET_DOMAINS.items():
        log.info("  %-15s %d/%d", d, domain_count(d), t)

    session = base.github_session(token)
    tmp_root = Path(tempfile.mkdtemp(prefix="mcp_topup_"))

    candidates: list[tuple[dict[str, Any], str]] = []
    seen: set[str] = set()
    for q in enrich.SUPPLEMENTARY_QUERIES:
        log.info("\nSearching: %s", q)
        items = base.search_repos(session, q, max_results=100)
        log.info("  Raw: %d", len(items))
        for it in items:
            fid = it["full_name"]
            if fid in existing_ids or fid in seen:
                continue
            seen.add(fid)
            candidates.append((it, q))
        time.sleep(base.SLEEP_BETWEEN_REQUESTS)

    candidates.sort(key=lambda x: x[0].get("stargazers_count", 0), reverse=True)
    log.info("\nNew candidates: %d", len(candidates))

    try:
        for item, reason in candidates:
            unmet = {d for d, t in TARGET_DOMAINS.items() if domain_count(d) < t}
            if not unmet:
                log.info("All quotas met; stopping.")
                break

            full_name = item["full_name"]
            ok, why = base.passes_inclusion(item)
            if not ok:
                log.info("[EXCL] %s (%s)", full_name, why)
                continue

            readme = base.fetch_readme(session, full_name)
            time.sleep(base.SLEEP_BETWEEN_REQUESTS)

            dest = tmp_root / full_name.replace("/", "__")
            if not enrich.shallow_clone(item["clone_url"], dest):
                shutil.rmtree(dest, ignore_errors=True)
                continue
            try:
                if not base.has_mcp_files(dest):
                    log.info("[EXCL] %s (no *server*.py / *mcp*.py)", full_name)
                    continue
                tools = enrich.scan_repository_expanded(dest)
            finally:
                shutil.rmtree(dest, ignore_errors=True)

            domain = domain_with_hint(item, tools, readme, QUERY_DOMAIN_HINT.get(reason, ""))
            if domain not in unmet:
                log.info("[SKIP] %s (domain=%s, not unmet)", full_name, domain)
                continue

            entry = enrich.make_entry(item, reason, tools, domain)
            corpus.append(entry)
            existing_ids.add(full_name)
            log.info("[ADD] %s domain=%s tools=%d -> %s now %d",
                     full_name, domain, len(tools), domain, domain_count(domain))
            time.sleep(base.SLEEP_BETWEEN_REQUESTS)
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    enrich.write_corpus(corpus, corpus_path)
    log.info("\nFinal counts:")
    for d, t in TARGET_DOMAINS.items():
        log.info("  %-15s %d/%d", d, domain_count(d), t)
    log.info("Total corpus size: %d", len(corpus))


if __name__ == "__main__":
    main()
