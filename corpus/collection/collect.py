"""
collect.py — MCP Server Corpus Collector
=========================================
Collects MCP server repositories from GitHub Search API and extracts
tool definitions from Python source files.

Usage:
    export GITHUB_TOKEN=<your_token>
    python collect.py [--output ../../corpus/corpus.json] [--max-repos 100]

Output: corpus.json — JSON array of repository objects.
"""

from __future__ import annotations

import argparse
import ast
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import requests

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

GITHUB_API_BASE = "https://api.github.com"
SEARCH_QUERIES: list[dict[str, Any]] = [
    {
        "q": "topic:mcp-server language:python stars:>10",
        "reason": "topic:mcp-server language:python stars:>10",
    },
    {
        "q": "mcp server tool language:python stars:>5",
        "reason": "mcp server tool language:python stars:>5",
    },
]

EXCLUSION_KEYWORDS = {"honeypot", "benchmark", "intentionally-vulnerable", "ctf"}
DOMAIN_KEYWORDS: dict[str, list[str]] = {
    "filesystem": ["file", "directory", "disk", "path", "fs", "storage"],
    "database": ["sql", "database", "db", "postgres", "mysql", "sqlite", "mongo"],
    "communication": ["email", "mail", "slack", "webhook", "message", "notification", "discord"],
    "generation": ["search", "web", "summarize", "generate", "text", "llm", "query"],
}

MAX_REPOS = 100
MIN_STARS = 5
SLEEP_BETWEEN_REQUESTS = 1.0  # seconds
TWELVE_MONTHS_AGO = datetime.now(timezone.utc) - timedelta(days=365)

TOOL_DECORATOR_PATTERN = re.compile(
    r"(?:^|\.)tool(?:\s*\(|$)",
    re.IGNORECASE,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(message)s",
    stream=sys.stdout,
)
log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# GitHub API helpers
# ---------------------------------------------------------------------------


def github_session(token: str) -> requests.Session:
    """Create a requests Session pre-configured with GitHub API auth headers."""
    session = requests.Session()
    session.headers.update(
        {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
    )
    return session


def api_get(
    session: requests.Session,
    url: str,
    params: dict[str, Any] | None = None,
) -> Any:
    """
    Perform a GET request against the GitHub API with exponential backoff
    on rate-limit (403 / 429) responses.
    """
    backoff = 2.0
    for attempt in range(5):
        response = session.get(url, params=params, timeout=30)
        if response.status_code == 200:
            return response.json()
        if response.status_code in (403, 429):
            reset_ts = response.headers.get("X-RateLimit-Reset")
            if reset_ts:
                wait = max(0, int(reset_ts) - int(time.time())) + 1
            else:
                wait = backoff * (2 ** attempt)
            log.warning("Rate limited. Waiting %.0f seconds…", wait)
            time.sleep(wait)
            continue
        if response.status_code == 404:
            return None
        response.raise_for_status()
    raise RuntimeError(f"Failed to GET {url} after retries.")


def search_repos(
    session: requests.Session,
    query: str,
    max_results: int = 300,
) -> list[dict[str, Any]]:
    """
    Paginate through GitHub Search results for the given query and return
    a deduplicated list of repository items.
    """
    results: list[dict[str, Any]] = []
    seen: set[int] = set()
    page = 1
    per_page = 30

    while len(results) < max_results:
        data = api_get(
            session,
            f"{GITHUB_API_BASE}/search/repositories",
            params={"q": query, "sort": "stars", "order": "desc", "per_page": per_page, "page": page},
        )
        if not data or not data.get("items"):
            break
        for item in data["items"]:
            if item["id"] not in seen:
                seen.add(item["id"])
                results.append(item)
        if len(data["items"]) < per_page:
            break
        page += 1
        time.sleep(SLEEP_BETWEEN_REQUESTS)

    return results


# ---------------------------------------------------------------------------
# Inclusion filter
# ---------------------------------------------------------------------------


def passes_inclusion(repo: dict[str, Any]) -> tuple[bool, str]:
    """
    Apply all inclusion criteria to a repository item from the Search API.
    Returns (passes, reason_if_excluded).
    """
    full_name: str = repo.get("full_name", "")

    if repo.get("stargazers_count", 0) < MIN_STARS:
        return False, f"stars={repo.get('stargazers_count', 0)} < {MIN_STARS}"

    if (repo.get("language") or "").lower() != "python":
        return False, f"language={repo.get('language')}"

    # Last commit (pushed_at is close enough for the filter; we verify later)
    pushed_at_str: str | None = repo.get("pushed_at")
    if not pushed_at_str:
        return False, "no pushed_at date"
    pushed_at = datetime.fromisoformat(pushed_at_str.replace("Z", "+00:00"))
    if pushed_at < TWELVE_MONTHS_AGO:
        return False, f"last_push={pushed_at.date()} > 12 months ago"

    description: str = (repo.get("description") or "").lower()
    topics: list[str] = [t.lower() for t in (repo.get("topics") or [])]
    combined_text = description + " " + " ".join(topics)
    for kw in EXCLUSION_KEYWORDS:
        if kw in combined_text:
            return False, f"exclusion keyword '{kw}'"

    return True, ""


# ---------------------------------------------------------------------------
# Domain classification
# ---------------------------------------------------------------------------


def classify_domain(
    description: str,
    topics: list[str],
    tool_names: list[str],
    readme_text: str,
) -> str:
    """
    Assign one domain label based on keyword matching across available text.
    Returns 'unknown' when no domain or multiple equal-weight domains match.
    """
    combined = " ".join(
        [description.lower()]
        + [t.lower() for t in topics]
        + [n.lower() for n in tool_names]
        + [readme_text.lower()]
    )
    scores: dict[str, int] = {}
    for domain, keywords in DOMAIN_KEYWORDS.items():
        count = sum(1 for kw in keywords if kw in combined)
        if count > 0:
            scores[domain] = count

    if not scores:
        return "unknown"

    max_score = max(scores.values())
    top = [d for d, s in scores.items() if s == max_score]
    return top[0] if len(top) == 1 else "unknown"


# ---------------------------------------------------------------------------
# Tool extraction via AST
# ---------------------------------------------------------------------------


def _extract_docstring(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    """Return the docstring of a function node, or empty string if absent."""
    if (
        node.body
        and isinstance(node.body[0], ast.Expr)
        and isinstance(node.body[0].value, ast.Constant)
        and isinstance(node.body[0].value.value, str)
    ):
        return node.body[0].value.value.strip()
    return ""


def _is_tool_decorator(decorator: ast.expr) -> bool:
    """Return True when a decorator looks like an MCP tool registration."""
    src = ast.unparse(decorator)
    return bool(TOOL_DECORATOR_PATTERN.search(src))


def extract_tools_from_source(source: str, rel_path: str) -> list[dict[str, str]]:
    """
    Parse *source* with the AST and return a list of tool entries for any
    function decorated with a tool-like decorator.
    """
    tools: list[dict[str, str]] = []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return tools

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if any(_is_tool_decorator(dec) for dec in node.decorator_list):
            tools.append(
                {
                    "name": node.name,
                    "description": _extract_docstring(node),
                    "file": rel_path,
                }
            )
    return tools


def scan_repository(clone_dir: Path) -> list[dict[str, str]]:
    """
    Walk *clone_dir* and extract MCP tool definitions from all .py files.
    Files whose names contain 'test' or 'spec' are skipped.
    """
    tools: list[dict[str, str]] = []
    for py_file in sorted(clone_dir.rglob("*.py")):
        rel = py_file.relative_to(clone_dir)
        rel_str = str(rel)
        # Skip test files
        if "test" in rel_str.lower() or "spec" in rel_str.lower():
            continue
        try:
            source = py_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        tools.extend(extract_tools_from_source(source, rel_str))
    return tools


def has_mcp_files(clone_dir: Path) -> bool:
    """Return True if at least one file matches *server*.py or *mcp*.py."""
    for pattern in ("*server*.py", "*mcp*.py"):
        if any(clone_dir.rglob(pattern)):
            return True
    return False


def fetch_readme(session: requests.Session, full_name: str) -> str:
    """Fetch the raw README text for a repository (best-effort, empty on failure)."""
    data = api_get(session, f"{GITHUB_API_BASE}/repos/{full_name}/readme")
    if not data:
        return ""
    download_url: str | None = data.get("download_url")
    if not download_url:
        return ""
    try:
        resp = session.get(download_url, timeout=20)
        resp.raise_for_status()
        return resp.text
    except requests.RequestException:
        return ""


# ---------------------------------------------------------------------------
# Description length metrics
# ---------------------------------------------------------------------------


def compute_description_metrics(tools: list[dict[str, str]]) -> tuple[float, float]:
    """
    Return (avg_chars, avg_tokens) across tool descriptions.
    Token estimate: len(text.split()) * 1.3
    """
    if not tools:
        return 0.0, 0.0
    chars = [len(t.get("description", "")) for t in tools]
    tokens = [len(t.get("description", "").split()) * 1.3 for t in tools]
    return sum(chars) / len(chars), sum(tokens) / len(tokens)


# ---------------------------------------------------------------------------
# Clone + scan
# ---------------------------------------------------------------------------


def clone_and_scan(
    clone_url: str,
    full_name: str,
    tmp_root: Path,
) -> tuple[list[dict[str, str]], bool, bool]:
    """
    Shallow-clone *clone_url* into a subdirectory of *tmp_root*, scan it,
    then delete the clone.

    Returns:
        tools          — extracted tool list (may be empty)
        has_mcp        — whether the mandatory file pattern matched
        scan_error     — True when cloning or scanning raised an exception
    """
    dest = tmp_root / full_name.replace("/", "__")
    dest.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run(
            ["git", "clone", "--depth=1", "--quiet", clone_url, str(dest)],
            check=True,
            capture_output=True,
            timeout=120,
        )
        mcp_ok = has_mcp_files(dest)
        tools = scan_repository(dest)
        return tools, mcp_ok, False
    except Exception as exc:  # noqa: BLE001
        log.warning("  Clone/scan error for %s: %s", full_name, exc)
        return [], False, True
    finally:
        shutil.rmtree(dest, ignore_errors=True)


# ---------------------------------------------------------------------------
# Main collection loop
# ---------------------------------------------------------------------------


def collect(token: str, output_path: Path, max_repos: int) -> list[dict[str, Any]]:
    """
    Run the full collection pipeline and return the corpus list.
    Also writes *output_path* on completion.
    """
    session = github_session(token)
    tmp_root = Path(tempfile.mkdtemp(prefix="mcp_corpus_"))
    log.info("Temporary clone directory: %s", tmp_root)

    seen_ids: set[str] = set()
    candidates: list[tuple[dict[str, Any], str]] = []  # (item, inclusion_reason)

    for query_cfg in SEARCH_QUERIES:
        log.info("\nSearching: %s", query_cfg["q"])
        items = search_repos(session, query_cfg["q"])
        log.info("  Raw results: %d", len(items))
        for item in items:
            fid = item["full_name"]
            if fid not in seen_ids:
                seen_ids.add(fid)
                candidates.append((item, query_cfg["reason"]))
        time.sleep(SLEEP_BETWEEN_REQUESTS)

    # Sort by stars descending for determinism
    candidates.sort(key=lambda x: x[0].get("stargazers_count", 0), reverse=True)

    corpus: list[dict[str, Any]] = []
    domain_counts: dict[str, int] = {}

    for item, inclusion_reason in candidates:
        if len(corpus) >= max_repos:
            break

        full_name: str = item["full_name"]

        ok, excl_reason = passes_inclusion(item)
        if not ok:
            log.info("[EXCLUDED] %s (reason: %s)", full_name, excl_reason)
            continue

        readme = fetch_readme(session, full_name)
        time.sleep(SLEEP_BETWEEN_REQUESTS)

        tools, mcp_ok, scan_error = clone_and_scan(item["clone_url"], full_name, tmp_root)
        if not mcp_ok and not scan_error:
            log.info("[EXCLUDED] %s (reason: no *server*.py or *mcp*.py found)", full_name)
            continue

        tool_names = [t["name"] for t in tools]
        domain = classify_domain(
            item.get("description") or "",
            item.get("topics") or [],
            tool_names,
            readme,
        )

        avg_chars, avg_tokens = compute_description_metrics(tools)

        entry: dict[str, Any] = {
            "id": full_name,
            "url": item["html_url"],
            "stars": item.get("stargazers_count", 0),
            "last_commit": item.get("pushed_at", ""),
            "description": item.get("description") or "",
            "topics": sorted(item.get("topics") or []),
            "domain": domain,
            "tools": tools,
            "avg_description_length_chars": round(avg_chars, 2),
            "avg_description_length_tokens": round(avg_tokens, 2),
            "inclusion_reason": inclusion_reason,
        }
        if scan_error:
            entry["scan_error"] = True

        corpus.append(entry)
        domain_counts[domain] = domain_counts.get(domain, 0) + 1
        log.info(
            "[INCLUDED] %s (domain: %s, tools: %d)",
            full_name,
            domain,
            len(tools),
        )
        time.sleep(SLEEP_BETWEEN_REQUESTS)

    # Cleanup temp dir (should already be empty per-clone, but just in case)
    shutil.rmtree(tmp_root, ignore_errors=True)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as fh:
        json.dump(corpus, fh, indent=2, ensure_ascii=False)
    log.info("\nWrote %s", output_path)

    log.info("\n=== Collection Summary ===")
    log.info("Total candidates examined : %d", len(candidates))
    log.info("Total included            : %d", len(corpus))
    log.info("Domain breakdown:")
    for domain, count in sorted(domain_counts.items()):
        log.info("  %-15s %d", domain, count)

    return corpus


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(description="Collect MCP server corpus from GitHub.")
    parser.add_argument(
        "--output",
        default=str(Path(__file__).resolve().parent.parent / "corpus.json"),
        help="Path to write corpus.json (default: ../../corpus/corpus.json relative to script)",
    )
    parser.add_argument(
        "--max-repos",
        type=int,
        default=MAX_REPOS,
        help=f"Maximum number of repositories to include (default: {MAX_REPOS})",
    )
    return parser.parse_args()


def main() -> None:
    """Main entry point."""
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        sys.exit(
            "ERROR: GITHUB_TOKEN environment variable is not set.\n"
            "Set it with: export GITHUB_TOKEN=<your_personal_access_token>"
        )

    args = parse_args()
    output_path = Path(args.output).resolve()

    log.info("MCP Corpus Collector")
    log.info("Output path  : %s", output_path)
    log.info("Max repos    : %d", args.max_repos)
    log.info("Cutoff date  : %s (12 months ago)", TWELVE_MONTHS_AGO.date())

    collect(token, output_path, args.max_repos)


if __name__ == "__main__":
    main()
