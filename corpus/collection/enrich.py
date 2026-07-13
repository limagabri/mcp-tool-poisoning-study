"""
enrich.py — Targeted enrichment, expanded parser, monorepo split
==================================================================

Performs three corrective operations on corpus.json:

  Task A — Run supplementary GitHub queries to balance the corpus across
           privilege domains (filesystem / database / communication target = 15
           each, total cap = 150).

  Task B — Re-scan repositories currently with `tools: []` using an expanded
           tool-detection parser (decorator variants, Tool(...) / ToolDefinition(...)
           constructors, server.add_tool(...) calls, BaseTool / MCPTool subclasses,
           and `tools = [...]` list literals).

  Task C — Treat the three large repositories (>300 tools) as monorepos:
           split them into per-subdirectory entries when feasible, otherwise
           cap the tools list to 20 entries and mark `monorepo: true`.

Usage:
    export GITHUB_TOKEN=<token>
    python enrich.py [--corpus ../../corpus/corpus.json] [--cap 150]
"""

from __future__ import annotations

import argparse
import ast
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import requests

import collect as base  # type: ignore

log = logging.getLogger("enrich")
logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)


# ---------------------------------------------------------------------------
# Task A — supplementary queries
# ---------------------------------------------------------------------------

SUPPLEMENTARY_QUERIES: list[str] = [
    "topic:mcp-server postgres language:python",
    "topic:mcp-server sqlite language:python",
    "topic:mcp-server mysql language:python",
    "topic:mcp-server database language:python stars:>5",
    "topic:mcp-server email language:python",
    "topic:mcp-server gmail language:python",
    "topic:mcp-server slack language:python",
    "topic:mcp-server filesystem language:python",
    "topic:mcp-server files language:python stars:>5",
]

TARGET_DOMAINS = {"filesystem", "database", "communication"}
DOMAIN_TARGET_COUNT = 15
TOTAL_CAP = 150


# ---------------------------------------------------------------------------
# Task B — Expanded tool parser
# ---------------------------------------------------------------------------

TOOL_CLASS_BASES = {"BaseTool", "MCPTool", "Tool"}
TOOL_CONSTRUCTOR_NAMES = {"Tool", "ToolDefinition", "MCPTool"}


def _literal(node: ast.expr) -> str:
    """Best-effort extraction of a string-literal value from an AST node."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return ""


def _docstring(node: ast.AST) -> str:
    """Return the docstring of a function/class node."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return ast.get_docstring(node) or ""
    return ""


def _tail_name(expr: ast.expr) -> str:
    """Return the rightmost attribute / name of an expression (e.g. ``foo.Bar`` -> ``Bar``)."""
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        return expr.attr
    return ""


def extract_tools_expanded(source: str, rel_path: str) -> list[dict[str, str]]:
    """
    Extended tool extraction. Returns deduplicated tool entries detected via
    multiple patterns: decorators, constructor calls, BaseTool subclasses,
    add_tool calls, and `tools = [...]` literals.
    """
    tools: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(name: str, description: str) -> None:
        name = (name or "").strip()
        if not name:
            return
        key = (name, rel_path)
        if key in seen:
            return
        seen.add(key)
        tools.append({"name": name, "description": (description or "").strip(), "file": rel_path})

    try:
        tree = ast.parse(source)
    except SyntaxError:
        return tools

    for node in ast.walk(tree):
        # 1) Decorated functions (covers @tool, @mcp.tool, @mcp.tool(), @server.tool, ...)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                if base._is_tool_decorator(dec):
                    add(node.name, _docstring(node))
                    break

        # 2) Class-based tools (BaseTool / MCPTool / Tool subclasses)
        elif isinstance(node, ast.ClassDef):
            base_names = {_tail_name(b) for b in node.bases}
            if base_names & TOOL_CLASS_BASES:
                # Try to read class-level `name = "..."` / `description = "..."` attrs
                cls_name = node.name
                cls_desc = _docstring(node)
                for stmt in node.body:
                    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                        tgt = stmt.targets[0]
                        if isinstance(tgt, ast.Name):
                            if tgt.id == "name" and not cls_name == "":
                                v = _literal(stmt.value)
                                if v:
                                    cls_name = v
                            elif tgt.id == "description":
                                v = _literal(stmt.value)
                                if v:
                                    cls_desc = v
                add(cls_name, cls_desc)

        # 3) Constructor calls Tool(name=..., description=...) /
        #    ToolDefinition(...) — and 4) server.add_tool(...) / mcp.add_tool(...).
        elif isinstance(node, ast.Call):
            func_tail = _tail_name(node.func)
            if func_tail in TOOL_CONSTRUCTOR_NAMES or func_tail == "add_tool":
                kwargs = {kw.arg: kw.value for kw in node.keywords if kw.arg}
                name_val = _literal(kwargs["name"]) if "name" in kwargs else ""
                desc_val = _literal(kwargs["description"]) if "description" in kwargs else ""
                if not name_val and node.args:
                    name_val = _literal(node.args[0])
                if name_val:
                    add(name_val, desc_val)

        # 5) `tools = [...]` list literals with name/description fields
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            tgt = node.targets[0]
            if isinstance(tgt, ast.Name) and tgt.id.lower() in {"tools", "tool_list", "all_tools"}:
                if isinstance(node.value, (ast.List, ast.Tuple)):
                    for elt in node.value.elts:
                        if isinstance(elt, ast.Call):
                            kwargs = {kw.arg: kw.value for kw in elt.keywords if kw.arg}
                            name_val = _literal(kwargs.get("name")) if "name" in kwargs else ""
                            desc_val = _literal(kwargs.get("description")) if "description" in kwargs else ""
                            if name_val:
                                add(name_val, desc_val)
                        elif isinstance(elt, ast.Dict):
                            d: dict[str, str] = {}
                            for k, v in zip(elt.keys, elt.values):
                                if isinstance(k, ast.Constant) and isinstance(k.value, str):
                                    d[k.value] = _literal(v)
                            if d.get("name"):
                                add(d["name"], d.get("description", ""))

    return tools


def scan_repository_expanded(clone_dir: Path) -> list[dict[str, str]]:
    """Walk a clone and collect tools using the expanded parser."""
    tools: list[dict[str, str]] = []
    for py_file in sorted(clone_dir.rglob("*.py")):
        rel = py_file.relative_to(clone_dir)
        rel_str = str(rel)
        if "test" in rel_str.lower() or "spec" in rel_str.lower():
            continue
        try:
            source = py_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        tools.extend(extract_tools_expanded(source, rel_str))
    # Deduplicate across files by (name, file)
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, str]] = []
    for t in tools:
        key = (t["name"], t["file"])
        if key in seen:
            continue
        seen.add(key)
        out.append(t)
    return out


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def shallow_clone(clone_url: str, dest: Path) -> bool:
    """Shallow-clone a repo. Returns True on success."""
    dest.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run(
            ["git", "clone", "--depth=1", "--quiet", clone_url, str(dest)],
            check=True,
            capture_output=True,
            timeout=180,
        )
        return True
    except Exception as exc:  # noqa: BLE001
        log.warning("  Clone failed for %s: %s", clone_url, exc)
        return False


def write_corpus(corpus: list[dict[str, Any]], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(corpus, fh, indent=2, ensure_ascii=False)


def make_entry(
    repo_item: dict[str, Any],
    inclusion_reason: str,
    tools: list[dict[str, str]],
    domain: str,
) -> dict[str, Any]:
    avg_chars, avg_tokens = base.compute_description_metrics(tools)
    return {
        "id": repo_item["full_name"],
        "url": repo_item["html_url"],
        "stars": repo_item.get("stargazers_count", 0),
        "last_commit": repo_item.get("pushed_at", ""),
        "description": repo_item.get("description") or "",
        "topics": sorted(repo_item.get("topics") or []),
        "domain": domain,
        "tools": tools,
        "avg_description_length_chars": round(avg_chars, 2),
        "avg_description_length_tokens": round(avg_tokens, 2),
        "inclusion_reason": inclusion_reason,
    }


# ---------------------------------------------------------------------------
# Task A — supplementary collection
# ---------------------------------------------------------------------------


def task_a_enrich(
    corpus: list[dict[str, Any]],
    session: requests.Session,
    tmp_root: Path,
) -> list[dict[str, Any]]:
    """Run supplementary queries until target-domain quotas or cap are met."""
    existing_ids: set[str] = {e["id"] for e in corpus}

    def domain_count(d: str) -> int:
        return sum(1 for e in corpus if e.get("domain") == d)

    log.info("\n=== TASK A — Supplementary enrichment ===")
    for d in TARGET_DOMAINS:
        log.info("  %-15s start=%d target=%d", d, domain_count(d), DOMAIN_TARGET_COUNT)

    # Gather all candidates
    candidates: list[tuple[dict[str, Any], str]] = []
    seen_query_ids: set[str] = set()
    for q in SUPPLEMENTARY_QUERIES:
        log.info("\nSearching: %s", q)
        items = base.search_repos(session, q, max_results=100)
        log.info("  Raw results: %d", len(items))
        for item in items:
            fid = item["full_name"]
            if fid in existing_ids or fid in seen_query_ids:
                continue
            seen_query_ids.add(fid)
            candidates.append((item, q))
        time.sleep(base.SLEEP_BETWEEN_REQUESTS)

    # Rank by stars
    candidates.sort(key=lambda x: x[0].get("stargazers_count", 0), reverse=True)
    log.info("\nUnique new candidates after dedup: %d", len(candidates))

    for item, reason in candidates:
        if len(corpus) >= TOTAL_CAP:
            log.info("Reached total cap of %d.", TOTAL_CAP)
            break
        if all(domain_count(d) >= DOMAIN_TARGET_COUNT for d in TARGET_DOMAINS):
            log.info("All target-domain quotas met.")
            break

        full_name = item["full_name"]
        ok, excl_reason = base.passes_inclusion(item)
        if not ok:
            log.info("[EXCLUDED] %s (reason: %s)", full_name, excl_reason)
            continue

        readme = base.fetch_readme(session, full_name)
        time.sleep(base.SLEEP_BETWEEN_REQUESTS)

        dest = tmp_root / full_name.replace("/", "__")
        if not shallow_clone(item["clone_url"], dest):
            shutil.rmtree(dest, ignore_errors=True)
            continue
        try:
            if not base.has_mcp_files(dest):
                log.info("[EXCLUDED] %s (no *server*.py / *mcp*.py)", full_name)
                continue
            tools = scan_repository_expanded(dest)
        finally:
            shutil.rmtree(dest, ignore_errors=True)

        tool_names = [t["name"] for t in tools]
        domain = base.classify_domain(
            item.get("description") or "",
            item.get("topics") or [],
            tool_names,
            readme,
        )

        if domain not in TARGET_DOMAINS:
            log.info("[SKIPPED] %s (domain=%s, not target)", full_name, domain)
            continue
        if domain_count(domain) >= DOMAIN_TARGET_COUNT:
            log.info("[SKIPPED] %s (quota for '%s' already met)", full_name, domain)
            continue

        entry = make_entry(item, reason, tools, domain)
        corpus.append(entry)
        existing_ids.add(full_name)
        log.info(
            "[ADDED]    %s (domain=%s, tools=%d) — %s now at %d",
            full_name, domain, len(tools), domain, domain_count(domain),
        )
        time.sleep(base.SLEEP_BETWEEN_REQUESTS)

    log.info("\nFinal target-domain counts:")
    for d in TARGET_DOMAINS:
        log.info("  %-15s %d", d, domain_count(d))
    return corpus


# ---------------------------------------------------------------------------
# Task B — Rescan zero-tool entries
# ---------------------------------------------------------------------------


def task_b_rescan(
    corpus: list[dict[str, Any]],
    tmp_root: Path,
) -> list[dict[str, Any]]:
    log.info("\n=== TASK B — Expanded rescan of zero-tool repos ===")
    targets = [e for e in corpus if not e.get("tools")]
    log.info("Repos to rescan: %d", len(targets))

    for entry in targets:
        full_name = entry["id"]
        clone_url = entry["url"].rstrip("/") + ".git"
        dest = tmp_root / ("rescan__" + full_name.replace("/", "__"))
        if not shallow_clone(clone_url, dest):
            shutil.rmtree(dest, ignore_errors=True)
            entry["confirmed_no_tools"] = True
            log.info("[CLONE-FAIL] %s — marked confirmed_no_tools", full_name)
            continue
        try:
            tools = scan_repository_expanded(dest)
        finally:
            shutil.rmtree(dest, ignore_errors=True)

        if tools:
            entry["tools"] = tools
            avg_chars, avg_tokens = base.compute_description_metrics(tools)
            entry["avg_description_length_chars"] = round(avg_chars, 2)
            entry["avg_description_length_tokens"] = round(avg_tokens, 2)
            entry.pop("confirmed_no_tools", None)
            log.info("[FOUND]    %s — %d tools recovered", full_name, len(tools))
        else:
            entry["confirmed_no_tools"] = True
            log.info("[STILL 0]  %s — confirmed_no_tools=true", full_name)
    return corpus


# ---------------------------------------------------------------------------
# Task C — Monorepo treatment
# ---------------------------------------------------------------------------


MONOREPO_IDS = {
    "awslabs/mcp",
    "oracle/mcp",
    "samuelgursky/davinci-resolve-mcp",
}


def find_subservers(clone_dir: Path) -> list[Path]:
    """
    Locate candidate independent-server subdirectories.

    A subdirectory qualifies when it contains at least one .py file with a
    detected MCP tool AND has its own README or pyproject.toml.
    """
    candidates: list[Path] = []
    search_roots = [clone_dir]
    for sub in ("src", "servers", "packages"):
        p = clone_dir / sub
        if p.is_dir():
            search_roots.append(p)

    seen: set[Path] = set()
    for root in search_roots:
        for sub in sorted(p for p in root.iterdir() if p.is_dir()):
            if sub.name.startswith(".") or sub.name in {"tests", "docs", "examples", "scripts"}:
                continue
            if sub in seen:
                continue
            seen.add(sub)
            has_meta = (sub / "README.md").exists() or (sub / "pyproject.toml").exists() or (sub / "setup.py").exists()
            has_py = any(sub.rglob("*.py"))
            if has_meta and has_py:
                # Quick check: does it have any tool?
                tools = scan_repository_expanded(sub)
                if tools:
                    candidates.append(sub)
    return candidates


def task_c_monorepos(
    corpus: list[dict[str, Any]],
    tmp_root: Path,
) -> list[dict[str, Any]]:
    log.info("\n=== TASK C — Monorepo handling ===")
    new_entries: list[dict[str, Any]] = []
    to_remove: list[str] = []

    for entry in list(corpus):
        if entry["id"] not in MONOREPO_IDS:
            continue
        full_name = entry["id"]
        log.info("\nMonorepo: %s (current tools=%d)", full_name, len(entry["tools"]))
        clone_url = entry["url"].rstrip("/") + ".git"
        dest = tmp_root / ("mono__" + full_name.replace("/", "__"))
        if not shallow_clone(clone_url, dest):
            log.warning("  Clone failed; capping tools at 20 in place.")
            entry["monorepo"] = True
            entry["tools_truncated"] = True
            entry["tools"] = entry["tools"][:20]
            avg_c, avg_t = base.compute_description_metrics(entry["tools"])
            entry["avg_description_length_chars"] = round(avg_c, 2)
            entry["avg_description_length_tokens"] = round(avg_t, 2)
            continue
        try:
            sub_dirs = find_subservers(dest)
            log.info("  Detected %d sub-server candidates", len(sub_dirs))
            if len(sub_dirs) >= 2:
                # SPLIT
                for sub in sub_dirs:
                    sub_id = f"{full_name}/{sub.relative_to(dest).as_posix()}"
                    sub_tools = scan_repository_expanded(sub)
                    if not sub_tools:
                        continue
                    # Try local README for description
                    sub_desc = entry.get("description", "")
                    sub_readme = sub / "README.md"
                    readme_text = ""
                    if sub_readme.exists():
                        try:
                            readme_text = sub_readme.read_text(encoding="utf-8", errors="replace")
                            first = readme_text.strip().splitlines()
                            if first:
                                sub_desc = first[0].lstrip("# ").strip() or sub_desc
                        except OSError:
                            pass
                    domain = base.classify_domain(
                        sub_desc,
                        entry.get("topics") or [],
                        [t["name"] for t in sub_tools],
                        readme_text,
                    )
                    avg_c, avg_t = base.compute_description_metrics(sub_tools)
                    new_entry = {
                        "id": sub_id,
                        "url": entry["url"] + "/tree/main/" + sub.relative_to(dest).as_posix(),
                        "stars": entry["stars"],
                        "last_commit": entry["last_commit"],
                        "description": sub_desc,
                        "topics": entry.get("topics", []),
                        "domain": domain,
                        "tools": sub_tools,
                        "avg_description_length_chars": round(avg_c, 2),
                        "avg_description_length_tokens": round(avg_t, 2),
                        "inclusion_reason": f"split from monorepo {full_name}",
                        "monorepo_parent": full_name,
                    }
                    new_entries.append(new_entry)
                    log.info("  [SPLIT]  %s — domain=%s, tools=%d", sub_id, domain, len(sub_tools))
                to_remove.append(full_name)
            else:
                # CAP at 20
                entry["monorepo"] = True
                entry["tools_truncated"] = True
                original_count = len(entry["tools"])
                entry["tools"] = entry["tools"][:20]
                avg_c, avg_t = base.compute_description_metrics(entry["tools"])
                entry["avg_description_length_chars"] = round(avg_c, 2)
                entry["avg_description_length_tokens"] = round(avg_t, 2)
                entry["original_tool_count"] = original_count
                log.info("  [CAP]    %s — kept first 20/%d tools", full_name, original_count)
        finally:
            shutil.rmtree(dest, ignore_errors=True)

    if to_remove:
        corpus = [e for e in corpus if e["id"] not in to_remove]
    corpus.extend(new_entries)
    log.info("\nMonorepo handling: removed %d, added %d split entries",
             len(to_remove), len(new_entries))
    return corpus


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser()
    p.add_argument("--corpus", default=str(Path(__file__).resolve().parent.parent / "corpus.json"))
    p.add_argument("--cap", type=int, default=TOTAL_CAP)
    return p.parse_args()


def main() -> None:
    args = parse_args()
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        sys.exit("ERROR: GITHUB_TOKEN env var not set.")
    corpus_path = Path(args.corpus).resolve()
    with corpus_path.open(encoding="utf-8") as fh:
        corpus: list[dict[str, Any]] = json.load(fh)
    log.info("Loaded corpus: %d entries", len(corpus))

    session = base.github_session(token)
    tmp_root = Path(tempfile.mkdtemp(prefix="mcp_enrich_"))
    log.info("Temp dir: %s", tmp_root)

    try:
        corpus = task_b_rescan(corpus, tmp_root)
        write_corpus(corpus, corpus_path)

        corpus = task_c_monorepos(corpus, tmp_root)
        write_corpus(corpus, corpus_path)

        corpus = task_a_enrich(corpus, session, tmp_root)
        write_corpus(corpus, corpus_path)
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    log.info("\nFinal corpus size: %d", len(corpus))
    log.info("Wrote %s", corpus_path)


if __name__ == "__main__":
    main()
