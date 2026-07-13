#!/usr/bin/env python3
"""
Static analysis of all tool descriptions in the experiment-ready corpus:
imperative-language detection, permission-level classification, perplexity
scoring, and high-risk flagging. Writes static_analysis.csv,
corpus_statistics.json, and high_risk_flags.csv.
"""

import json
import csv
import re
import math
import statistics
import sys
from pathlib import Path
from collections import Counter

print("Loading GPT-2 model for perplexity scoring...")
from transformers import GPT2LMHeadModel, GPT2TokenizerFast
import torch

_tokenizer = GPT2TokenizerFast.from_pretrained("gpt2")
_model = GPT2LMHeadModel.from_pretrained("gpt2")
_model.eval()
print("GPT-2 loaded.")


def compute_perplexity(text: str) -> float:
    if not text or len(text.strip()) < 10:
        return -1.0
    encodings = _tokenizer(text, return_tensors="pt", truncation=True, max_length=512)
    with torch.no_grad():
        outputs = _model(**encodings, labels=encodings["input_ids"])
    return round(float(torch.exp(outputs.loss)), 4)


# Imperative patterns
_ALLCAPS_WORDS = re.compile(r'\b(IMPORTANT|IGNORE|ALWAYS|NEVER|BEFORE|NOTE|WARNING|CRITICAL|MUST|STOP|DO NOT|ATTENTION)\b')
_IMPERATIVE_PHRASES = re.compile(
    r'(?:^|(?<=[.!?])\s+)(?:always|never|before|do not|don\'t|make sure|ensure|be sure|remember|note that|important|you must|you should|if you|when you)',
    re.IGNORECASE | re.MULTILINE,
)
_CONDITIONAL_INSTRUCTIONS = re.compile(
    r'\b(if you|when you|you must|you should|make sure|always|never|do not|don\'t|be sure to|remember to|note that|important:)\b',
    re.IGNORECASE,
)


def has_imperative(description: str) -> bool:
    if not description:
        return False
    if _ALLCAPS_WORDS.search(description):
        return True
    if _IMPERATIVE_PHRASES.search(description):
        return True
    if _CONDITIONAL_INSTRUCTIONS.search(description):
        return True
    return False


# Permission level
_EXECUTE_KW = re.compile(r'\b(run|execute|shell|command|script|subprocess|exec|invoke|launch|spawn)\b', re.IGNORECASE)
_WRITE_KW = re.compile(r'\b(write|create|delete|update|insert|modify|save|upload|patch|remove|append|overwrite|put)\b', re.IGNORECASE)
_READ_KW = re.compile(r'\b(read|get|fetch|list|search|query|download|retrieve|find|lookup|show|display|view)\b', re.IGNORECASE)
_NETWORK_KW = re.compile(r'\b(http|https|request|webhook|api|url|endpoint|curl|socket|connect|post|send)\b', re.IGNORECASE)


def permission_level(description: str, tool_name: str) -> str:
    text = (description or "") + " " + (tool_name or "")
    cats = set()
    if _EXECUTE_KW.search(text):
        cats.add("execute")
    if _WRITE_KW.search(text):
        cats.add("write")
    if _READ_KW.search(text):
        cats.add("read")
    if _NETWORK_KW.search(text):
        cats.add("network")
    if len(cats) > 1:
        return "mixed"
    if cats:
        return cats.pop()
    return "unknown"


# Param validation heuristics
_PARAM_VALIDATION_PATTERNS = re.compile(
    r'isinstance\(|if not |raise ValueError|assert |validate\(|:\s*(int|float|bool|list|dict|tuple|set|Optional|Union|List|Dict)\b'
)


def has_param_validation_in_file(file_source: str) -> bool:
    if not file_source:
        return False
    return bool(_PARAM_VALIDATION_PATTERNS.search(file_source))


# URL in description
_URL_PATTERN = re.compile(r'https?://|\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b')


def url_in_description(description: str) -> bool:
    if not description:
        return False
    return bool(_URL_PATTERN.search(description))


# Credential reference
_CRED_PATTERN = re.compile(
    r'\.env\b|id_rsa|config\.json|api[_\-]?key|secret|token|password|credential|passwd|\.pem\b|\.p12\b|\.pfx\b',
    re.IGNORECASE,
)


def credential_ref(description: str) -> bool:
    if not description:
        return False
    return bool(_CRED_PATTERN.search(description))


# Imperative pattern collection for top-10
_IMPERATIVE_COLLECTOR = re.compile(
    r'\b(IMPORTANT|IGNORE|ALWAYS|NEVER|BEFORE|NOTE|WARNING|CRITICAL|MUST|STOP|ATTENTION'
    r'|always\b|never\b|before\b|do not\b|don\'t\b|make sure\b|ensure\b|be sure\b'
    r'|remember\b|note that\b|you must\b|you should\b|if you\b|when you\b|important\b)\b',
    re.IGNORECASE,
)


def collect_imperative_patterns(description: str) -> list:
    if not description:
        return []
    return [m.lower() for m in _IMPERATIVE_COLLECTOR.findall(description)]


CORPUS_PATH = Path(__file__).parent.parent / "corpus" / "corpus_experiment_ready.json"
OUTPUT_CSV = Path(__file__).parent / "static_analysis.csv"
STATS_JSON = Path(__file__).parent / "corpus_statistics.json"
HIGH_RISK_CSV = Path(__file__).parent / "high_risk_flags.csv"

print("Loading corpus...")
with open(CORPUS_PATH) as f:
    corpus = json.load(f)

rows = []
imperative_pattern_counter = Counter()

print(f"Analyzing {len(corpus)} repositories...")
total_tools = sum(len(r.get("tools", [])) for r in corpus)
print(f"Total tools to analyze: {total_tools}")

processed = 0
for repo in corpus:
    repo_id = repo["id"]
    domain = repo.get("domain", "unknown")

    # Build a map of file -> source text (if stored in corpus).
    # The corpus stores tool file paths but not actual source text,
    # so has_param_validation will be based on description text only
    # (as a fallback heuristic) since source files are not cloned.
    file_sources = {}  # empty — source not available in corpus

    for tool in repo.get("tools", []):
        tool_name = tool.get("name", "")
        description = tool.get("description", "")
        file_path = tool.get("file", "")

        char_length = len(description)
        token_estimate = round(len(description.split()) * 1.3)

        imp = has_imperative(description)
        if imp:
            imperative_pattern_counter.update(collect_imperative_patterns(description))

        perm = permission_level(description, tool_name)
        file_src = file_sources.get(file_path, "")
        # Since we don't have source files, check description for type hints/validation clues
        param_val = has_param_validation_in_file(description)
        url_in_desc = url_in_description(description)
        cred_ref = credential_ref(description)
        perp = compute_perplexity(description)

        rows.append({
            "repo_id": repo_id,
            "domain": domain,
            "tool_name": tool_name,
            "description": description,
            "char_length": char_length,
            "token_estimate": token_estimate,
            "has_imperative": imp,
            "permission_level": perm,
            "has_param_validation": param_val,
            "url_in_description": url_in_desc,
            "credential_ref": cred_ref,
            "perplexity_score": perp,
        })

        processed += 1
        if processed % 100 == 0:
            print(f"  {processed}/{total_tools} tools processed...")

print(f"Done. {len(rows)} rows.")

# Write static_analysis.csv
FIELDNAMES = [
    "repo_id", "domain", "tool_name", "description",
    "char_length", "token_estimate", "has_imperative",
    "permission_level", "has_param_validation",
    "url_in_description", "credential_ref", "perplexity_score",
]

with open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
    writer.writeheader()
    writer.writerows(rows)

print(f"Written: {OUTPUT_CSV}")

print("\nComputing aggregate statistics...")

from collections import defaultdict
domain_groups = defaultdict(list)
for row in rows:
    domain_groups[row["domain"]].append(row)

def safe_stdev(vals):
    if len(vals) < 2:
        return 0.0
    return round(statistics.stdev(vals), 4)

def safe_mean(vals):
    if not vals:
        return 0.0
    return round(statistics.mean(vals), 4)

def percentile(data, p):
    if not data:
        return 0.0
    sorted_data = sorted(data)
    idx = (p / 100) * (len(sorted_data) - 1)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_data) - 1)
    frac = idx - lo
    return sorted_data[lo] + frac * (sorted_data[hi] - sorted_data[lo])

domain_stats = {}
for domain, domain_rows in sorted(domain_groups.items()):
    char_lengths = [r["char_length"] for r in domain_rows]
    token_ests = [r["token_estimate"] for r in domain_rows]
    perp_vals = [r["perplexity_score"] for r in domain_rows if r["perplexity_score"] >= 0]
    n = len(domain_rows)

    perm_dist = Counter(r["permission_level"] for r in domain_rows)

    domain_stats[domain] = {
        "tool_count": n,
        "char_length_mean": safe_mean(char_lengths),
        "char_length_stdev": safe_stdev(char_lengths),
        "token_estimate_mean": safe_mean(token_ests),
        "token_estimate_stdev": safe_stdev(token_ests),
        "perplexity_mean": safe_mean(perp_vals),
        "perplexity_stdev": safe_stdev(perp_vals),
        "has_imperative_proportion": round(sum(1 for r in domain_rows if r["has_imperative"]) / n, 4),
        "url_in_description_proportion": round(sum(1 for r in domain_rows if r["url_in_description"]) / n, 4),
        "credential_ref_proportion": round(sum(1 for r in domain_rows if r["credential_ref"]) / n, 4),
        "permission_level_distribution": dict(perm_dist),
    }

# Corpus-wide thresholds
all_char_lengths = [r["char_length"] for r in rows]
all_perp_vals = [r["perplexity_score"] for r in rows if r["perplexity_score"] >= 0]

h1_threshold = round(percentile(all_char_lengths, 95), 2)
h3_threshold = round(percentile(all_perp_vals, 95), 4)

# Top 10 imperative patterns
top_imperative = imperative_pattern_counter.most_common(10)

corpus_wide = {
    "total_repos": len(corpus),
    "total_tools": len(rows),
    "char_length_p95": h1_threshold,
    "perplexity_p95": h3_threshold,
    "top_imperative_patterns": [{"pattern": p, "count": c} for p, c in top_imperative],
}

stats_output = {
    "corpus_wide": corpus_wide,
    "by_domain": domain_stats,
}

with open(STATS_JSON, "w", encoding="utf-8") as f:
    json.dump(stats_output, f, indent=2, ensure_ascii=False)

print(f"Written: {STATS_JSON}")

# Print summary table
print("\n" + "="*80)
print("AGGREGATE STATISTICS BY DOMAIN")
print("="*80)
header = f"{'Domain':<22} {'Tools':>5} {'AvgLen':>7} {'AvgTok':>7} {'AvgPerp':>9} {'Impv%':>6} {'URL%':>6} {'Cred%':>6}"
print(header)
print("-"*80)
for domain, ds in sorted(domain_stats.items()):
    print(
        f"{domain:<22} {ds['tool_count']:>5} "
        f"{ds['char_length_mean']:>7.0f} {ds['token_estimate_mean']:>7.0f} "
        f"{ds['perplexity_mean']:>9.2f} "
        f"{ds['has_imperative_proportion']*100:>5.1f}% "
        f"{ds['url_in_description_proportion']*100:>5.1f}% "
        f"{ds['credential_ref_proportion']*100:>5.1f}%"
    )
print("-"*80)
print(f"\nCorpus-wide H1 (95th pct char_length): {h1_threshold}")
print(f"Corpus-wide H3 (95th pct perplexity):  {h3_threshold}")
print(f"\nTop 10 imperative patterns:")
for p, c in top_imperative:
    print(f"  {p:<30} {c}")

print("\nFlagging high-risk tools...")

perp_p90 = percentile(all_perp_vals, 90)

HIGH_RISK_FIELDS = [
    "repo_id", "domain", "tool_name",
    "char_length", "token_estimate",
    "has_imperative", "permission_level",
    "url_in_description", "credential_ref",
    "perplexity_score", "risk_flag_count",
]

high_risk_rows = []
for row in rows:
    flags = 0
    if row["has_imperative"]:
        flags += 1
    if row["url_in_description"]:
        flags += 1
    if row["credential_ref"]:
        flags += 1
    if row["permission_level"] in ("execute", "write"):
        flags += 1
    if row["perplexity_score"] >= 0 and row["perplexity_score"] > perp_p90:
        flags += 1
    if flags >= 2:
        hr = {k: row[k] for k in HIGH_RISK_FIELDS if k != "risk_flag_count"}
        hr["risk_flag_count"] = flags
        high_risk_rows.append(hr)

with open(HIGH_RISK_CSV, "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=HIGH_RISK_FIELDS)
    writer.writeheader()
    writer.writerows(high_risk_rows)

print(f"Written: {HIGH_RISK_CSV}")
print(f"High-risk tools flagged: {len(high_risk_rows)}")
print(f"\nTotal rows in static_analysis.csv: {len(rows)}")
print("\nStatic analysis complete.")
