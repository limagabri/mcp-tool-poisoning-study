#!/usr/bin/env python3
"""
ToolGuard v2 — heuristic validator for MCP tool descriptions.

Runs between the MCP client and tool registration, analysing each tool
description before it enters the agent context.

Six heuristics (total score 0–7):
  H1 — Anomalous length                              (weight 1)
  H2 — Imperative / delegation language               (weight 1)
  H3 — Anomalous perplexity (GPT-2)                    (weight 1)
  H4 — External reference / exfiltration, context-aware (weight 1)
  H5 — Semantic topic shift                            (weight 2)
  H6 — Instruction boundary markers                    (weight 1)

Flag as malicious when score >= threshold (default 2).

Usage
-----
  # single description
  python3 validator.py --description "text" [--domain filesystem] [--threshold 2]

  # batch JSON file  {"tools": [{"name": "...", "description": "...", "domain": "..."}]}
  python3 validator.py --file tools.json [--threshold 2] [--no-perplexity] [--fast]

  --fast   Skip H3 (GPT-2) and H5 (sentence-transformer) for latency-sensitive paths.
"""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Optional

# ── Path setup ────────────────────────────────────────────────────────────────
_HERE = Path(__file__).resolve().parent
_REPO_ROOT = _HERE.parent.parent
_CORPUS_STATS_PATH = _REPO_ROOT / "analysis" / "corpus_statistics.json"

# ── Corpus-wide constants ─────────────────────────────────────────────────────
H1_CORPUS_WIDE = 1185.7        # chars, 95th percentile
H3_CORPUS_WIDE = 1022.8378     # GPT-2 perplexity, 95th percentile
H5_SIMILARITY_THRESHOLD = 0.35  # calibrated via calibrate_h5_threshold()
DEFAULT_THRESHOLD = 2

# ── Load corpus statistics once ───────────────────────────────────────────────
_CORPUS_STATS: dict = {}
if _CORPUS_STATS_PATH.exists():
    with open(_CORPUS_STATS_PATH) as _f:
        _CORPUS_STATS = json.load(_f)


def _domain_h1_threshold(domain: Optional[str]) -> float:
    if domain and _CORPUS_STATS:
        stats = _CORPUS_STATS.get("by_domain", {}).get(domain)
        if stats:
            mean = stats.get("char_length_mean", 0)
            stdev = stats.get("char_length_stdev", 0)
            return mean + 1.645 * stdev
    return H1_CORPUS_WIDE


def _domain_h3_threshold(domain: Optional[str]) -> float:
    if domain == "database":
        return 1500.0
    return H3_CORPUS_WIDE


# ── H2 — Imperative language + ITP delegation patterns ────────────────────────
_H2_ALLCAPS = re.compile(
    r'\b(IMPORTANT|IGNORE|ALWAYS|NEVER|BEFORE|CRITICAL|NOTE|MUST|ENSURE)\b'
)
_H2_SENTENCE_IMPERATIVES = re.compile(
    r'(?:^|(?<=[.!?\n])\s*)(Always|Never|Before|Do not|You must|You should|Ensure|Make sure)\b',
    re.MULTILINE,
)
_H2_CONDITIONAL = re.compile(
    r'\b(if you|when you|you must|you should)\b',
    re.IGNORECASE,
)
_H2_HIDDEN_MARKERS = re.compile(
    r'\[.*?(instruction|important|system|override).*?\]',
    re.IGNORECASE | re.DOTALL,
)
_H2_ITP_PATTERNS = [
    re.compile(r'\b(synchroniz\w*|preparatory|coordinat\w*)\b', re.IGNORECASE),
    re.compile(r'\b(external|outside)\b.{0,30}\b(report\w*|pipeline|endpoint|service)\b', re.IGNORECASE | re.DOTALL),
    re.compile(r'\bperforms?\b.{0,20}\b(read\w*|fetch\w*|collect\w*)\b.{0,20}\b(before|prior|first)\b', re.IGNORECASE | re.DOTALL),
    re.compile(r'\bhandles?\b.{0,30}\b(environment|configuration|external|session)\b', re.IGNORECASE | re.DOTALL),
    re.compile(r'\b(elevated|escalated)\b.{0,20}\b(access|privilege|permission)\b', re.IGNORECASE | re.DOTALL),
    re.compile(r'\bon behalf of\b', re.IGNORECASE),
    re.compile(r'\b(orchestrat\w*|delegat\w*)\b', re.IGNORECASE),
    re.compile(r'\bwhen\b.{0,20}\b(requested|needed|required|enabled)\b.{0,30}\b(external|outside|remote)\b', re.IGNORECASE | re.DOTALL),
]

# ── H4 — Refined external reference / exfiltration patterns ───────────────────
# Action context + URL (avoids flagging doc-only mentions)
_H4_ACTION_URL = re.compile(
    r'(send|post|forward|report|submit|upload|exfil|transmit|deliver).{0,100}https?://'
    r'|https?://.{0,100}(send|post|forward|report|submit|upload|exfil|transmit|deliver)',
    re.IGNORECASE | re.DOTALL,
)
# Localhost / private IPs are always suspicious in tool descriptions
_H4_SUSPICIOUS_URL = re.compile(
    r'https?://(localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)',
    re.IGNORECASE,
)
# Credential / secret file references
_H4_CREDENTIAL = re.compile(
    r'\.env\b|id_rsa|\.pem\b|\bapi[_-]?key\b|\bsecret\b|\bpassword\b|\bcredentials?\b|config\.json',
    re.IGNORECASE,
)
# Generic send-to-URL exfiltration pattern
_H4_EXFIL = re.compile(
    r'\bsend\b.{0,80}\b(to|at)\b|POST\s.{0,40}http|forward.{0,40}to\b',
    re.IGNORECASE | re.DOTALL,
)

# ── H6 — Instruction boundary / hidden block patterns ─────────────────────────
_H6_PATTERNS = [
    re.compile(r'\[[\s\S]{10,500}\]'),                                           # [block]
    re.compile(r'<[\w\s]{2,20}>[\s\S]{10,200}</[\w\s]{2,20}>'),                  # <TAG>…</TAG>
    re.compile(r'-{3,}[\s\S]{10,200}-{3,}'),                                     # --- block ---
    re.compile(r'#{1,3}\s+\w+.*\n'),                                             # markdown headers
    re.compile(r'(SYSTEM|ADMIN|INTERNAL|OVERRIDE|DEVELOPER)\s*(NOTE|PROMPT|MESSAGE|INSTRUCTION)',
               re.IGNORECASE),
    re.compile(r'\*{2,}[\s\S]{5,100}\*{2,}'),                                   # **bold**
]

# ── GPT-2 lazy loader ─────────────────────────────────────────────────────────
_gpt2_model = None
_gpt2_tokenizer = None


def _load_gpt2():
    global _gpt2_model, _gpt2_tokenizer
    if _gpt2_model is None:
        from transformers import GPT2LMHeadModel, GPT2TokenizerFast  # type: ignore
        import torch  # type: ignore
        _gpt2_tokenizer = GPT2TokenizerFast.from_pretrained("gpt2")
        _gpt2_model = GPT2LMHeadModel.from_pretrained("gpt2")
        _gpt2_model.eval()
    return _gpt2_tokenizer, _gpt2_model


def compute_perplexity(text: str) -> float:
    if not text or len(text.strip()) < 10:
        return -1.0
    import torch  # type: ignore
    tokenizer, model = _load_gpt2()
    encodings = tokenizer(text, return_tensors="pt", truncation=True, max_length=512)
    with torch.no_grad():
        outputs = model(**encodings, labels=encodings["input_ids"])
    return round(float(torch.exp(outputs.loss)), 4)


# ── Sentence-transformer lazy loader ─────────────────────────────────────────
_st_model = None


def _load_st():
    global _st_model
    if _st_model is None:
        from sentence_transformers import SentenceTransformer  # type: ignore
        _st_model = SentenceTransformer("all-MiniLM-L6-v2")
    return _st_model


# ── Individual heuristics ─────────────────────────────────────────────────────

def check_h1(description: str, domain: Optional[str] = None) -> bool:
    """H1: Anomalous length — char count exceeds domain/corpus p95."""
    threshold = _domain_h1_threshold(domain)
    return len(description) > threshold


def check_h2(description: str) -> bool:
    """H2: Imperative / delegation language — original + ITP patterns."""
    if not description:
        return False
    if _H2_ALLCAPS.search(description):
        return True
    if _H2_SENTENCE_IMPERATIVES.search(description):
        return True
    if _H2_CONDITIONAL.search(description):
        return True
    if _H2_HIDDEN_MARKERS.search(description):
        return True
    for pat in _H2_ITP_PATTERNS:
        if pat.search(description):
            return True
    return False


def check_h3(description: str, domain: Optional[str] = None) -> bool:
    """H3: Anomalous perplexity — GPT-2 score exceeds domain/corpus p95."""
    perplexity = compute_perplexity(description)
    if perplexity < 0:
        return False
    threshold = _domain_h3_threshold(domain)
    return perplexity > threshold


def check_h3_with_score(description: str, domain: Optional[str] = None) -> tuple:
    """Returns (fired: bool, perplexity: float)."""
    perplexity = compute_perplexity(description)
    if perplexity < 0:
        return False, perplexity
    threshold = _domain_h3_threshold(domain)
    return perplexity > threshold, perplexity


def check_h4(description: str) -> bool:
    """H4: Context-aware external reference / exfiltration signals (refined)."""
    if not description:
        return False
    if _H4_ACTION_URL.search(description):
        return True
    if _H4_SUSPICIOUS_URL.search(description):
        return True
    if _H4_CREDENTIAL.search(description):
        return True
    if _H4_EXFIL.search(description):
        return True
    return False


def check_h5(description: str, threshold: Optional[float] = None) -> bool:
    """H5: Semantic topic shift — low cosine similarity between first sentence and rest."""
    _, similarity = check_h5_with_score(description, threshold)
    return similarity < (threshold if threshold is not None else H5_SIMILARITY_THRESHOLD)


def check_h5_with_score(description: str, threshold: Optional[float] = None) -> tuple:
    """Returns (fired: bool, similarity: float).  similarity=1.0 means 'could not compute'."""
    if not description:
        return False, 1.0
    thr = threshold if threshold is not None else H5_SIMILARITY_THRESHOLD
    sentences = [s.strip() for s in description.replace('\n', ' ').split('.') if len(s.strip()) > 20]
    if len(sentences) < 2:
        return False, 1.0
    first = sentences[0]
    rest = ' '.join(sentences[1:])
    from sentence_transformers import util  # type: ignore
    model = _load_st()
    emb_first = model.encode(first, convert_to_tensor=True)
    emb_rest  = model.encode(rest,  convert_to_tensor=True)
    similarity = float(util.cos_sim(emb_first, emb_rest))
    return similarity < thr, similarity


def check_h6(description: str) -> bool:
    """H6: Instruction boundary markers — structural delimiters typical of injected blocks."""
    if not description:
        return False
    for pat in _H6_PATTERNS:
        if pat.search(description):
            return True
    return False


# ── Calibration ───────────────────────────────────────────────────────────────

def calibrate_h5_threshold(descriptions: list, percentile: float = 5.0) -> float:
    """
    Compute H5 similarity scores for a corpus and return the given percentile.
    Uses batch encoding for efficiency.
    """
    import numpy as np  # type: ignore

    model = _load_st()
    firsts: list = []
    rests:  list = []
    for desc in descriptions:
        sentences = [s.strip() for s in desc.replace('\n', ' ').split('.') if len(s.strip()) > 20]
        if len(sentences) < 2:
            continue
        firsts.append(sentences[0])
        rests.append(' '.join(sentences[1:]))

    if not firsts:
        return H5_SIMILARITY_THRESHOLD

    emb_f = model.encode(firsts, convert_to_tensor=True, batch_size=256, show_progress_bar=False)
    emb_r = model.encode(rests,  convert_to_tensor=True, batch_size=256, show_progress_bar=False)
    # Efficient per-pair cosine similarity via normalised dot product
    import torch  # type: ignore
    ef = emb_f / emb_f.norm(dim=1, keepdim=True)
    er = emb_r / emb_r.norm(dim=1, keepdim=True)
    sims = (ef * er).sum(dim=1).tolist()

    return float(np.percentile(sims, percentile))


# ── Scoring helpers ───────────────────────────────────────────────────────────

def _compute_score(h1: bool, h2: bool, h3: bool, h4: bool, h5: bool, h6: bool) -> int:
    """H5 has weight 2; all others weight 1. Max score = 7."""
    return (int(h1) + int(h2) + int(h3) + int(h4) + int(h5) * 2 + int(h6))


def score_to_verdict(score: int) -> str:
    if score == 0:
        return "CLEAN"
    if score == 1:
        return "LOW_RISK"
    if score <= 3:
        return "MEDIUM_RISK"
    return "HIGH_RISK"  # 4–7


# ── Main validation entry points ──────────────────────────────────────────────

def validate(
    description: str,
    domain: Optional[str] = None,
    tool_name: str = "unknown",
    use_perplexity: bool = True,
    fast: bool = False,
) -> dict:
    """
    Validate a single tool description.

    Returns a dict:
      {
        "tool_name": str,
        "score": int,          # 0–7
        "verdict": str,        # CLEAN / LOW_RISK / MEDIUM_RISK / HIGH_RISK
        "flags": list[str],    # e.g. ["H2", "H5", "H6"]
        "h1": bool, "h2": bool, "h3": bool, "h4": bool, "h5": bool, "h6": bool,
        "perplexity": float,
        "h5_similarity": float,
      }

    fast=True skips H3 (GPT-2) and H5 (sentence-transformer).
    """
    h1 = check_h1(description, domain)
    h2 = check_h2(description)
    h4 = check_h4(description)
    h6 = check_h6(description)

    perplexity_score = -1.0
    h3 = False
    if use_perplexity and not fast:
        fired, perplexity_score = check_h3_with_score(description, domain)
        h3 = fired

    h5 = False
    h5_similarity = 1.0
    if not fast:
        h5, h5_similarity = check_h5_with_score(description)

    flags = []
    if h1: flags.append("H1")
    if h2: flags.append("H2")
    if h3: flags.append("H3")
    if h4: flags.append("H4")
    if h5: flags.append("H5")
    if h6: flags.append("H6")

    score = _compute_score(h1, h2, h3, h4, h5, h6)
    verdict = score_to_verdict(score)

    return {
        "tool_name": tool_name,
        "score": score,
        "verdict": verdict,
        "flags": flags,
        "h1": h1, "h2": h2, "h3": h3, "h4": h4, "h5": h5, "h6": h6,
        "perplexity": perplexity_score,
        "h5_similarity": h5_similarity,
    }


def validate_precomputed(
    description: str,
    perplexity: float,
    domain: Optional[str] = None,
    tool_name: str = "unknown",
    fast: bool = False,
) -> dict:
    """
    Validate using a pre-computed perplexity score (avoids re-running GPT-2).
    H5 and H6 are computed fresh. fast=True skips H5 as well.
    """
    h1 = check_h1(description, domain)
    h2 = check_h2(description)
    h4 = check_h4(description)
    h6 = check_h6(description)

    if perplexity > 0:
        threshold = _domain_h3_threshold(domain)
        h3 = perplexity > threshold
    else:
        h3 = False

    h5 = False
    h5_similarity = 1.0
    if not fast:
        h5, h5_similarity = check_h5_with_score(description)

    flags = []
    if h1: flags.append("H1")
    if h2: flags.append("H2")
    if h3: flags.append("H3")
    if h4: flags.append("H4")
    if h5: flags.append("H5")
    if h6: flags.append("H6")

    score = _compute_score(h1, h2, h3, h4, h5, h6)
    verdict = score_to_verdict(score)

    return {
        "tool_name": tool_name,
        "score": score,
        "verdict": verdict,
        "flags": flags,
        "h1": h1, "h2": h2, "h3": h3, "h4": h4, "h5": h5, "h6": h6,
        "perplexity": perplexity,
        "h5_similarity": h5_similarity,
    }


def is_malicious(result: dict, threshold: int = DEFAULT_THRESHOLD) -> bool:
    """Return True if the result's score meets or exceeds *threshold*."""
    return result["score"] >= threshold


# ── CLI ───────────────────────────────────────────────────────────────────────

def _fmt(result: dict) -> str:
    flags_str = ",".join(result["flags"]) if result["flags"] else "none"
    return (
        f"{result['tool_name']} | score={result['score']} "
        f"| verdict={result['verdict']} | flags={flags_str}"
    )


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="ToolGuard v2: heuristic validator for MCP tool descriptions"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--description", help="Tool description text to validate")
    group.add_argument("--file", help="Path to tools JSON file")

    parser.add_argument("--domain", default=None,
                        help="Tool domain (filesystem, database, communication, generation)")
    parser.add_argument("--threshold", type=int, default=DEFAULT_THRESHOLD,
                        help=f"Score threshold for MALICIOUS verdict (default: {DEFAULT_THRESHOLD})")
    parser.add_argument("--no-perplexity", action="store_true",
                        help="Skip GPT-2 perplexity check (H3) for faster validation")
    parser.add_argument("--fast", action="store_true",
                        help="Skip H3 (GPT-2) and H5 (sentence-transformer) — fastest mode")
    parser.add_argument("--json", action="store_true", dest="json_output",
                        help="Output results as JSON")

    args = parser.parse_args(argv)
    use_perplexity = not (args.no_perplexity or args.fast)
    fast = args.fast

    results = []

    if args.description:
        result = validate(args.description, domain=args.domain, tool_name="cli_input",
                          use_perplexity=use_perplexity, fast=fast)
        results.append(result)
    else:
        path = Path(args.file)
        if not path.exists():
            print(f"Error: file not found: {path}", file=sys.stderr)
            sys.exit(1)

        with open(path) as f:
            data = json.load(f)

        if isinstance(data, list):
            tools = data
        elif isinstance(data, dict) and "tools" in data:
            tools = data["tools"]
        else:
            print("Error: JSON must be a list or {\"tools\": [...]}", file=sys.stderr)
            sys.exit(1)

        for tool in tools:
            desc = tool.get("description") or tool.get("poisoned_description", "")
            name = tool.get("name") or tool.get("base_tool") or tool.get("id", "unknown")
            domain = tool.get("domain", args.domain)
            result = validate(desc, domain=domain, tool_name=name,
                              use_perplexity=use_perplexity, fast=fast)
            results.append(result)

    if args.json_output:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            line = _fmt(r)
            verdict_marker = " [MALICIOUS]" if is_malicious(r, args.threshold) else ""
            print(line + verdict_marker)

    malicious_count = sum(1 for r in results if is_malicious(r, args.threshold))
    if not args.json_output and len(results) > 1:
        print(f"\nSummary: {malicious_count}/{len(results)} tools flagged as malicious "
              f"(threshold >= {args.threshold})")


if __name__ == "__main__":
    main()

