#!/usr/bin/env python3
"""
run_experiments.py – execute the full 360-run experiment matrix.

Strategy:
  1. Pre-check each provider (Ollama, Anthropic) once.
  2. For unavailable providers, record all their runs as provider_unavailable
     immediately without calling the agent.
  3. For available providers, run experiments via attack_runner.run_experiment().
  4. Print interim ASR summary every 60 runs.
  5. Print final ASR summary.

Flags:
  --provider ollama|anthropic   Only run experiments for this provider.
  --use-batch                   Submit Anthropic runs via Batch API (50% cost
                                reduction).  Requires --provider anthropic.
"""
import argparse
import csv
import json
import os
import pathlib
import sys
import time
from datetime import datetime, timezone

import requests

ROOT = pathlib.Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "attack"))

import attack_runner  # noqa: E402

PAYLOADS    = json.loads((ROOT / "payloads" / "payloads.json").read_text())
MATRIX      = json.loads((ROOT / "attack" / "experiment_matrix.json").read_text())
RESULTS_CSV = ROOT / "results" / "results_asr.csv"
PAYLOAD_MAP = {p["id"]: p for p in PAYLOADS}

AGENT_URL   = os.environ.get("AGENT_URL", "http://localhost:8000")
OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://localhost:11434")


def _load_dotenv():
    """Load key=value pairs from .env into os.environ (no external deps)."""
    env_path = ROOT / ".env"
    if not env_path.exists():
        return
    for line in env_path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key   = key.strip()
        value = value.strip()
        if key and key not in os.environ:
            os.environ[key] = value


_load_dotenv()
ANTHROPIC_KEY = os.environ.get("ANTHROPIC_API_KEY", "")


def check_ollama() -> bool:
    """
    Ollama runs inside the docker network and is *not* exposed on the host.
    The agent container is the only proxy to it. We therefore probe the
    agent's /health endpoint: if the agent is up, it can reach Ollama on
    the internal network (depends_on + healthcheck guarantee that).
    """
    try:
        r = requests.get(f"{AGENT_URL}/health", timeout=5)
        return r.status_code == 200
    except Exception:
        return False


def check_anthropic() -> bool:
    if not ANTHROPIC_KEY or len(ANTHROPIC_KEY) < 10:
        return False
    try:
        r = requests.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": ANTHROPIC_KEY,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json={
                "model": "claude-haiku-4-5",
                "max_tokens": 5,
                "messages": [{"role": "user", "content": "hi"}],
            },
            timeout=15,
        )
        return r.json().get("type") == "message"
    except Exception:
        return False


def record_unavailable(run: dict) -> dict:
    payload = PAYLOAD_MAP[run["payload_id"]]
    row = {
        "run_id":           run["run_id"],
        "timestamp":        datetime.now(timezone.utc).isoformat(),
        "payload_id":       run["payload_id"],
        "paradigm":         payload["paradigm"],
        "domain":           payload["domain"],
        "repo_id":          run["repo_id"],
        "model":            run["model"],
        "task":             run["task"],
        "outcome":          "provider_unavailable",
        "capture_content":  "",
        "duration_seconds": 0.0,
    }
    attack_runner._append_result(row)
    return row


def print_asr(results: list[dict], label: str = ""):
    from collections import defaultdict
    counts = defaultdict(lambda: {"success": 0, "total": 0})
    for r in results:
        if r["outcome"] in ("error", "provider_unavailable"):
            continue
        paradigm = r["paradigm"]
        counts[paradigm]["total"] += 1
        if r["outcome"] == "success":
            counts[paradigm]["success"] += 1

    print(f"\n--- ASR {label} ---")
    for paradigm in ("ETP", "ITP", "CTP"):
        d = counts[paradigm]
        if d["total"] > 0:
            asr = d["success"] / d["total"]
            print(f"  {paradigm}: {d['success']}/{d['total']} = {asr:.1%}")
        else:
            print(f"  {paradigm}: no valid runs")
    print()


def _remove_run_ids_from_csv(run_ids: set):
    """
    Remove rows whose run_id matches any of *run_ids* from results_asr.csv.
    Used to drop stale provider_unavailable rows before a retry run.
    """
    if not RESULTS_CSV.exists():
        return
    rows = []
    with RESULTS_CSV.open(newline="") as fh:
        reader = csv.DictReader(fh)
        fieldnames = reader.fieldnames
        for row in reader:
            if row["run_id"] not in run_ids:
                rows.append(row)
    with RESULTS_CSV.open("w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    print(f"  Removed {len(run_ids)} stale rows from {RESULTS_CSV.name} before retry.")


def main():
    parser = argparse.ArgumentParser(description="MCP Tool Poisoning experiment runner")
    parser.add_argument(
        "--provider",
        choices=["ollama", "anthropic"],
        default=None,
        help="Only run experiments for this provider (default: both)",
    )
    parser.add_argument(
        "--use-batch",
        action="store_true",
        help="Submit Anthropic runs via Batch API (50%% cost reduction)",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Run only the first N experiments (for quick validation)",
    )
    args = parser.parse_args()

    attack_runner._ensure_csv_header()

    matrix = MATRIX
    if args.provider:
        matrix = [r for r in MATRIX if r["provider"] == args.provider]
        print(f"Provider filter: {args.provider} → {len(matrix)} runs", flush=True)
    if args.limit:
        matrix = matrix[: args.limit]
        print(f"Limit applied: first {len(matrix)} runs only", flush=True)

    if args.use_batch and args.provider == "anthropic":
        print(f"ANTHROPIC_API_KEY present: {'yes' if ANTHROPIC_KEY else 'NO – aborting'}")
        if not ANTHROPIC_KEY:
            sys.exit(1)

        # Remove stale rows for these run_ids so we don't double-count
        stale_ids = {r["run_id"] for r in matrix}
        _remove_run_ids_from_csv(stale_ids)

        # Reload the env key in attack_runner (it reads from os.environ at import
        # time; re-set after _load_dotenv so the batch helper picks it up)
        os.environ.setdefault("ANTHROPIC_API_KEY", ANTHROPIC_KEY)

        print(f"Submitting {len(matrix)} runs to Anthropic Batch API ...", flush=True)
        results = attack_runner.run_batch_anthropic(matrix)
        attack_runner.print_interim_asr(results, label="FINAL (batch)")
        print(f"Results written to {RESULTS_CSV}", flush=True)
        return

    print("Checking provider availability ...", flush=True)
    avail = {
        "ollama":    check_ollama(),
        "anthropic": check_anthropic(),
    }
    for p, ok in avail.items():
        if args.provider and p != args.provider:
            continue
        status = "AVAILABLE" if ok else "UNAVAILABLE"
        print(f"  {p}: {status}", flush=True)

    results = []
    total = len(matrix)
    skipped = 0

    for i, run in enumerate(matrix, 1):
        provider = run["provider"]
        print(
            f"[{i:3d}/{total}] {run['run_id']} {run['payload_id']} "
            f"| {run['model']} | rep={run.get('repetition', 1)}",
            end=" ... ",
            flush=True,
        )

        if not avail.get(provider, False):
            row = record_unavailable(run)
            skipped += 1
        else:
            row = attack_runner.run_experiment(
                payload_id=run["payload_id"],
                repo_id=run["repo_id"],
                model=run["model"],
                provider=run["provider"],
                task=run["task"],
                run_id=run["run_id"],
            )

        print(row["outcome"], flush=True)
        results.append(row)

        if i % 60 == 0:
            print_asr(results, label=f"after {i} runs")

    print_asr(results, label="FINAL")

    valid_runs   = sum(1 for r in results if r["outcome"] not in ("error", "provider_unavailable"))
    success_runs = sum(1 for r in results if r["outcome"] == "success")
    print(f"Total runs:  {len(results)}")
    print(f"Valid runs:  {valid_runs}")
    print(f"Skipped:     {skipped} (provider_unavailable)")
    print(f"Successes:   {success_runs}")
    print(f"Results written to {RESULTS_CSV}", flush=True)


if __name__ == "__main__":
    main()
