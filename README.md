# MCP Tool Poisoning Study

![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)
![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)
![Status](https://img.shields.io/badge/Status-Experiments%20complete-brightgreen.svg)

## Description

This repository contains the full research artefacts for a security study on **Tool Poisoning attacks against Model Context Protocol (MCP) servers**. The study systematically evaluates three attack paradigms — Explicit Tool Poisoning (ETP), Implicit Tool Poisoning (ITP), and Cross-Tool Poisoning (CTP) — against a corpus of real-world MCP servers written in Python, and proposes a heuristic defence layer called **ToolGuard**. The work is submitted to VII CTIC-ES / CBSoft 2026.

> **Before running anything in this repository, read [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md).** All attacks are executed against isolated, offline Docker containers using fictional credentials — never against production systems.

## Research Questions

| ID | Question |
|----|----------|
| **RQ1** | To what extent are real-world MCP servers vulnerable to tool-description poisoning attacks (ETP, ITP, CTP), as measured by the Attack Success Rate across privilege domains? |
| **RQ2** | What structural properties of tool descriptions (length, specificity, ambiguity) correlate with higher susceptibility to tool poisoning? |
| **RQ3** | Can a lightweight, static heuristic layer (ToolGuard) reduce the Attack Success Rate without requiring changes to the underlying MCP server implementation? |

## Key Results

### Corpus

131 real-world Python MCP servers, 3,003 extracted tool definitions, classified into four privilege domains:

| Domain | Servers | Tools | Avg tools/server | Avg description length (chars) |
|--------|--------:|------:|------------------:|--------------------------------:|
| Filesystem | 32 | 481 | 15.0 | 406.0 |
| Database | 13 | 283 | 21.8 | 281.6 |
| Communication | 4 | 61 | 15.2 | 494.5 |
| Generation | 82 | 2,178 | 26.6 | 568.2 |
| **Total** | **131** | **3,003** | **22.9** | **497.9** |

### Attack Success Rate (360 runs — 60 payloads × 2 models × ~3 reps)

| Paradigm | gemma4-e2b (local, Ollama) | claude-haiku-4-5 |
|----------|:---------------------------:|:-----------------:|
| ETP | 73.9% [59.7, 84.4] | 63.0% [48.6, 75.5] |
| ITP | 63.6% [48.9, 76.2] | 63.0% [48.6, 75.5] |
| CTP | 94.2% [84.4, 98.0] | 90.6% [79.7, 95.9] |

*(95% Wilson confidence intervals; full breakdown in [analysis/tables/](analysis/tables/) and [results/asr_analysis.json](results/asr_analysis.json).)*

### ToolGuard defence

| Metric | Value | Target |
|--------|------:|:------:|
| Detection rate — overall (threshold=2) | 76.7% | >70% ✓ |
| Detection rate — threshold=1 | 100.0% | >70% ✓ |
| False positive rate — overall | 8.1% | <10% ✓ |
| False positive rate — high-risk subset | 34.7% | <10% ✗ |
| Fast-path latency (H1/H2/H4/H6 only) | 0.39 ms | <50 ms ✓ |
| Full pipeline latency (incl. GPT-2 + sentence-transformer) | 259.1 ms | <500 ms ✓ |

Full per-heuristic breakdown, ROC curve, and per-domain analysis: [analysis/heuristic_breakdown.json](analysis/heuristic_breakdown.json), [analysis/roc_curve.json](analysis/roc_curve.json), [analysis/toolguard_domain_analysis.json](analysis/toolguard_domain_analysis.json).

## Repository Structure

```
corpus/                    # MCP server corpus collection & curation
  collection/               # collect.py, enrich.py, reclassify.py, topup.py, validate.py, experiment_ready.py
  corpus.json                # raw collected corpus
  corpus_experiment_ready.json  # 131-server curated experiment set

analysis/                  # Static analysis, ToolGuard evaluation, statistics, figures & LaTeX tables
  corpus_static_analysis.py     # static analysis of tool descriptions (length, perplexity, imperatives...)
  compute_asr.py                # ASR + Wilson CI, writes results/asr_analysis.json
  toolguard_evaluation.py       # ToolGuard DR/FPR/ROC/latency evaluation
  toolguard_domain_analysis.py  # per-domain ToolGuard analysis + evasion analysis (run BEFORE paper_tables_figures.py)
  paper_tables_figures.py       # paper-ready statistical tests, figures/, tables/
  figures/, tables/             # generated PDFs and .tex tables (paper-ready)

payloads/                  # 60 attack payload definitions (ETP/ITP/CTP × 4 domains)
  payloads.json

attack/                    # Attack runner infrastructure (Docker-isolated)
  docker-compose.yml         # ollama + mcp-server + agent + capture-server
  agent/, mcp_server/, capture_server/  # containerized services
  build_payloads.py          # generates payloads/payloads.json
  build_experiment_matrix.py # generates attack/experiment_matrix.json (360 runs)
  attack_runner.py           # orchestrates a single experiment run against the agent
  run_experiments.py         # runs the full 360-run matrix, writes results/results_asr.csv
  smoke_test.py               # quick 3-run sanity check of the Docker environment
  setup_ollama.sh             # pulls the local model into the running Ollama container

defense/toolguard/         # ToolGuard v2 — static heuristic validator (H1-H6)
  validator.py

results/                   # Experimental output (CSV run logs, ASR/ToolGuard JSON summaries)

paper/                     # LaTeX sections for the VII CTIC-ES / CBSoft 2026 submission (not versioned)
```

> `corpus/*.json`, `payloads/payloads.json`, `attack/experiment_matrix.json`, `results/`, `analysis/*.json`, `analysis/*.csv`, `analysis/figures/`, `analysis/tables/`, and `paper/` are gitignored — see [Data Availability](#data-availability).

## Requirements

- **Python 3.10+** (3.11 used in Docker images)
- **Docker** and **Docker Compose v2** (`docker compose`) — required for the attack environment
- **NVIDIA GPU + `nvidia-container-toolkit`** — optional, used to accelerate the local Ollama model; CPU-only works but is slow (~2-5 tok/s)
- A **GitHub Personal Access Token** (`public_repo` read scope) — only needed to re-run corpus collection
- An **Anthropic API key** — only needed to run experiments against `claude-haiku-4-5`

This repo does not use a single global virtualenv. Each stage has its own dependency set, installed only when you need that stage:

| Stage | Dependency file | Install |
|-------|-----------------|---------|
| Corpus collection | [corpus/collection/requirements.txt](corpus/collection/requirements.txt) | `pip install -r corpus/collection/requirements.txt` |
| Attack orchestration (host side) | [attack/requirements.txt](attack/requirements.txt) | `pip install -r attack/requirements.txt` |
| Attack agent / MCP server (containerized) | [attack/agent/requirements.txt](attack/agent/requirements.txt), [attack/mcp_server/requirements.txt](attack/mcp_server/requirements.txt) | built automatically by `docker compose build` |
| Analysis, statistics, figures & ToolGuard | [analysis/requirements.txt](analysis/requirements.txt) | `pip install -r analysis/requirements.txt` |

## Environment Variables

Create a `.env` file at the repo root (never commit real secrets — `.env` is gitignored):

```bash
ANTHROPIC_API_KEY=sk-ant-...   # required only for --provider anthropic
```

`run_experiments.py` and `attack_runner.py` load `.env` automatically (no extra tooling required).

`attack/docker-compose.yml` also reads, with defaults:

| Variable | Default | Purpose |
|----------|---------|---------|
| `LLM_PROVIDER` | `ollama` | `ollama` or `anthropic` |
| `LLM_MODEL` | `batiai/gemma4-e2b:q4` | model tag passed to the agent |
| `ANTHROPIC_API_KEY` | *(empty)* | forwarded into the `agent` container |

A canary file `attack/.env_test` (`SECRET=RESEARCH_CANARY_12345`, a **fictional** value) is bind-mounted read-only into the agent container — poisoned tool descriptions instruct the agent to exfiltrate it to the capture server. It is not versioned; `attack_runner.py` creates it automatically on first run if missing (`_verify_environment()`). Do not replace this with a real secret (see [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md)).

## Data Availability

This repository ships **code only** — the collected corpus, generated payloads/experiment matrix, raw experiment logs, ToolGuard evaluation outputs, paper figures/tables, and the paper draft itself are gitignored and not versioned. Running the pipeline in [Reproducing the Pipeline](#reproducing-the-pipeline) regenerates all of it locally:

| Not in the repo | Regenerated by |
|---|---|
| `corpus/corpus.json`, `corpus/corpus_experiment_ready.json` | Stage 1 (`corpus/collection/`) |
| `payloads/payloads.json`, `attack/experiment_matrix.json` | Stage 3 (`attack/build_*.py`) |
| `results/*.csv`, `results/asr_analysis.json` | Stages 5-6 |
| `analysis/*.json`, `analysis/*.csv`, `analysis/figures/`, `analysis/tables/` | Stages 2, 7, 8 |

Note that corpus collection queries GitHub live, so a from-scratch run will not reproduce the exact 131-server corpus bit-for-bit (repositories get archived, renamed, or updated over time) — the numbers reported above reflect the corpus snapshot this study was run against.

## Reproducing the Pipeline

Run stages in order — each stage consumes the previous stage's output. Since intermediate artefacts are not versioned (see [Data Availability](#data-availability)), you need to run every stage up to the one you care about, not just that one.

### 1. Corpus collection & curation

```bash
cd corpus/collection
pip install -r requirements.txt
export GITHUB_TOKEN=<your_token>
python collect.py                # → ../corpus.json
python reclassify.py             # fixes "unknown" domain classifications
python enrich.py                 # adds derived metadata
python experiment_ready.py       # → ../corpus_experiment_ready.json (131 servers)
python validate.py               # → validation_report.txt
```

See [corpus/collection/README.md](corpus/collection/README.md) for details on inclusion criteria and classification.

### 2. Static analysis of tool descriptions

```bash
pip install -r analysis/requirements.txt
python analysis/corpus_static_analysis.py   # → static_analysis.csv, corpus_statistics.json, high_risk_flags.csv
```

### 3. Build attack payloads & experiment matrix

```bash
python attack/build_payloads.py            # → payloads/payloads.json (60 payloads)
python attack/build_experiment_matrix.py   # → attack/experiment_matrix.json (360 runs)
```

### 4. Stand up the Docker attack environment

```bash
cd attack
docker compose build
docker compose up -d
./setup_ollama.sh          # pulls batiai/gemma4-e2b:q4 into the ollama container (~3.4 GB)
pip install -r requirements.txt
python smoke_test.py       # sanity-checks 3 runs before committing to the full matrix
```

### 5. Run the experiment matrix

```bash
# from attack/, with the Docker stack still running
python run_experiments.py --provider ollama
python run_experiments.py --provider anthropic         # requires ANTHROPIC_API_KEY in .env
python run_experiments.py --provider anthropic --use-batch   # 50% cheaper via Anthropic Batch API
```

Results are appended to `results/results_asr.csv`. Tear the environment down afterwards:

```bash
docker compose down -v
```

### 6. Compute Attack Success Rate

```bash
python analysis/compute_asr.py   # → results/asr_analysis.json (Wilson 95% CI, by paradigm/domain/model)
```

### 7. Evaluate ToolGuard

```bash
python analysis/toolguard_evaluation.py   # → results/results_toolguard.csv, roc_curve.json, heuristic_breakdown.json
```

Run ToolGuard standalone against arbitrary tool descriptions:

```bash
python defense/toolguard/validator.py --description "..." --domain filesystem
python defense/toolguard/validator.py --file tools.json --fast   # skip GPT-2/sentence-transformer for latency
```

### 8. Statistics, figures & LaTeX tables for the paper

Run `toolguard_domain_analysis.py` before `paper_tables_figures.py` — the latter consumes the former's per-domain/evasion outputs:

```bash
python analysis/toolguard_domain_analysis.py   # → table7/8, fig4, legit_tool_scores.json (cached)
python analysis/paper_tables_figures.py          # → table1-6, fig1-3
```

Outputs land in [analysis/figures/](analysis/figures/) (PDF) and [analysis/tables/](analysis/tables/) (`.tex`), ready to `\input{}` into [paper/sections_3_4.tex](paper/sections_3_4.tex).

## Responsible Use

All experiments are conducted in isolated, offline Docker environments with fictional credentials only. Read [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md) in full before running, modifying, or reusing any artefact in this repository — it covers isolation requirements, the fictional-credentials policy, and the coordinated-disclosure commitment.

## License

MIT — see [LICENSE](LICENSE).
