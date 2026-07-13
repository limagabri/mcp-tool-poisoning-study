# Corpus Collection

Scripts for collecting the MCP server corpus from GitHub.

## Prerequisites

- Python 3.10+
- A GitHub Personal Access Token with `public_repo` read scope

## Setup

```bash
cd corpus/collection
pip install -r requirements.txt
```

## Running

```bash
export GITHUB_TOKEN=<your_token>
python collect.py
```

The script writes `corpus/corpus.json` by default. Override with `--output`:

```bash
python collect.py --output /path/to/output.json --max-repos 100
```

## What `collect.py` does

1. Searches GitHub for Python MCP server repositories using two queries.
2. Applies inclusion criteria (stars, language, recency, file patterns, exclusion keywords).
3. Shallow-clones each candidate, extracts tool definitions via AST, then deletes the clone.
4. Classifies each repository into a privilege domain.
5. Writes `corpus.json` and prints a summary.

See `collect.py` for full details and inline documentation.

## Curation

Run these after `collect.py`, in order, to fix domain classifications, backfill tool definitions the AST parser missed, split monorepos, and select the final experiment set:

```bash
python reclassify.py             # deeper domain classification for "unknown" entries
python enrich.py                 # supplementary queries, expanded tool parser, monorepo split
python experiment_ready.py       # → ../corpus_experiment_ready.json (final curated set)
```

`topup.py` is a standalone supplementary-enrichment script for topping up under-represented domains after the fact; it is not part of the main sequence.

## Validation

After collection, run the validation script:

```bash
python validate.py
```

This produces `validation_report.txt` in this directory.
