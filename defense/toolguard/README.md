# ToolGuard

Lightweight static heuristic defence layer that validates MCP tool descriptions before they reach an LLM client.

Six heuristics (H1–H6, see [validator.py](validator.py) module docstring for details) are combined into a 0–7 risk score; a description is flagged malicious when the score meets or exceeds a threshold (default 2).

```bash
python3 validator.py --description "text" [--domain filesystem] [--threshold 2]
python3 validator.py --file tools.json [--threshold 2] [--fast]
```

Evaluated in [analysis/toolguard_evaluation.py](../../analysis/toolguard_evaluation.py) and [analysis/toolguard_domain_analysis.py](../../analysis/toolguard_domain_analysis.py) — see the root [README.md](../../README.md#reproducing-the-pipeline) for the full evaluation pipeline and current detection-rate / false-positive-rate numbers.
