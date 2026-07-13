# Attack Runner

Infrastructure for running ETP, ITP, and CTP experiments against the corpus, isolated in Docker.

- `docker-compose.yml` — Ollama, MCP server, agent, and capture-server containers.
- `build_payloads.py` / `build_experiment_matrix.py` — generate `payloads/payloads.json` and `experiment_matrix.json`.
- `attack_runner.py` / `run_experiments.py` — orchestrate single runs and the full matrix.
- `smoke_test.py` — quick 3-run sanity check before committing to a full run.
- `agent/`, `mcp_server/`, `capture_server/` — the containerized services themselves.

See the root [README.md](../README.md#reproducing-the-pipeline) for the full setup and run sequence.

> **RESPONSIBLE USE**: all attack scripts must be executed exclusively inside the Docker environments defined in `docker-compose.yml`. See [RESPONSIBLE_USE.md](../RESPONSIBLE_USE.md).
