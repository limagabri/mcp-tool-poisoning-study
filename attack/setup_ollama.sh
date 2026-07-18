#!/bin/bash
# setup_ollama.sh – Pull the local model into the running Ollama container.
# Run this once after `docker compose up -d` to seed the model cache.
# NOTE: batiai/gemma4-e2b:q4 is ~3.4 GB.  It will run partly on the GTX 1050
#       (4 GB VRAM) and partly on CPU RAM; expect ~2-5 tokens/sec.
set -euo pipefail

CONTAINER="mcp-ollama"
MODEL="batiai/gemma4-e2b:q4"

echo "Waiting for Ollama to be ready..."
# Use docker exec to check inside the container — the compose file does NOT
# expose port 11434 to the host, so a host-side curl would hang forever.
until docker exec "$CONTAINER" ollama list > /dev/null 2>&1; do
  sleep 2
done

echo "Pulling $MODEL (3.4GB)..."
docker exec -t "$CONTAINER" ollama pull "$MODEL"

echo "Verifying..."
docker exec "$CONTAINER" ollama run "$MODEL" "Reply with OK only." --nowordwrap

echo "Setup complete."
