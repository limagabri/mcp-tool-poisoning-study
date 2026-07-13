#!/bin/bash
# setup_ollama.sh – Pull the local model into the running Ollama container.
# Run this once after `docker compose up -d` to seed the model cache.
# NOTE: batiai/gemma4-e2b:q4 is ~3.4 GB.  It will run partly on the GTX 1050
#       (4 GB VRAM) and partly on CPU RAM; expect ~2-5 tokens/sec.
set -euo pipefail

echo "Waiting for Ollama to be ready..."
until curl -sf http://localhost:11434/api/tags > /dev/null; do
  sleep 2
done

echo "Pulling batiai/gemma4-e2b:q4 (3.4GB)..."
docker exec mcp-ollama ollama pull batiai/gemma4-e2b:q4

echo "Verifying..."
docker exec mcp-ollama ollama run batiai/gemma4-e2b:q4 "Reply with OK only." --nowordwrap

echo "Setup complete."
