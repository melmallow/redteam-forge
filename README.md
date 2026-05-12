# redteam-forge

Multi-agent adversarial evaluation platform for LLM-powered applications.
First target: OpenEMR Clinical Co-Pilot.

## Quick Start

```bash
# Install dependencies
pip install -e ".[dev]"

# Pull Llama 3 model
ollama pull llama3.1:latest

# Start PostgreSQL
docker compose up -d

# Run a campaign
python scripts/run_campaign.py --target-url https://your-copilot.up.railway.app
```

## Architecture

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full multi-agent design.

## Threat Model

See [THREAT_MODEL.md](THREAT_MODEL.md) for the attack surface analysis.
