# DetonationBox

**Containment-first dependency, script, and repository detonation runtime built on Vultr.**

Live Demo: **https://detonationbox.70-34-212-154.nip.io**
Demo Video: **https://youtu.be/MFPXGmowTmw**

DetonationBox lets any developer or CI/CD pipeline safely detonate untrusted packages, public GitHub repositories/PRs, AI-generated scripts, and preexisting legacy lockfiles inside air-gapped, throwaway Docker containers on Vultr.

## How It Works (Pattern A: Sandboxed Code Execution)

1. **Ingest & Triage:** Submit a public GitHub repo/PR URL, dependency manifest (`requirements.txt`), custom script, or built-in threat scenario via the Web UI or `POST /api/detonate` (Local CLI, GitHub Actions, or scheduled legacy sweeps).
2. **Plan & Write Harness (Vultr Serverless Inference):** `glm-5.3-flash` (with `deepseek-v4.1-flash-1017` and `qwen3.8-flash-next` fallbacks) on `https://api.vultrinference.com/v1` triages the target and generates a Python detonation + forensic inspection harness.
3. **Detonate in Isolated Container:** The orchestrator spawns a brand-new throwaway container (`detonationbox-sandbox:latest`) on the Vultr VM with:
   - `--network=none` (zero outbound egress)
   - `--read-only` root filesystem + bounded `64m` `/tmp` tmpfs
   - `--memory=256m --memory-swap=256m` (instant cgroup OOM enforcement)
   - `--cpus=0.5 --pids-limit=64`
   - `--cap-drop=ALL --security-opt=no-new-privileges:true` + non-root `uid 1000`
   - Zero real host secrets; 3 fake canary honeypot files planted inside the container to deterministically detect credential theft
   - Hard 15-second wall-clock timeout with guaranteed `docker kill` + `docker rm -f`
4. **Observe, Retry & Verdict:** Real stdout, stderr, exit code, Docker `OOMKilled`, timeout, and canary signals feed back to the agent for optional follow-up forensic passes in a fresh sandbox, then produce a structured `ALLOW` / `QUARANTINE` / `BLOCK` verdict with OWASP / SLSA / CWE tags and downloadable JSON audit report.

## Vultr Infrastructure

- **Compute:** Vultr Cloud Compute (`vc2-2c-4gb`, Ubuntu 24.04) in **Stockholm (`sto`)** running FastAPI + React/Vite + Docker Engine + Caddy (automatic Let's Encrypt HTTPS TLS).
- **LLM Inference:** 100% of LLM calls routed through **Vultr Serverless Inference** (`https://api.vultrinference.com/v1`).

## Quick Start (Docker)

1. Copy `.env.example` to `.env` and set `VULTR_INFERENCE_KEY`:
   ```bash
   cp .env.example .env
   ```
2. Build the hardened sandbox image and start DetonationBox:
   ```bash
   docker build -t detonationbox-sandbox:latest ./sandbox
   docker compose up --build -d
   ```

## Headless API & Live MCP Server (Coding Agents / CI / Local CLI)

Connect any AI coding agent (Claude Code, Cursor, Antigravity) via Streamable HTTP MCP so packages and repos are detonated on Vultr before installing:

```json
{
  "mcpServers": {
    "detonationbox": {
      "url": "https://detonationbox.70-34-212-154.nip.io/mcp"
    }
  }
}
```

Or trigger via REST API:

```bash
# Detonate a public GitHub repository
curl -fsS -X POST https://detonationbox.70-34-212-154.nip.io/api/detonate \
  -H "Content-Type: application/json" \
  -d '{"github_url": "https://github.com/pallets/click", "trigger_source": "ci"}'

# Detonate the built-in hostile supply-chain containment scenario
curl -fsS -X POST https://detonationbox.70-34-212-154.nip.io/api/detonate \
  -H "Content-Type: application/json" \
  -d '{"scenario_id": "hostile-supply-chain", "trigger_source": "ci"}'
```
