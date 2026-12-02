# ProofMarket (`v0.2.1`) — Verified AI Agent Stores, Local AI Extensions, Cross-AI Translator & Pre-Download GitHub ML/AI Scanner

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)
[![Official MCP Registry](https://img.shields.io/badge/MCP_Registry-io.github.adamgraymon%2Fproofmarket-10b981)](https://registry.modelcontextprotocol.io/v0/servers?search=io.github.adamgraymon/proofmarket)
[![Sigstore Red Team 32/32](https://img.shields.io/badge/Red_Team-32%2F32_PASS_(Sigstore_OIDC)-0ea5e9)](https://github.com/adamgraymon/proofmarket/actions/workflows/proofmarket-redteam-attestation.yml)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0_npm_packages_(Node_20)-a78bfa)](./package.json)
[![Verified by VERITAS-8183](https://img.shields.io/badge/Independent_Auditor-VERITAS--8183_(Own__adam)-f59e0b)](https://github.com/adamgraymon/Own_adam)

> **Live App:** https://proofmarket-z9dq.onrender.com · **Zero-Install Repo Scanner:** https://proofmarket-z9dq.onrender.com/scan · **Cross-AI Translator (6 Runtimes):** https://proofmarket-z9dq.onrender.com/translate · **Official Store (`@trustgate`):** https://proofmarket-z9dq.onrender.com/@trustgate

**ProofMarket** is an open-source, zero-dependency platform for the AI agent and local-LLM ecosystem, independently verified by **[VERITAS-8183 (`Own_adam`)](https://github.com/adamgraymon/Own_adam)**:

1. **Zero-Install GitHub ML/AI & MCP Pre-Download Scanner (`/scan`):** Paste any public GitHub repository or remote MCP URL before running `git clone`, `pip install`, or `npm install`. Detects unsafe `torch.load` pickle deserialization, binary `.pt`/`.pkl`/`.ckpt` checkpoints, HuggingFace `trust_remote_code=True`, `joblib.load`, malicious `npm postinstall` / `setup.py` hooks, and credential exfiltration — with **zero false positives on PyTorch `model.eval()`** and a zero-rate-limit `codeload.github.com` streaming fallback.
2. **Cross-AI Tool & Skill Translator + Token Compressor (`/translate`):** Paste any MCP tool JSON, Claude/OpenAI function definition, or `SKILL.md` and convert it cleanly for **Ollama / LM Studio**, **Claude**, **OpenAI / Codex**, **Google Gemini / Antigravity**, **DeepSeek / OpenWebUI**, and **Cursor MCP** while scanning for prompt injection and cutting schema tokens by 55–80%.
3. **Local AI Extensions Catalog (`/api/extensions`):** Curated local extensions for `Ollama`, `LM Studio`, `Claude Desktop`, `Cursor`, `OpenWebUI`, `Antigravity`, and `VS Code` with objective **VERITAS Local Safety Grades (`A+` / `A` / `B` / `F`)**, explicit Permissions Manifests (`filesystemAccess`, `networkAccess`, `shellExec`), and frozen `SHA-256` hashes.
4. **Customizable AI Agent Stores (`/@handle`):** Creators open a verified store keeping **91%** of every transparent `x402` USDC sale (`9%` platform fee, `0%` fixed monthly fees), with automatic per-store **MCP** (`POST /s/:handle/mcp`), native **A2A** (`POST /s/:handle/a2a` + `/.well-known/agent.json`), frozen `SHA-256` anti-drift monitoring, and **Ed25519-verified reviews**.

---

## Connect ProofMarket to Your AI Agent (MCP & A2A)

### MCP (`Claude Desktop`, `Cursor`, `Antigravity`, `VS Code`, `OpenAI Responses API`)
```json
{
  "mcpServers": {
    "proofmarket": {
      "url": "https://proofmarket-z9dq.onrender.com/s/trustgate/mcp"
    }
  }
}
```
- **Official MCP Registry ID:** `io.github.adamgraymon/proofmarket`
- **A2A Agent Card (Root):** `GET https://proofmarket-z9dq.onrender.com/.well-known/agent.json`
- **Per-Store A2A Endpoint:** `POST https://proofmarket-z9dq.onrender.com/s/trustgate/a2a`
- **LLMs Discovery Index:** `GET https://proofmarket-z9dq.onrender.com/llms.txt`

---

## Live Verification & Public Security Proofs (32/32 Red Team · Sigstore Attested)

| Capability / Invariant | Status | Live Proof / Source Code |
|---|---|---|
| **Zero-Install GitHub ML/AI Scanner** | **LIVE (`codeload` fallback, 0 rate limit)** | Try live: [`GET /scan?url=https://github.com/Sennadir/TS_JEPA`](https://proofmarket-z9dq.onrender.com/scan?url=https://github.com/Sennadir/TS_JEPA) · Code: [`src/repoScanner.js`](./src/repoScanner.js) |
| **Local Quarantine / Delete CLI** | **IMPLEMENTED** | Isolate or delete risky `.pt`/`.pkl`/`.exe`/`.bin` binaries locally: [`scripts/veritasQuarantine.js`](./scripts/veritasQuarantine.js) |
| **Cross-AI Translator (6 Runtimes)** | **LIVE (Powered by VERITAS-8183)** | UI: [`/translate`](https://proofmarket-z9dq.onrender.com/translate) · API: `POST /api/translate` |
| **32/32 ProofMarket Red Team (`100%` Promise Coverage)** | **32/32 PASS · SIGSTORE ATTESTED** | Live Scorecard: [`GET /api/proofs/scorecard`](https://proofmarket-z9dq.onrender.com/api/proofs/scorecard) · Suite: [`src/proofMarketRedTeam.js`](./src/proofMarketRedTeam.js) · CI: [`.github/workflows/proofmarket-redteam-attestation.yml`](./.github/workflows/proofmarket-redteam-attestation.yml) |
| **Strict Separation of Powers (No Unauthorized Resale)** | **HARD-BLOCKED (`HTTP 403`)** | Public Directory listings from `VERITAS-8183` (`GET /api/directory`) are read-only discovery; checkout attempts return `HTTP 403 PUBLIC_DIRECTORY_NO_RESALE_BLOCKED`. |
| **Frozen SHA-256 Anti-Drift & Ed25519 Reviews** | **VERIFIED** | Any post-audit payload modification triggers `INTEGRITY_DRIFT_SUSPENDED` automatically; reviews require a valid VERITAS-8183 Ed25519 Notary Acta. |
| **Live Public Telemetry** | **LIVE (`0` PII stored)** | [`GET /api/metrics`](https://proofmarket-z9dq.onrender.com/api/metrics) |

---

## Separation of Powers
- **Independent Auditor & Notary:** [VERITAS-8183 / TrustGate (`Own_adam`)](https://github.com/adamgraymon/Own_adam) (`https://own-adam.onrender.com` — `90/90` Red Team Sigstore, M8ven Grade B, VerifyMCP `87/100`, Base Mainnet `ERC-8183` escrow `0xd4f77bf843b3c359b233aca46d7ff6604cbd0a5e`).
- **Marketplace, Storefronts & Pre-Download Packaging:** `ProofMarket` (this repository). ProofMarket **never** holds VERITAS-8183 private signing keys and **never** resells Public Directory entries.

---

## Run Locally & Reproduce Every Proof (Zero Dependencies · Node.js >= 20)

```bash
git clone https://github.com/adamgraymon/proofmarket.git
cd proofmarket

# Run full 32/32 Red Team + HTTP End-to-End Test Suite
node --test test/proofMarket.test.js

# Generate reproducible SHA-256 Red Team Scorecard
node scripts/runProofMarketRedTeam.js proofmarket-scorecard.json

# Quarantine risky binaries in any downloaded local repo
node scripts/veritasQuarantine.js ./some-untrusted-repo --mode=quarantine

# Start local server (http://localhost:3500)
node src/server.js
```

## Security & Disclosure
See [`SECURITY.md`](./SECURITY.md) for threat model, zero-execution scanner guarantees, and explicit non-claimed limitations.
