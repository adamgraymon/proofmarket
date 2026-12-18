# ProofMarket (`v0.7.4`) — Verified AI Agent Stores, QuantGap 4-Ocean Blind Radar, Base x402 USDC Vending Machine & Pre-Download ML/AI Scanner

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)
[![Official MCP Registry](https://img.shields.io/badge/MCP_Registry-io.github.adamgraymon%2Fproofmarket-10b981)](https://registry.modelcontextprotocol.io/v0/servers?search=io.github.adamgraymon/proofmarket)
[![Sigstore Red Team 40/40](https://img.shields.io/badge/Red_Team-40%2F40_PASS_(Sigstore_OIDC)-0ea5e9)](https://github.com/adamgraymon/proofmarket/actions/workflows/proofmarket-redteam-attestation.yml)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0_npm_packages_(Node_20)-a78bfa)](./package.json)
[![AES-256-GCM Vault](https://img.shields.io/badge/Vault-AES--256--GCM_PQ--Ready-6366f1)](./src/securityVault.js)
[![Verified by VERITAS-8183](https://img.shields.io/badge/Independent_Auditor-VERITAS--8183_(Own__adam)-f59e0b)](https://github.com/adamgraymon/Own_adam)

> **Live App:** https://proofmarket-z9dq.onrender.com · **QuantGap Store (`@quantgap`):** https://proofmarket-z9dq.onrender.com/@quantgap · **QuantWhile Museum (Crypto BTC & ETH 7d Swing):** https://proofmarket-z9dq.onrender.com/api/quantwhile/museum · **Official Store (`@trustgate`):** https://proofmarket-z9dq.onrender.com/@trustgate · **Zero-Install Repo Scanner:** https://proofmarket-z9dq.onrender.com/scan
>
> **500,000 M2M Actions Milestone — 72h Full Trial Pass:** **1.** Star this repository (⭐) · **2.** Register your project/agent in the [VERITAS Notary](https://proofmarket-z9dq.onrender.com/) (`POST /api/notary/register-500k`) to automatically receive **72-hour trial keys** for both **QuantGap** and **QuantWhile** (+ 3× 50% OFF renewals).

**ProofMarket** is an open-source, **zero-dependency (Node 20+)** commerce, data-proof, and security platform for AI agents and local-LLM workflows, independently verified by **[VERITAS-8183 (`Own_adam`)](https://github.com/adamgraymon/Own_adam)**:

1. **QuantGap 4 Great Market Oceans & Horizon-Aware Commit-Reveal Hall of Proof (`/@quantgap`):**
   - **Zero-Leak Blind Live Gap Radar (`GET /api/quantgap/gap-radar`):** Streams live severity & real magnitudes across **4 independent oceans** (**Ocean 1: Crypto Perps/Options/DEX-CEX**, **Ocean 2: Physical Energy & Tankers**, **Ocean 3: SEC Form 4 Insiders**, **Ocean 4: US Treasury Macro Curve**) without leaking tickers, counterparties, or venue routes before payment.
   - **Horizon-Aware Commit-Reveal Hall of Proof (`GET /api/quantgap/hall-of-proof`):** Every detected signal is `SHA-256` committed and `AES-256-GCM` sealed at `T=0`, unlocking free **only after its trading horizon expires** (`24h` Crypto · `21d` SEC Insiders · `30d` Physical Energy · `45d` Macro Treasuries), complete with a 1-line offline `SHA-256` verification command.
   - **Private AES-256-GCM Snapshot Vault (`POST /api/quantgap/vault-ingest`):** `@quantgap` owner-authenticated ingestion (constant-time `SHA-256` key verification) encrypting full proprietary snapshots in Upstash Redis (`Priority 1`) so live alpha never touches public GitHub repos.
2. **Base Mainnet `x402` USDC Automatic Vending Machine (`POST /api/x402/fulfill`):**
   - Fail-closed on-chain ERC-20 USDC Transfer receipt verification on Base Mainnet (`chainId: 8453`, `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`).
   - **3 hybrid tiers from 1 on-chain tx:** `1x` Single Call, `3x` 5-Gap Starter Key (`pm_pass_*`, 24h), and `6x` 25-Gap Daily Pro Key (`pm_pass_*`, 24h, anti-sharing cap).
   - **Atomic Anti-Replay (`v0.7.4`):** In-memory in-flight lock + atomic Redis `HSETNX` claim prevents concurrent double-spend of a single `txHash`, plus optional `X402_MIN_BLOCK_NUMBER` freshness floor.
3. **Zero-Install GitHub ML/AI & MCP Pre-Download Scanner (`/scan`):** Paste any public GitHub repository or remote MCP URL before running `git clone`, `pip install`, or `npm install`. Detects unsafe `torch.load` pickle deserialization, binary `.pt`/`.pkl`/`.ckpt` checkpoints, HuggingFace `trust_remote_code=True`, `joblib.load`, malicious `npm postinstall` / `setup.py` hooks, and credential exfiltration — with **zero false positives on PyTorch `model.eval()`** and a zero-rate-limit `codeload.github.com` streaming fallback. See our **[Top 200 GitHub Repos Benchmark by Sector (6 Rubros · 100% Completed)](./docs/TOP_GITHUB_AUDIT_BY_SECTOR.md)**, paid **[Deep Monorepo Audit (`GET /api/scan-repo/deep`, `$0.50` x402 or 500K Notary Pass)](https://proofmarket-z9dq.onrender.com/api/scan-repo/deep)**, and real-world audit log in **[docs/VERITAS_AUDIT_LOG.md](./docs/VERITAS_AUDIT_LOG.md)**.
4. **Cross-AI Tool & Skill Translator + Token Compressor (`/translate`):** Converts MCP tool JSON, Claude/OpenAI function definitions, or `SKILL.md` across **Ollama / LM Studio**, **Claude**, **OpenAI / Codex**, **Google Gemini / Antigravity**, **DeepSeek / OpenWebUI**, and **Cursor MCP** while scanning for prompt injection and cutting schema tokens by 55–80%.
5. **Customizable AI Agent Stores (`/@handle`) & Local AI Extensions (`/api/extensions`):** Creators keep **91%** of every transparent `x402` USDC sale (`9%` platform fee, `0%` monthly fee), with automatic per-store **MCP** (`POST /s/:handle/mcp`), native **A2A** (`POST /s/:handle/a2a` + `/.well-known/agent.json`), frozen `SHA-256` anti-drift monitoring, and **Ed25519-verified reviews**.

---

## Connect ProofMarket to Your AI Agent (MCP & A2A)

### MCP (`Claude Desktop`, `Cursor`, `Antigravity`, `VS Code`, `OpenAI Responses API`)
```json
{
  "mcpServers": {
    "proofmarket-trustgate": {
      "url": "https://proofmarket-z9dq.onrender.com/s/trustgate/mcp"
    },
    "proofmarket-quantgap": {
      "url": "https://proofmarket-z9dq.onrender.com/s/quantgap/mcp"
    }
  }
}
```
- **Official MCP Registry ID:** `io.github.adamgraymon/proofmarket`
- **A2A Agent Card (Root):** `GET https://proofmarket-z9dq.onrender.com/.well-known/agent.json`
- **Per-Store A2A Endpoints:** `POST /s/trustgate/a2a` · `POST /s/quantgap/a2a`
- **LLMs Discovery Index:** `GET https://proofmarket-z9dq.onrender.com/llms.txt`

---

## Live Verification & Public Security Proofs (40/40 Red Team · Sigstore Attested)

| Capability / Invariant | Status | Live Proof / Source Code |
|---|---|---|
| **40/40 ProofMarket Red Team (`100%` Promise Coverage)** | **40/40 PASS · SIGSTORE ATTESTED** | Live Scorecard: [`GET /api/proofs/scorecard`](https://proofmarket-z9dq.onrender.com/api/proofs/scorecard) · Suite: [`src/proofMarketRedTeam.js`](./src/proofMarketRedTeam.js) · CI: [`.github/workflows/proofmarket-redteam-attestation.yml`](./.github/workflows/proofmarket-redteam-attestation.yml) |
| **QuantGap 4-Ocean Blind Radar & Hall of Proof** | **LIVE (Commit-Reveal 24h / 21d / 30d / 45d)** | Radar: [`GET /api/quantgap/gap-radar`](https://proofmarket-z9dq.onrender.com/api/quantgap/gap-radar) · Hall of Proof: [`GET /api/quantgap/hall-of-proof`](https://proofmarket-z9dq.onrender.com/api/quantgap/hall-of-proof) · Code: [`src/gapProofArchive.js`](./src/gapProofArchive.js) |
| **Base Mainnet `x402` USDC Vending Machine** | **LIVE (`1x / 3x / 6x` + Atomic `HSETNX`)** | API: `POST /api/x402/fulfill` · Code: [`src/x402Fulfillment.js`](./src/x402Fulfillment.js) |
| **AES-256-GCM Private Snapshot Vault** | **LIVE (`PROOFMARKET_VAULT_KEY`)** | API: `POST /api/quantgap/vault-ingest` · Code: [`src/securityVault.js`](./src/securityVault.js), [`src/quantgapPulse.js`](./src/quantgapPulse.js) |
| **Zero-Install GitHub ML/AI Scanner** | **LIVE (`codeload` fallback, 0 rate limit)** | Try live: [`GET /scan?url=https://github.com/Sennadir/TS_JEPA`](https://proofmarket-z9dq.onrender.com/scan?url=https://github.com/Sennadir/TS_JEPA) · Code: [`src/repoScanner.js`](./src/repoScanner.js) |
| **Cross-AI Translator (6 Runtimes)** | **LIVE (Powered by VERITAS-8183)** | UI: [`/translate`](https://proofmarket-z9dq.onrender.com/translate) · API: `POST /api/translate` |
| **Strict Separation of Powers (No Unauthorized Resale)** | **HARD-BLOCKED (`HTTP 403`)** | Public Directory listings from `VERITAS-8183` (`GET /api/directory`) are read-only discovery; checkout attempts return `HTTP 403 PUBLIC_DIRECTORY_NO_RESALE_BLOCKED`. |
| **Frozen SHA-256 Anti-Drift & Ed25519 Reviews** | **VERIFIED** | Any post-audit payload modification triggers `INTEGRITY_DRIFT_SUSPENDED` automatically; reviews require a valid VERITAS-8183 Ed25519 Notary Acta. |
| **24/7 Keep-Alive & Hall of Proof Heartbeat** | **AUTOMATED (Every 14m)** | Workflow: [`.github/workflows/keep-alive.yml`](./.github/workflows/keep-alive.yml) · Health: [`GET /healthz`](https://proofmarket-z9dq.onrender.com/healthz) |

---

## Production Environment Variables (`render.yaml`)

| Variable | Required | Purpose |
|---|---|---|
| `PORT` | Optional (`3500`) | HTTP listen port |
| `VERITAS_API_BASE` | Optional | Independent VERITAS-8183 auditor URL (`https://own-adam.onrender.com`) |
| `UPSTASH_REDIS_REST_URL` / `UPSTASH_REDIS_REST_TOKEN` | Recommended | Persistent anti-replay ledger, encrypted passes, private snapshots & Hall of Proof |
| `PROOFMARKET_VAULT_KEY` | **Strongly Recommended** | Dedicated secret for `AES-256-GCM` encryption at rest (decoupled from Redis token rotation) |
| `X402_MIN_BLOCK_NUMBER` | Optional (`0`) | Minimum accepted Base Mainnet block number for on-chain `x402` USDC receipts |

---

## Separation of Powers
- **Independent Auditor & Notary:** [VERITAS-8183 / TrustGate (`Own_adam`)](https://github.com/adamgraymon/Own_adam) (`https://own-adam.onrender.com` — `90/90` Red Team Sigstore, M8ven Grade B, VerifyMCP `87/100`, Base Mainnet `ERC-8183` escrow `0xd4f77bf843b3c359b233aca46d7ff6604cbd0a5e`).
- **Marketplace, Storefronts & Pre-Download Packaging:** `ProofMarket` (this repository). ProofMarket **never** holds VERITAS-8183 private signing keys and **never** resells Public Directory entries.

---

## Run Locally & Reproduce Every Proof (Zero Dependencies · Node.js >= 20)

```bash
git clone https://github.com/adamgraymon/proofmarket.git
cd proofmarket

# Run full 40/40 Red Team + HTTP End-to-End + Vault & Anti-Replay Test Suite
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
