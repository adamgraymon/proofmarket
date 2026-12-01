# ProofMarket (`v0.1.0`) — Verified by VERITAS-8183

AI-First customizable agent stores (`/@handle`) with mandatory **VERITAS-8183** security auditing, frozen `SHA-256` anti-drift monitoring, automatic per-store **MCP** (`/s/:handle/mcp`) and **A2A** (`/s/:handle/a2a`) endpoints, transparent **91% creator / 9% platform** `x402` USDC settlement, and **Ed25519-verified reviews**.

## Separation of Powers
- **Independent Auditor & Notary:** [VERITAS-8183 (`Own_adam`)](https://github.com/adamgraymon/Own_adam) (`https://own-adam.onrender.com`).
- **Marketplace & Packaging:** `ProofMarket` (this repository). ProofMarket **never** holds VERITAS-8183's private signing keys and **never** resells Public Directory listings (hard-blocked by HTTP 403).

## Quick Start (Zero Dependencies · Node.js >= 20)
```bash
npm start
# Storefront : http://localhost:3500/
# Official @trustgate store: http://localhost:3500/@trustgate
# Red Team Scorecard (18/18): http://localhost:3500/api/proofs/scorecard
```

## Verify Every Promise Locally
```bash
npm test
npm run benchmark:proofmarket
```
