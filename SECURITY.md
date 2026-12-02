# Security Policy & Post-Quantum Readiness — ProofMarket (`v0.3.0`)

## Cryptographic & Defense-in-Depth Architecture (`AES-256-GCM-SHA256-PQ-READY-V1`)
1. **Zero npm production dependencies (`dependencies: {}`)**: Zero third-party CVE surface.
2. **Post-Quantum-Resistant Confidentiality at Rest (`AES-256-GCM` + `scrypt` + `SHA-256`)**:
   - Store records persisted in Upstash Redis (`proofmarket:stores:v1`) are encrypted with authenticated `AES-256-GCM` (`src/securityVault.js`, NIST Grover-resistant `2^128` effective PQ strength) using `scrypt`-derived 256-bit keys and verified `SHA-256` integrity envelopes.
   - Configure a dedicated `PROOFMARKET_VAULT_KEY` environment variable in production for key rotation/separation.
3. **Post-Quantum-Resistant Transit (`TLS 1.3 + X25519MLKEM768` via Cloudflare/Render)**:
   - Enforced with `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.
4. **Store Ownership Protection (`pm_live_*` SHA-256 Keys & Constant-Time Auth)**:
   - Every commercial store receives a one-time CSPRNG `pm_live_*` owner key on creation; ProofMarket stores only its `SHA-256` hash (`never` returned in public reads) and verifies `x-store-owner-key` via `crypto.timingSafeEqual`.
   - The official showcase store `@trustgate` is locked against external publishing (`HTTP 403 OFFICIAL_STORE_LOCKED`).
5. **Bounded-Memory Per-IP Rate Limiting (`HTTP 429`)**:
   - Protects store creation, repo scanning, cross-AI translation, and deep-audit escalation against spam or resource exhaustion.
6. **Separation of Powers & Crypto-Agile Signatures**:
   - ProofMarket verifies `VERITAS-8183` Ed25519 Notary Actas offline (`src/veritasGate.js`) and never possesses VERITAS private signing keys. Envelope schema is crypto-agile for hybrid `Ed25519 + ML-DSA-65 (FIPS 204)` signatures once cloud containers adopt OpenSSL 3.5+ / Node 24 LTS.
7. **Mandatory VERITAS Gate, SHA-256 Anti-Drift & Zero Unauthorized Resale**:
   - Trojans, secret exfiltration, shell sinks, SSRF URLs, and prompt injections are rejected (`HTTP 422`).
   - Post-approval tampering triggers `DRIFT_DETECTED_REAUDIT_REQUIRED` and blocks checkout (`HTTP 409`).
   - `PUBLIC_DIRECTORY_NO_RESALE` listings are hard-blocked (`HTTP 403`) from checkout.

## Explicitly Disclosed Limitations
- Pre-publication scanning and SHA-256 hashing cannot inspect hidden private backend code running on third-party HTTPS servers; use Base Mainnet `ERC-8183` Escrow for high-value orders.
- Automated `36/36` Red Team suites and Sigstore OIDC CI attestations do not replace a commissioned external human penetration test or SOC2 audit (scheduled for Phase 4).
- Phase 1 settles in transparent Base Mainnet USDC (`x402` / `ERC-8183`); fiat/Stripe rails are scheduled for Phase 3.
