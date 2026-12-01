# Security Policy — ProofMarket (`v0.1.0`)

## Core Security Invariants (100% Covered in `test/proofMarket.test.js`)
1. **Zero npm production dependencies (`dependencies: {}`)**: Zero third-party CVE surface.
2. **Separation of powers**: ProofMarket verifies VERITAS-8183 Ed25519 signatures offline (`src/veritasGate.js`) and never possesses VERITAS private signing keys.
3. **Mandatory VERITAS gate**: Trojans, secret exfiltration, shell sinks, SSRF URLs, and prompt injections are rejected (`HTTP 422 REJECTED_BY_VERITAS_GATE`).
4. **Live SHA-256 anti-drift**: Any post-approval product edit breaks its frozen `productSha256`, flips status to `DRIFT_DETECTED_REAUDIT_REQUIRED`, and blocks checkout (`HTTP 409`).
5. **Cryptographic reviews only**: Reviews require a genuine Ed25519-signed VERITAS-8183 Notary Acta; duplicates and forgeries are rejected.
6. **Zero unauthorized resale**: `PUBLIC_DIRECTORY_NO_RESALE` listings are hard-blocked (`HTTP 403`) from checkout.

## Explicitly Disclosed Limitations
- Pre-publication scanning and SHA-256 hashing cannot inspect hidden private backend code running on third-party HTTPS servers; use Base Mainnet `ERC-8183` Escrow for high-value orders.
- Automated Red Team suites and Sigstore OIDC CI attestations do not replace a third-party human penetration test or SOC2 audit (scheduled for Phase 4).
- Phase 1 settles in transparent Base Mainnet USDC (`x402` / `ERC-8183`); fiat/Stripe rails are scheduled for Phase 3.
