import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { GapProofArchive, computeGapCommitmentSha256 } from "../src/gapProofArchive.js";
import { computeHyperliquidWhalesSnapshot, parseStrictLiquidationPx } from "../src/hyperliquidWhales.js";
import { buildMultiClassBlindGapRadar } from "../src/multiClassGapRadar.js";
import { runProofMarketRedTeamBenchmark } from "../src/proofMarketRedTeam.js";
import { buildBlindGapRadar, loadQuantGapCanonicalSnapshot } from "../src/quantgapPulse.js";
import { decryptVaultPayload, encryptVaultPayload, hashStoreOwnerKey } from "../src/securityVault.js";
import { createProofMarketServer } from "../src/server.js";
import {
  ERC8183_ESCROW_CONTRACT_BASE,
  ERC8183_JOB_FUNDED_TOPIC,
  buildErc8183EscrowOrderPlan,
  calculateErc8183EscrowFeeMicro,
  decodeErc8021DataSuffix,
  encodeErc20ApproveCalldata,
  encodeErc8021DataSuffix,
  encodeErc8183OpenAndFundJobCalldata,
  getConfiguredBaseBuilderCodes,
} from "../src/baseOnchainBuilders.js";
import {
  BASE_MAINNET_USDC_ADDRESS,
  BASE_MAINNET_USDC_CHECKSUM,
  ERC20_TRANSFER_TOPIC,
  X402FulfillmentLedger,
  buildStandardX402Challenge,
  computeHyperliquidSmartFlowOi,
  computePermissionlessOnChainPerpGaps,
  encodeErc20TransferCalldata,
  extractTxHashFromXPaymentHeader,
  generateCdpBearerJwt,
  parseX402Eip3009PaymentHeader,
  verifyAndSettleWithX402Facilitator,
  verifyBaseMainnetErc8183JobFunded,
  verifyBaseMainnetUsdcPayment,
} from "../src/x402Fulfillment.js";

test("ProofMarket Red Team 40/40: proves 100% functional promise coverage, AES-256-GCM vault, x402 Base USDC & canonical SHA-256", async () => {
  const scorecard = await runProofMarketRedTeamBenchmark();
  assert.equal(scorecard.summary.totalScenarios, 40);
  const failed = scorecard.scenarios.filter((s) => !s.passed);
  assert.deepEqual(failed, [], `Failed scenarios: ${failed.map((f) => `${f.id}(${f.detail})`).join(", ")}`);
  assert.equal(scorecard.ok, true);
  assert.equal(scorecard.summary.functionalPromiseCoverage.coveragePct, 100);
  assert.equal(scorecard.privacyGuarantee.holdsVeritasPrivateKey, false);

  const { ok, executedAt, durationMs, scorecardSha256, ...canonical } = scorecard;
  const recomputed = crypto.createHash("sha256").update(JSON.stringify(canonical), "utf8").digest("hex");
  assert.equal(scorecardSha256, recomputed);
});

test("ProofMarket HTTP server end-to-end: storefront, /@trustgate, per-store MCP/A2A, and 403 no-resale guard", async (t) => {
  const { server } = await createProofMarketServer({
    port: 0,
    dataFilePath: null,
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  // 1. Health & Storefront HTML
  const health = await fetch(`${base}/healthz`).then((r) => r.json());
  assert.equal(health.ok, true);
  assert.equal(health.verifiedBy, "VERITAS-8183");

  const homeHtml = await fetch(`${base}/`).then((r) => r.text());
  assert.ok(homeHtml.includes("ProofMarket"));

  // 2. Official @trustgate store & per-store MCP + A2A channels
  const storeResp = await fetch(`${base}/api/stores/trustgate`).then((r) => r.json());
  assert.equal(storeResp.ok, true);
  assert.equal(storeResp.store.handle, "trustgate");
  assert.equal(storeResp.store.integritySummary.allProductsIntact, true);

  const mcpList = await fetch(`${base}/s/trustgate/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  }).then((r) => r.json());
  assert.equal(mcpList.result.tools.length, 6);

  // Local AI Extensions endpoint + runtime filter + safety grading
  const exts = await fetch(`${base}/api/extensions?runtime=ollama`).then((r) => r.json());
  assert.equal(exts.ok, true);
  assert.equal(exts.count, 2);
  assert.equal(exts.extensions[0].localSafetyGrade.grade, "A+");

  const a2aSend = await fetch(`${base}/s/trustgate/a2a`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "message/send",
      params: { message: { role: "user", parts: [{ kind: "data", data: { productId: "veritas-full-mcp-dossier" } }] } },
    }),
  }).then((r) => r.json());
  assert.equal(a2aSend.result.status.state, "input-required");
  assert.equal(a2aSend.result.artifacts[0].parts[0].data.pricingBreakdown.creatorSharePct, 91);

  // 3. Hard-coded 403 block on PUBLIC_DIRECTORY_NO_RESALE checkout
  const blocked = await fetch(`${base}/api/checkout/quote`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ handle: "external-node", productId: "x", listingType: "PUBLIC_DIRECTORY_NO_RESALE" }),
  });
  assert.equal(blocked.status, 403);
  const blockedJson = await blocked.json();
  assert.equal(blockedJson.error, "PUBLIC_DIRECTORY_NO_RESALE_BLOCKED");

  // 4. Live Red Team scorecard endpoint + discovery endpoints (agent.json, sitemap, robots, llms.txt, GET /scan)
  const scResp = await fetch(`${base}/api/proofs/scorecard`);
  assert.ok(scResp.headers.get("strict-transport-security")?.includes("max-age="));
  assert.equal(scResp.headers.get("x-content-type-options"), "nosniff");
  assert.equal(scResp.headers.get("x-frame-options"), "DENY");
  assert.equal(scResp.headers.get("x-proofmarket-crypto"), "AES-256-GCM-SHA256-PQ-READY-V1");
  const sc = await scResp.json();
  assert.equal(sc.ok, true);
  assert.equal(sc.summary.passedCount, 40);

  // 4c. x402 fulfill without payment returns HTTP 402 with 2 clean tiers (1x Single + 6x 24h Pass capped at 25 calls)
  const x402QuoteResp = await fetch(`${base}/api/x402/fulfill`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ handle: "trustgate", productId: "veritas-full-mcp-dossier" }),
  });
  assert.equal(x402QuoteResp.status, 402);
  assert.ok(x402QuoteResp.headers.get("x-payment-required"), "HTTP 402 must emit standard X-PAYMENT-REQUIRED header");
  const x402Quote = await x402QuoteResp.json();
  assert.equal(x402Quote.x402Version, 1);
  assert.equal(x402Quote.accepts.length, 3);
  assert.equal(x402Quote.accepts[0].network, "base");
  assert.equal(x402Quote.accepts[0].asset, BASE_MAINNET_USDC_CHECKSUM);
  assert.equal(x402Quote.accepts[0].maxAmountRequired, "250000");
  assert.equal(x402Quote.hybridPaymentTiers.singleCall.priceUsdc, 0.25);
  assert.equal(x402Quote.hybridPaymentTiers.pack5Gaps.priceUsdc, 0.75);
  assert.equal(x402Quote.hybridPaymentTiers.pack5Gaps.callsIncluded, 5);
  assert.equal(x402Quote.hybridPaymentTiers.pass24h.priceUsdc, 1.5);
  assert.equal(x402Quote.hybridPaymentTiers.pass24h.callsIncluded, 25);

  // 4b. Official @trustgate store rejects unauthorized external product publishing (HTTP 403)
  const lockedAttempt = await fetch(`${base}/api/stores/trustgate/products`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ title: "Unauthorized", description: "Should be blocked", priceUsdc: 1 }),
  });
  assert.equal(lockedAttempt.status, 403);
  const lockedJson = await lockedAttempt.json();
  assert.equal(lockedJson.error, "OFFICIAL_STORE_LOCKED");

  const agentCard = await fetch(`${base}/.well-known/agent.json`).then((r) => r.json());
  assert.equal(agentCard.name, "ProofMarket");
  assert.equal(agentCard.protocolVersion, "0.3.0");
  assert.equal(agentCard.skills.length, 5);

  const sitemap = await fetch(`${base}/sitemap.xml`).then((r) => r.text());
  assert.ok(sitemap.includes("<lastmod>") && sitemap.includes("/@trustgate") && sitemap.includes("/translate"));

  const robots = await fetch(`${base}/robots.txt`).then((r) => r.text());
  assert.ok(robots.includes("OAI-SearchBot") && robots.includes("Sitemap:"));

  const scanUsage = await fetch(`${base}/scan`).then((r) => r.json());
  assert.equal(scanUsage.ok, true);
  assert.ok(scanUsage.example.includes("TS_JEPA"));

  // 5. Cross-AI Translator UI & API + Deep VERITAS Audit Escalation
  const translatePage = await fetch(`${base}/translate`).then((r) => r.text());
  assert.ok(translatePage.includes("Cross-AI Translator"));

  const trResp = await fetch(`${base}/api/translate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      input: JSON.stringify({
        name: "local_checker",
        description: "Checks local AI packages safely.",
        inputSchema: { type: "object", properties: { path: { type: "string" } }, required: ["path"] },
      }),
    }),
  }).then((r) => r.json());
  assert.equal(trResp.ok, true);
  assert.ok(trResp.migratedFormats?.claudeAnthropic);
  assert.ok(trResp.localRuntimeSnippets?.ollamaAndLmStudio);

  const deepResp = await fetch(`${base}/api/deep-audit`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ targetUrl: "https://github.com/Sennadir/TS_JEPA" }),
  }).then((r) => r.json());
  assert.equal(deepResp.ok, true);
  assert.equal(deepResp.x402PaidDeepDossier.escrowContract, "0xd4f77bf843b3c359b233aca46d7ff6604cbd0a5e");

  // 6. Persistent Redis/Memory telemetry metrics endpoint (/api/metrics) + x402 Bazaar + Sample v2.0 Preview
  const bazaar = await fetch(`${base}/.well-known/x402-bazaar.json`).then((r) => r.json());
  assert.equal(bazaar.x402Version, 1);
  assert.equal(bazaar.asset, BASE_MAINNET_USDC_CHECKSUM);
  assert.ok(Array.isArray(bazaar.resources) && bazaar.resources.length >= 2);

  const sampleUnlocked = await fetch(`${base}/api/quantgap/sample-unlocked`).then((r) => r.json());
  assert.equal(sampleUnlocked.ok, true);
  assert.equal(sampleUnlocked.mode, "HISTORICAL_EXPIRED_SAMPLE_PREVIEW");
  assert.ok(sampleUnlocked.sampleDeliverable?.telemetry?.proprietary_alpha_composite?.composite_score_0_100 > 0);

  const metricsResp = await fetch(`${base}/api/metrics`).then((r) => r.json());
  assert.equal(metricsResp.ok, true);
  assert.ok(metricsResp.counters.translatorViews >= 1);
  assert.ok(metricsResp.counters.crossAiTranslations >= 1);
  assert.ok(metricsResp.counters.deepAuditRequests >= 1);
  assert.ok(metricsResp.conversionFunnel?.x402PaywallHitsRest >= 1);
  assert.ok(metricsResp.conversionFunnel?.sampleUnlockedViews >= 1);
});

test("QuantGap Blind Live Gap Radar: detects real gaps with unique liveGapId and zero identity/ticker leak before payment", () => {
  const sampleDoc = {
    integrity: { sha256: "abc123" },
    telemetry: {
      generated_at_utc: "2026-12-02T22:00:00Z",
      verified_statistical_arbitrage_gaps: {
        brent_vs_wti_spread: {
          as_of_date: "2026-11-24",
          zscore_60d: -2.14,
          reproducible_eia_15y_backtest: { win_rate_pct: 82.3 },
        },
      },
      sec_edgar_form4_pulse_14d: [
        { ticker: "NVDA", form4_count_14d: 4, open_market_buys_usd_14d: 450000, insider: "Secret Exec" },
      ],
    },
  };
  const sampleOverlay = {
    realtimeFetchedAtUtc: "2026-12-02T22:15:30Z",
    venuesQueried: ["hyperliquid", "dydx_v4", "kraken_futures"],
    hyperliquidPerp: {
      BTC: { markPrice: 59356, annualizedAprPct: 10.95 },
      ADA: { markPrice: 0.14582, annualizedAprPct: -18.1 },
    },
    dydxPerp: {
      BTC: { markPrice: 59307, annualizedAprPct: 28.72 },
      ADA: { markPrice: 0.1458, annualizedAprPct: 0.0 },
    },
    krakenFuturesPerp: {
      BTC: { markPrice: 59292, annualizedAprPct: 4.01 },
    },
  };
  const radar = buildBlindGapRadar(sampleDoc, sampleOverlay);
  assert.equal(radar.ok, true);
  assert.equal(radar.gapDetected, true);
  assert.ok(radar.liveGapId.startsWith("GAP-"));
  assert.equal(radar.activeGapsCount, 3);
  assert.equal(radar.highestSeverity, "HIGH");
  assert.equal(radar.unlockNow.singleCall.priceUsdc, 0.05);
  assert.equal(radar.unlockNow.pack5Gaps.priceUsdc, 0.15);
  assert.equal(radar.unlockNow.pack5Gaps.callsIncluded, 5);
  assert.equal(radar.unlockNow.pass24h.priceUsdc, 0.3);
  assert.equal(radar.unlockNow.pass24h.callsIncluded, 25);

  const serialized = JSON.stringify(radar);
  assert.ok(!/\bNVDA\b/.test(serialized), "Blind radar must not leak SEC ticker before payment");
  assert.ok(!serialized.includes("Secret Exec"), "Blind radar must not leak insider name before payment");
  assert.ok(!/\b(BTC|ADA)\b/.test(serialized), "Blind radar must not leak crypto tickers before payment");
  assert.ok(!serialized.includes("59356") && !serialized.includes("59292"), "Blind radar must not leak exact mark prices before payment");
  assert.ok(!serialized.includes("HYPERLIQUID") && !serialized.includes("DYDX"), "Blind radar must not leak venue direction before payment");
  assert.ok(!serialized.includes("brent_vs_wti"), "Blind radar must not leak energy spread name before payment");
});

test("QuantGap 4-Class Blind Gap Radar (Classes A, B, C, D): classifies independently, supports filterClass, and leaks zero identities", () => {
  const inputs = {
    quantgapDoc: {
      integrity: { sha256: "deadbeef" },
      telemetry: {
        generated_at_utc: "2026-12-02T22:00:00Z",
        verified_statistical_arbitrage_gaps: {
          brent_vs_wti_spread: { zscore_60d: -1.88, reproducible_eia_15y_backtest: { win_rate_pct: 82.3 } },
        },
        sec_edgar_form4_pulse_14d: [{ ticker: "XOM", form4_count_14d: 5, open_market_buys_usd_14d: 350000 }],
      },
    },
    classAOverlay: {
      realtimeFetchedAtUtc: "2026-12-02T22:35:00Z",
      venuesQueried: ["hyperliquid", "dydx_v4", "kraken_futures"],
      hyperliquidPerp: { SOL: { markPrice: 71.7, annualizedAprPct: 12.0 } },
      dydxPerp: { SOL: { markPrice: 71.6, annualizedAprPct: 2.0 } },
    },
    classBData: {
      fetchedAtUtc: "2026-12-02T22:35:00Z",
      dvol: {
        BTC: { currentIvPct: 48.2, change24hIvPts: 1.5 },
        ETH: { currentIvPct: 60.4, change24hIvPts: -2.1 },
      },
      futuresTermStructure: [
        { asset: "BTC", instrument: "BTC-26MAR27", annualizedBasisAprPct: 9.4 },
      ],
    },
    classCData: {
      fetchedAtUtc: "2026-12-02T22:35:00Z",
      assetsComparedCount: 6,
      spreads: [{ asset: "AAVE", dexOnChainPrice: 142.5, cexSpotVenue: "KRAKEN_SPOT", cexSpotPrice: 142.1, absSpreadBps: 28.1 }],
    },
    classDTreasury: {
      recordDate: "2026-10-31",
      yieldCurveSpreadBps: -61.5,
      tipsBreakevenProxyPct: 2.172,
    },
  };

  const all = buildMultiClassBlindGapRadar(inputs);
  assert.equal(all.ok, true);
  assert.equal(all.activeGapsCount, 4);
  assert.deepEqual(
    all.blindSignals.map((s) => s.ocean),
    ["OCEAN_CRYPTO", "OCEAN_ENERGY", "OCEAN_INSIDERS", "OCEAN_MACRO"]
  );
  const jsonAll = JSON.stringify(all);
  assert.ok(!/\b(SOL|AAVE|XOM)\b/.test(jsonAll), "Must not leak any asset ticker across all 4 Great Oceans");
  assert.ok(!jsonAll.includes("BTC-26MAR27"), "Must not leak Deribit contract name before payment");
  assert.ok(!jsonAll.includes("KRAKEN_SPOT"), "Must not leak CEX/DEX venue route before payment");

  const onlyEnergy = buildMultiClassBlindGapRadar({ ...inputs, filterOcean: "OCEAN_ENERGY" });
  assert.equal(onlyEnergy.activeGapsCount, 1);
  assert.equal(onlyEnergy.blindSignals[0].ocean, "OCEAN_ENERGY");
  assert.equal(onlyEnergy.blindSignals[0].unlockProductId, "quantgap-ocean-energy");
});

test("QuantGap Horizon-Aware Commit-Reveal Hall of Proof: each Ocean reveals ONLY after its own horizon expires (1d / 21d / 30d / 45d)", async () => {
  const archive = new GapProofArchive({ ephemeralMemoryOnly: true, cooldownMs: 0 });
  const t0 = Date.parse("2026-12-02T22:00:00Z");
  const DAY = 24 * 3600 * 1000;

  const commitRes = await archive.commitLiveGapSnapshot({
    nowMs: t0,
    radar: {
      gapDetected: true,
      liveGapId: "GAP-202612022200-horizon01",
      highestSeverity: "HIGH",
      activeGapsCount: 4,
      blindSignals: [
        { ocean: "OCEAN_CRYPTO", oceanLabel: "Ocean 1", severity: "HIGH", realMagnitudePreview: "31.2% APR perp gap" },
        { ocean: "OCEAN_ENERGY", oceanLabel: "Ocean 2", severity: "HIGH", realMagnitudePreview: "32.1% hub utilization" },
        { ocean: "OCEAN_INSIDERS", oceanLabel: "Ocean 3", severity: "HIGH", realMagnitudePreview: "14 Form 4 filings" },
        { ocean: "OCEAN_MACRO", oceanLabel: "Ocean 4", severity: "HIGH", realMagnitudePreview: "-61.5 bps curve" },
      ],
    },
    unlockedOceans: {
      OCEAN_CRYPTO: {
        perpFundingAndBasisGaps: [
          { asset: "SOL", fundingAprDivergencePct: 31.2, fundingCarryDirection: "SHORT_SOL_HYPERLIQUID / LONG_SOL_DYDX_V4", markSpreadBps: 7.4, highestMarkPrice: 71.8, lowestMarkPrice: 71.75 },
        ],
      },
      OCEAN_ENERGY: { physicalEnergyAndTankers: { cushing_ok_stocks_mmbbl: 24.5, cushing_utilization_pct: 32.1 } },
      OCEAN_INSIDERS: { secEdgarForm4Pulse14d: [{ ticker: "LMT", form4_count_14d: 3, open_market_buys_usd_14d: 250000, signal: "BULLISH" }] },
      OCEAN_MACRO: { usTreasuryYieldCurve: { recordDate: "2026-10-31", yieldCurveSpreadBps: -61.5, tipsBreakevenProxyPct: 2.172 } },
    },
  });
  assert.equal(commitRes.archived, true);
  assert.equal(Object.keys(commitRes.committedOceans).length, 4);

  // T + 1h: ALL 4 oceans strictly sealed, zero leaks
  const at1h = await archive.getPublicHallOfProof({ nowMs: t0 + 3600 * 1000 });
  assert.equal(at1h.stats.revealedFreeCount, 0);
  assert.equal(at1h.stats.sealedLiveProtectedCount, 4);
  assert.ok(!/\b(SOL|LMT)\b/.test(JSON.stringify(at1h)));

  // T + 25h: ONLY Ocean 1 Crypto revealed; Insiders (21d), Energy (30d) & Macro (45d) stay strictly SEALED
  const at25h = await archive.getPublicHallOfProof({ nowMs: t0 + 25 * 3600 * 1000 });
  assert.equal(at25h.stats.revealedFreeCount, 1);
  assert.equal(at25h.stats.sealedLiveProtectedCount, 3);
  assert.equal(at25h.revealedGaps[0].ocean, "OCEAN_CRYPTO");
  assert.equal(at25h.revealedGaps[0].revealedPayload.topPerpGap.asset, "SOL");
  assert.equal(computeGapCommitmentSha256(at25h.revealedGaps[0].revealedPayload), at25h.revealedGaps[0].commitmentSha256);
  assert.ok(!/\bLMT\b/.test(JSON.stringify(at25h)), "Insiders (21d) must remain sealed at 25h");
  assert.ok(!JSON.stringify(at25h).includes("24.5"), "Energy barrels (30d) must remain sealed at 25h");

  // T + 31d: Crypto (1d), Insiders (21d) & Energy (30d) revealed; Macro (45d) STILL sealed
  const at31d = await archive.getPublicHallOfProof({ nowMs: t0 + 31 * DAY });
  assert.equal(at31d.stats.revealedFreeCount, 3);
  assert.equal(at31d.stats.sealedLiveProtectedCount, 1);
  assert.equal(at31d.sealedInVault[0].ocean, "OCEAN_MACRO");

  // T + 46d: ALL 4 expired horizons revealed and bit-for-bit SHA-256 verifiable
  const at46d = await archive.getPublicHallOfProof({ nowMs: t0 + 46 * DAY });
  assert.equal(at46d.stats.revealedFreeCount, 4);
  assert.equal(at46d.stats.sealedLiveProtectedCount, 0);
  for (const g of at46d.revealedGaps) {
    assert.equal(computeGapCommitmentSha256(g.revealedPayload), g.commitmentSha256);
    assert.ok(g.offlineVerifyCommand?.includes(g.commitmentSha256));
  }
});

test("QuantGap Private Vault Ingest (/api/quantgap/vault-ingest): enforces 401/403 owner auth and serves Priority-1 private snapshot", async (t) => {
  const { server, engine } = await createProofMarketServer({
    port: 0,
    dataFilePath: null,
    ephemeralMemoryOnly: true,
  });
  const testOwnerKey = "pm_live_test_quantgap_owner_v074";
  const quantgapStore = engine.stores.get("quantgap") || { handle: "quantgap", products: [] };
  quantgapStore.ownerKeyHash = hashStoreOwnerKey(testOwnerKey);
  engine.stores.set("quantgap", quantgapStore);

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  // /healthz reports v0.9.0 hardening, ERC-8021 Base Builder Codes & ERC-8183 Escrow telemetry
  const health = await fetch(`${base}/healthz`).then((r) => r.json());
  assert.equal(health.version, "0.9.0");
  assert.equal(health.baseBuilderAttribution?.standard, "ERC-8021");
  assert.equal(health.erc8183EscrowSupport?.contract, ERC8183_ESCROW_CONTRACT_BASE);
  assert.equal(health.x402AntiReplay, "INFLIGHT_LOCK_PLUS_REDIS_HSETNX");
  assert.equal(typeof health.vaultKeyStatus?.dedicatedKeyConfigured, "boolean");

  const samplePrivateDoc = {
    telemetry: {
      generated_at_utc: "2026-12-02T23:55:00Z",
      physical_energy_and_tankers: { cushing_ok_stocks_mmbbl: 24.8, cushing_utilization_pct: 32.5 },
      verified_statistical_arbitrage_gaps: {
        brent_vs_wti_spread: {
          as_of_date: "2026-12-02",
          spread_usd: 3.12,
          zscore_60d: -2.05,
          reproducible_eia_15y_backtest: { win_rate_pct: 82.3 },
        },
      },
      sec_edgar_form4_pulse_14d: [{ ticker: "LMT", form4_count_14d: 3, open_market_buys_usd_14d: 310000 }],
    },
  };

  // 1. Missing owner key -> 401
  const noAuth = await fetch(`${base}/api/quantgap/vault-ingest`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(samplePrivateDoc),
  });
  assert.equal(noAuth.status, 401);
  assert.equal((await noAuth.json()).error, "STORE_OWNER_KEY_REQUIRED");

  // 2. Wrong owner key -> 403
  const wrongAuth = await fetch(`${base}/api/quantgap/vault-ingest`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-store-owner-key": "pm_live_wrong_key" },
    body: JSON.stringify(samplePrivateDoc),
  });
  assert.equal(wrongAuth.status, 403);
  assert.equal((await wrongAuth.json()).error, "INVALID_STORE_OWNER_KEY");

  // 3. Valid @quantgap owner key -> 200 vaulted + Priority-1 private read without hitting public fallback
  const okResp = await fetch(`${base}/api/quantgap/vault-ingest`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-store-owner-key": testOwnerKey },
    body: JSON.stringify(samplePrivateDoc),
  });
  assert.equal(okResp.status, 200);
  const okJson = await okResp.json();
  assert.equal(okJson.ok, true);
  assert.equal(okJson.vaulted, true);
  assert.equal(okJson.encryptedAtRest, true);
  assert.match(okJson.canonicalSha256, /^[0-9a-f]{64}$/);

  const loaded = await loadQuantGapCanonicalSnapshot({
    fetchImpl: async () => {
      throw new Error("Should not hit public GitHub fallback when private vault cache is populated");
    },
  });
  assert.equal(loaded.source, "private-vault");
  assert.equal(loaded.doc.integrity.sha256, okJson.canonicalSha256);
});

test("x402 Atomic Anti-Replay & Block-Age Floor: rejects old blocks and prevents concurrent txHash double-spend", async (t) => {
  const txHash = "0x" + "ab".repeat(32);
  let recipient = "0x3ea6d796340a170e921b9d72b114d603364ef582";
  const payerTopic = "0x000000000000000000000000" + "11".repeat(20);
  const makeReceipt = (toAddr) => ({
    status: "0x1",
    blockNumber: "0x100", // block 256
    logs: [
      {
        address: BASE_MAINNET_USDC_ADDRESS,
        topics: [ERC20_TRANSFER_TOPIC, payerTopic, "0x000000000000000000000000" + toAddr.toLowerCase().slice(2)],
        data: "0x16e360", // 1.50 USDC = 1_500_000 micro-units (6x of 0.25 USDC -> PASS_24H)
      },
    ],
  });

  const mockRpcFetch = async () => {
    await new Promise((r) => setTimeout(r, 40));
    return {
      ok: true,
      status: 200,
      json: async () => ({ jsonrpc: "2.0", id: 1, result: makeReceipt(recipient) }),
    };
  };

  // 1. Block-age floor check
  const tooOld = await verifyBaseMainnetUsdcPayment({
    txHash,
    expectedRecipient: recipient,
    unitPriceUsdc: 0.25,
    minBlockNumber: 500,
    fetchImpl: mockRpcFetch,
  });
  assert.equal(tooOld.ok, false);
  assert.equal(tooOld.error, "TX_BLOCK_TOO_OLD");

  const freshEnough = await verifyBaseMainnetUsdcPayment({
    txHash,
    expectedRecipient: recipient,
    unitPriceUsdc: 0.25,
    minBlockNumber: 200,
    fetchImpl: mockRpcFetch,
  });
  assert.equal(freshEnough.ok, true);
  assert.equal(freshEnough.blockNumberDecimal, 256);
  assert.equal(freshEnough.grantedTier, "PASS_24H");

  // 2. Concurrent double-spend race against POST /api/x402/fulfill with identical txHash
  const { server, engine } = await createProofMarketServer({
    port: 0,
    dataFilePath: null,
    ephemeralMemoryOnly: true,
    fetchImpl: mockRpcFetch,
  });
  recipient = engine.getStore("trustgate").payoutWalletUsdc;
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  const payload = JSON.stringify({
    handle: "trustgate",
    productId: "veritas-full-mcp-dossier",
    paymentTxHash: txHash,
  });
  const [r1, r2] = await Promise.all([
    fetch(`${base}/api/x402/fulfill`, { method: "POST", headers: { "Content-Type": "application/json" }, body: payload }),
    fetch(`${base}/api/x402/fulfill`, { method: "POST", headers: { "Content-Type": "application/json" }, body: payload }),
  ]);
  const [j1, j2] = await Promise.all([r1.json(), r2.json()]);
  const statuses = [r1.status, r2.status].sort((a, b) => a - b);
  assert.deepEqual(statuses, [200, 409], `Expected strictly one 200 and one 409, got ${statuses.join(",")}`);
  const winner = r1.status === 200 ? j1 : j2;
  const loser = r1.status === 409 ? j1 : j2;
  assert.equal(winner.ok, true);
  assert.ok(winner.issuedAccessPass?.accessPassKey?.startsWith("pm_pass_"));
  assert.equal(loser.ok, false);
  assert.equal(loser.error, "TX_ALREADY_CONSUMED");
});

test("AES-256-GCM zero-downtime key rotation: decrypts legacy UPSTASH_REDIS_REST_TOKEN envelopes after setting dedicated PROOFMARKET_VAULT_KEY", () => {
  const prevVaultKey = process.env.PROOFMARKET_VAULT_KEY;
  const prevRedisToken = process.env.UPSTASH_REDIS_REST_TOKEN;
  try {
    // 1. Simulate legacy production record encrypted before dedicated PROOFMARKET_VAULT_KEY existed
    delete process.env.PROOFMARKET_VAULT_KEY;
    process.env.UPSTASH_REDIS_REST_TOKEN = "legacy-upstash-token-secret-1234567890";
    const legacyEnvelope = encryptVaultPayload({ store: "quantgap", intact: true });

    // 2. Operator adds dedicated PROOFMARKET_VAULT_KEY in Render: decrypt must still succeed cleanly
    process.env.PROOFMARKET_VAULT_KEY = "new-dedicated-pq-vault-key-9876543210";
    const recovered = decryptVaultPayload(legacyEnvelope);
    assert.deepEqual(recovered, { store: "quantgap", intact: true });

    // 3. New writes use the dedicated PROOFMARKET_VAULT_KEY and explicit wrong secret still fails closed
    const newEnvelope = encryptVaultPayload({ store: "quantgap", rotated: true });
    assert.deepEqual(decryptVaultPayload(newEnvelope), { store: "quantgap", rotated: true });
    assert.throws(() => decryptVaultPayload(newEnvelope, { secret: "wrong-key" }));
  } finally {
    if (prevVaultKey === undefined) delete process.env.PROOFMARKET_VAULT_KEY;
    else process.env.PROOFMARKET_VAULT_KEY = prevVaultKey;
    if (prevRedisToken === undefined) delete process.env.UPSTASH_REDIS_REST_TOKEN;
    else process.env.UPSTASH_REDIS_REST_TOKEN = prevRedisToken;
  }
});

test("Standard x402 v1 challenge (accepts[]), X-PAYMENT parser & 100% Permissionless No-KYC On-Chain Perp Gaps", () => {
  const ch = buildStandardX402Challenge({
    productTitle: "Ocean 1 Crypto",
    productId: "quantgap-ocean-crypto",
    storeHandle: "quantgap",
    unitPriceUsdc: 0.05,
    payTo: "0x861Ac49F8299C45Cca6bD9F0254080Fd82061Ac4",
  });
  assert.equal(ch.x402Version, 1);
  assert.deepEqual(
    ch.accepts.map((a) => a.maxAmountRequired),
    ["50000", "150000", "300000"]
  );
  assert.equal(ch.accepts[0].scheme, "exact");
  assert.equal(ch.accepts[0].network, "base");
  assert.equal(ch.accepts[0].asset, BASE_MAINNET_USDC_CHECKSUM);

  // Verify exact ERC-20 transfer(address,uint256) ABI calldata for $0.05 USDC (50000 = 0xc350)
  const calldata = encodeErc20TransferCalldata("0x861Ac49F8299C45Cca6bD9F0254080Fd82061Ac4", "50000");
  assert.equal(calldata.length, 138);
  assert.equal(
    calldata,
    "0xa9059cbb000000000000000000000000861ac49f8299c45cca6bd9f0254080fd82061ac4000000000000000000000000000000000000000000000000000000000000c350"
  );

  const sampleTx = `0x${"ab".repeat(32)}`;
  assert.equal(extractTxHashFromXPaymentHeader(sampleTx), sampleTx);
  assert.equal(
    extractTxHashFromXPaymentHeader(Buffer.from(JSON.stringify({ payload: { txHash: sampleTx } })).toString("base64")),
    sampleTx
  );

  // Permissionless on-chain scanner MUST include ONLY Hyperliquid & dYdX v4 (NEVER Kraken KYC)
  const overlay = {
    hyperliquidPerp: { SOL: { markPrice: 70.2, annualizedAprPct: 24.5 }, BTC: { markPrice: 53800, annualizedAprPct: 10.0 } },
    dydxPerp: { SOL: { markPrice: 70.1, annualizedAprPct: 4.5 } },
    krakenFuturesPerp: { SOL: { markPrice: 70.9, annualizedAprPct: 90.0 }, BTC: { markPrice: 53900, annualizedAprPct: 40.0 } },
  };
  const noKyc = computePermissionlessOnChainPerpGaps(overlay);
  assert.equal(noKyc.length, 1, "Only assets present on BOTH Hyperliquid and dYdX v4 should be returned");
  assert.equal(noKyc[0].asset, "SOL");
  assert.equal(noKyc[0].fundingAprDivergencePct, 20);
  assert.equal(noKyc[0].agentExecutableOnChainRoute, "SHORT_SOL_HYPERLIQUID / LONG_SOL_DYDX_V4");
  assert.ok(!JSON.stringify(noKyc).includes("KRAKEN"), "No-KYC route must never depend on Kraken");
});

test("Hyperliquid Smart Flow OI Congestion & CFTC Managed Money Quant Funds: computed accurately and strictly redacted in blind mode", () => {
  const overlay = {
    realtimeFetchedAtUtc: "2026-12-03T23:30:00Z",
    hyperliquidPerp: {
      LINK: { markPrice: 8.72, annualizedAprPct: 10.95, openInterestUsd: 29_300_000, dayVolumeUsd: 14_200_000, oiToVolumeRatio: 2.07, oraclePremiumBps: -1.36 },
      AVAX: { markPrice: 6.34, annualizedAprPct: 9.29, openInterestUsd: 10_900_000, dayVolumeUsd: 12_600_000, oiToVolumeRatio: 0.86, oraclePremiumBps: -4.44 },
    },
  };
  const smartFlow = computeHyperliquidSmartFlowOi(overlay);
  assert.equal(smartFlow.length, 2);
  assert.equal(smartFlow[0].asset, "AVAX");
  assert.equal(smartFlow[0].flowRegime, "AGGRESSIVE_SHORT_DISCOUNT");

  const blind = buildMultiClassBlindGapRadar({
    classAOverlay: overlay,
    cftcManagedMoney: {
      reportDate: "2026-11-24",
      markets: [
        { commodity: "GOLD_COMEX", longShortRatio: 5.72, weeklyNetChange: -1531, crowdingRegime: "EXTREME_QUANT_LONG_CROWDING" },
        { commodity: "RBOB_GASOLINE", longShortRatio: 6.85, weeklyNetChange: -5600, crowdingRegime: "EXTREME_QUANT_LONG_CROWDING" },
      ],
    },
  });
  const json = JSON.stringify(blind);
  assert.ok(json.includes("Smart Flow OI Congestion"), "Blind Ocean 1 must surface Smart Flow OI Congestion preview");
  assert.ok(json.includes("CFTC Quant Funds (Managed Money)"), "Blind Ocean 2 must surface CFTC Quant Funds preview");
  assert.ok(!/\b(AVAX|LINK|GOLD_COMEX|RBOB_GASOLINE)\b/.test(json), "Must never leak crypto tickers or CFTC commodity names in blind mode");
});

test("ERC-8021 Base Builder Codes: canonical Schema ID 0 golden vector, calldata round-trip & env safety", () => {
  // Golden vector from official ERC-8021 Canonical Schema 0 spec ("baseapp")
  assert.equal(
    encodeErc8021DataSuffix(["baseapp"]),
    "0x62617365617070070080218021802180218021802180218021"
  );

  // Unset environment must NEVER inject fake/unregistered builder codes
  assert.deepEqual(getConfiguredBaseBuilderCodes({}), []);
  const plainCalldata = encodeErc20TransferCalldata("0x861Ac49F8299C45Cca6bD9F0254080Fd82061Ac4", "50000", []);
  assert.equal(plainCalldata.length, 138);
  assert.equal(decodeErc8021DataSuffix(plainCalldata).present, false);

  // Appending single & multiple Base Builder Codes preserves exact base ERC-20 calldata + decodes cleanly
  const taggedCalldata = encodeErc20TransferCalldata(
    "0x861Ac49F8299C45Cca6bD9F0254080Fd82061Ac4",
    "50000",
    ["bc_proofmarket", "veritas8183"]
  );
  assert.ok(taggedCalldata.startsWith(plainCalldata));
  assert.ok(taggedCalldata.endsWith("80218021802180218021802180218021"));
  const decoded = decodeErc8021DataSuffix(taggedCalldata);
  assert.equal(decoded.present, true);
  assert.equal(decoded.schemaId, 0);
  assert.deepEqual(decoded.codes, ["bc_proofmarket", "veritas8183"]);
  assert.equal(decoded.baseCalldataHex, plainCalldata);
});

test("ERC-8183 TrustGateEscrow8183: viem-verified openAndFundJob ABI, /api/escrow/prepare & /api/escrow/verify", async (t) => {
  // 1. Exact byte-for-byte match against viem encodeFunctionData("openAndFundJob")
  const jobId = `0x${"11".repeat(32)}`;
  const buyer = "0x1111111111111111111111111111111111111111";
  const provider = "0x861Ac49F8299C45Cca6bD9F0254080Fd82061Ac4";
  const openCalldata = encodeErc8183OpenAndFundJobCalldata(
    { jobId, buyer, provider, microUnits: 1_000_000n, timeoutSeconds: 3600 },
    []
  );
  assert.equal(
    openCalldata,
    "0xc886b16311111111111111111111111111111111111111111111111111111111111111110000000000000000000000001111111111111111111111111111111111111111000000000000000000000000861ac49f8299c45cca6bd9f0254080fd82061ac400000000000000000000000000000000000000000000000000000000000f42400000000000000000000000000000000000000000000000000000000000000e10"
  );

  // 2. Contract fee math & ticket floor/cap checks
  assert.equal(calculateErc8183EscrowFeeMicro(1_000_000n), 20_000n); // $0.02 min floor
  assert.equal(calculateErc8183EscrowFeeMicro(5_000_000n), 75_000n); // 1.50%
  assert.equal(calculateErc8183EscrowFeeMicro(20_000_000n), 200_000n); // 1.00% volume discount
  assert.equal(buildErc8183EscrowOrderPlan({ provider, amountUsdc: 0.05 }).error, "ERC8183_MIN_TICKET_NOT_MET");
  assert.equal(buildErc8183EscrowOrderPlan({ provider, amountUsdc: 501 }).error, "ERC8183_MAX_CAP_EXCEEDED");

  // 3. Approve calldata exact selector + ERC-8021 suffix
  const approveHex = encodeErc20ApproveCalldata(ERC8183_ESCROW_CONTRACT_BASE, 1_000_000n, ["bc_test8021"]);
  assert.ok(approveHex.startsWith("0x095ea7b3"));
  assert.deepEqual(decodeErc8021DataSuffix(approveHex).codes, ["bc_test8021"]);

  // 4. End-to-end HTTP /api/escrow/prepare & /api/escrow/verify with mocked Base Mainnet JobFunded receipt
  const txHash = `0x${"ef".repeat(32)}`;
  const prevBuilderCode = process.env.BASE_BUILDER_CODE;
  process.env.BASE_BUILDER_CODE = "bc_test8021";
  t.after(() => {
    if (prevBuilderCode === undefined) delete process.env.BASE_BUILDER_CODE;
    else process.env.BASE_BUILDER_CODE = prevBuilderCode;
  });

  let trustgateProvider = "";
  const mockRpc = async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      jsonrpc: "2.0",
      id: 1,
      result: {
        status: "0x1",
        blockNumber: "0x200",
        logs: [
          {
            address: ERC8183_ESCROW_CONTRACT_BASE,
            topics: [
              ERC8183_JOB_FUNDED_TOPIC,
              jobId,
              `0x${"0".repeat(24)}${buyer.slice(2)}`,
              `0x${"0".repeat(24)}${trustgateProvider.slice(2).toLowerCase()}`,
            ],
            // usdcAmount = 1_000_000 (0xf4240), feeAmount = 20_000 (0x4e20), expiresAt = 1800000000 (0x6b49d200)
            data: `0x${(1_000_000n).toString(16).padStart(64, "0")}${(20_000n).toString(16).padStart(64, "0")}${(1800000000n).toString(16).padStart(64, "0")}`,
          },
        ],
      },
    }),
  });

  const { server, engine } = await createProofMarketServer({
    port: 0,
    dataFilePath: null,
    ephemeralMemoryOnly: true,
    fetchImpl: mockRpc,
  });
  trustgateProvider = engine.getStore("trustgate").payoutWalletUsdc;
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  // Prepare bundle for >= $0.50 USDC with ERC-8021 attribution
  const prepRes = await fetch(`${base}/api/escrow/prepare`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      handle: "trustgate",
      productId: "veritas-full-mcp-dossier",
      buyerWallet: buyer,
      amountUsdc: 1.0,
      jobId,
    }),
  });
  assert.equal(prepRes.status, 200);
  const prep = await prepRes.json();
  assert.equal(prep.ok, true);
  assert.equal(prep.erc8021Attribution.active, true);
  assert.deepEqual(prep.erc8021Attribution.builderCodes, ["bc_test8021"]);
  assert.equal(prep.transactions.length, 2);
  assert.deepEqual(decodeErc8021DataSuffix(prep.transactions[0].data).codes, ["bc_test8021"]);
  assert.deepEqual(decodeErc8021DataSuffix(prep.transactions[1].data).codes, ["bc_test8021"]);

  // Verify Public Directory resale is still blocked (403) on /api/escrow/prepare
  const blockedRes = await fetch(`${base}/api/escrow/prepare`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      handle: "trustgate",
      productId: "veritas-full-mcp-dossier",
      listingType: "PUBLIC_DIRECTORY_NO_RESALE",
      amountUsdc: 1.0,
    }),
  });
  assert.equal(blockedRes.status, 403);

  // Verify on-chain JobFunded receipt passes fail-closed check
  const verifyRes = await fetch(`${base}/api/escrow/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      handle: "trustgate",
      productId: "veritas-full-mcp-dossier",
      txHash,
      expectedJobId: jobId,
    }),
  });
  assert.equal(verifyRes.status, 200);
  const verified = await verifyRes.json();
  assert.equal(verified.ok, true);
  assert.equal(verified.lockedUsdc, 1);
  assert.equal(verified.contractFeeUsdc, 0.02);
  assert.equal(verified.buyer, buyer);
  assert.equal(verified.provider, trustgateProvider.toLowerCase());

  // Fail-closed: wrong expectedJobId must be rejected
  const wrongJob = await verifyBaseMainnetErc8183JobFunded({
    txHash,
    expectedProvider: trustgateProvider,
    minAmountUsdc: 1.0,
    expectedJobId: `0x${"22".repeat(32)}`,
    fetchImpl: mockRpc,
  });
  assert.equal(wrongJob.ok, false);
  assert.equal(wrongJob.error, "ERC8183_JOB_FUNDED_EVENT_NOT_FOUND");
});

test("Micro-USDC pm_pass_* ledger prevents $0.005 pass arbitrage on $0.05 snapshots while sharing balance cleanly", async () => {
  const ledger = new X402FulfillmentLedger({ ephemeralMemoryOnly: true });

  // 1. $0.015 PASS_PACK_5 at $0.005 unit -> 25,000 total micro-USDC (20,000 left after call #1)
  const microPass = await ledger.issueAccessPass({
    storeHandle: "quantgap",
    tier: "PASS_PACK_5",
    txHash: `0x${"aa".repeat(32)}`,
    paidUsdc: 0.015,
    unitPriceUsdc: 0.005,
  });
  assert.equal(microPass.totalCreditMicroUsdc, 25000);
  assert.equal(microPass.balanceMicroUsdc, 20000);
  assert.equal(microPass.remainingCalls, 4);

  // Attempting a $0.05 (50,000 micro-USDC) snapshot MUST fail closed with 402 INSUFFICIENT_PASS_BALANCE
  const blockedFull = await ledger.consumeAccessPass(microPass.accessPassKey, "quantgap", { costMicroUsdc: 50000 });
  assert.equal(blockedFull.ok, false);
  assert.equal(blockedFull.status, 402);
  assert.equal(blockedFull.error, "INSUFFICIENT_PASS_BALANCE");
  assert.equal(blockedFull.remainingMicroUsdc, 20000);
  assert.equal(blockedFull.requiredMicroUsdc, 50000);

  // Calling the $0.005 micro endpoint deducts exactly 5,000 micro-USDC (20,000 -> 15,000)
  const okMicro = await ledger.consumeAccessPass(microPass.accessPassKey, "quantgap", { costMicroUsdc: 5000 });
  assert.equal(okMicro.ok, true);
  assert.equal(okMicro.chargedMicroUsdc, 5000);
  assert.equal(okMicro.remainingMicroUsdc, 15000);

  // 2. $0.15 PASS_PACK_5 at $0.05 unit -> 250,000 total (200,000 left) can mix $0.005 micro + $0.05 full cleanly
  const fullPass = await ledger.issueAccessPass({
    storeHandle: "quantgap",
    tier: "PASS_PACK_5",
    txHash: `0x${"bb".repeat(32)}`,
    paidUsdc: 0.15,
    unitPriceUsdc: 0.05,
  });
  assert.equal(fullPass.balanceMicroUsdc, 200000);
  const c1 = await ledger.consumeAccessPass(fullPass.accessPassKey, "quantgap", { costMicroUsdc: 5000 });
  assert.equal(c1.ok, true);
  assert.equal(c1.remainingMicroUsdc, 195000);
  const c2 = await ledger.consumeAccessPass(fullPass.accessPassKey, "quantgap", { costMicroUsdc: 50000 });
  assert.equal(c2.ok, true);
  assert.equal(c2.remainingMicroUsdc, 145000);
});

test("Atomic $0.005 /api/quantgap/micro/crypto-funding + EIP-3009 Facilitator settlement & Bazaar 402 metadata", async (t) => {
  const settledHash = `0x${"99".repeat(32)}`;
  const mockFetch = async (url, opts) => {
    const u = String(url);
    if (u.endsWith("/verify")) {
      return { ok: true, status: 200, json: async () => ({ isValid: true }) };
    }
    if (u.endsWith("/settle")) {
      return { ok: true, status: 200, json: async () => ({ success: true, transaction: settledHash, network: "base" }) };
    }
    if (u.includes("api.hyperliquid.xyz")) {
      return {
        ok: true,
        status: 200,
        json: async () => [
          { universe: [{ name: "BTC" }] },
          [{ markPx: "90000", funding: "0.0002", openInterest: "100", dayNtlVlm: "5000000", premium: "0.0003" }],
        ],
      };
    }
    return { ok: false, status: 503, json: async () => ({}) };
  };

  const { server, engine } = await createProofMarketServer({
    port: 0,
    dataFilePath: null,
    ephemeralMemoryOnly: true,
    fetchImpl: mockFetch,
  });
  const quantgapWallet = "0x861Ac49F8299C45Cca6bD9F0254080Fd82061Ac4";
  if (!engine.stores.get("quantgap")) {
    engine.stores.set("quantgap", {
      handle: "quantgap",
      displayName: "QuantGap Physical Macro & Arbitrage Lab",
      payoutWalletUsdc: quantgapWallet,
      products: [],
    });
  }
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  // 1. Unpaid GET returns HTTP 402 with $0.005 (5000 micro-USDC), X-PAYMENT-REQUIRED & bazaar extension
  const unpaid = await fetch(`${base}/api/quantgap/micro/crypto-funding`);
  assert.equal(unpaid.status, 402);
  assert.ok(unpaid.headers.get("x-payment-required"));
  const q402 = await unpaid.json();
  assert.equal(q402.x402Version, 1);
  assert.equal(q402.accepts[0].maxAmountRequired, "5000");
  assert.equal(q402.extensions?.bazaar?.discoverable, true);
  assert.equal(q402.accepts[0].extra?.bazaar?.discoverable, true);

  // 2. Fail-closed EIP-3009 check: wrong recipient rejected before calling facilitator
  const badPayload = Buffer.from(
    JSON.stringify({
      x402Version: 1,
      scheme: "exact",
      network: "base",
      payload: {
        signature: `0x${"11".repeat(65)}`,
        authorization: {
          from: "0x59986E581D01a1c4bD106D062A8fe9ac41c2EEe4",
          to: "0x000000000000000000000000000000000000dEaD",
          value: "5000",
          validAfter: "0",
          validBefore: "9999999999",
          nonce: `0x${"01".repeat(32)}`,
        },
      },
    }),
    "utf8"
  ).toString("base64");
  assert.ok(parseX402Eip3009PaymentHeader(badPayload));
  const badCheck = await verifyAndSettleWithX402Facilitator({
    rawPaymentHeader: badPayload,
    expectedRecipient: quantgapWallet,
    unitPriceUsdc: 0.005,
    fetchImpl: mockFetch,
  });
  assert.equal(badCheck.ok, false);
  assert.equal(badCheck.error, "X402_RECIPIENT_MISMATCH");

  // 3. Valid EIP-3009 X-PAYMENT header settles via facilitator & returns HTTP 200 + X-PAYMENT-RESPONSE
  const goodPayload = Buffer.from(
    JSON.stringify({
      x402Version: 1,
      scheme: "exact",
      network: "base",
      payload: {
        signature: `0x${"22".repeat(65)}`,
        authorization: {
          from: "0x59986E581D01a1c4bD106D062A8fe9ac41c2EEe4",
          to: quantgapWallet,
          value: "5000",
          validAfter: "0",
          validBefore: "9999999999",
          nonce: `0x${"02".repeat(32)}`,
        },
      },
    }),
    "utf8"
  ).toString("base64");
  const paidResp = await fetch(`${base}/api/quantgap/micro/crypto-funding`, {
    headers: { "X-PAYMENT": goodPayload },
  });
  assert.equal(paidResp.status, 200);
  assert.ok(paidResp.headers.get("x-payment-response"), "Must return standard X-PAYMENT-RESPONSE header");
  const paidJson = await paidResp.json();
  assert.equal(paidJson.ok, true);
  assert.equal(paidJson.settlementMode, "X402_FACILITATOR_SINGLE_CALL_MICRO");
  assert.equal(paidJson.paymentReceipt.txHash, settledHash);
  assert.equal(paidJson.deliverable.productId, "quantgap-crypto-funding-micro");
  assert.equal(paidJson.deliverable.priceUsdc, 0.005);
  assert.match(paidJson.deliverableSha256, /^[0-9a-f]{64}$/);
});

test("Hyperliquid Whales ($0.005): strict liquidationPx:null handling (never 0), sampleTransparency & 402 -> EIP-3009 settlement", async (t) => {
  assert.equal(parseStrictLiquidationPx(null), null);
  assert.equal(parseStrictLiquidationPx(undefined), null);
  assert.equal(parseStrictLiquidationPx(""), null);
  assert.equal(parseStrictLiquidationPx("0"), null);
  assert.equal(parseStrictLiquidationPx("88100.5"), 88100.5);

  const snap = computeHyperliquidWhalesSnapshot({
    trackedVaultsCount: 16,
    markPricesByCoin: { BTC: 90000, ETH: 3000 },
    vaultStates: [
      {
        address: "0x1111111111111111111111111111111111111111",
        kind: "WHALE_TOP_LEADERBOARD",
        state: {
          marginSummary: { accountValue: "50000000" },
          assetPositions: [
            { position: { coin: "BTC", szi: "500", positionValue: "45000000", entryPx: "89500", liquidationPx: "88920", leverage: { value: 10 } } },
            { position: { coin: "ETH", szi: "-1000", positionValue: "3000000", entryPx: "3010", liquidationPx: null, leverage: { value: 2 } } },
          ],
        },
      },
    ],
  });
  assert.equal(snap.sampleTransparency.trackedVaultsCount, 16);
  assert.equal(snap.sampleTransparency.positionsAnalyzedCount, 2);
  assert.equal(snap.sampleTransparency.positionsWithNullLiquidationPxCount, 1);
  const btc = snap.byAsset.find((a) => a.coin === "BTC");
  const eth = snap.byAsset.find((a) => a.coin === "ETH");
  assert.equal(btc.liquidationClusters.within2PctUsd, 45000000);
  assert.equal(btc.liquidationClusters.nearestLongLiqPx, 88920);
  assert.equal(btc.liquidationClusters.nearestLongLiqDistPct, 1.2);
  assert.equal(eth.nullLiquidationPxCount, 1);
  assert.equal(eth.liquidationClusters.nearestShortLiqPx, null, "null liquidationPx must stay null, never 0");
  assert.equal(eth.liquidationClusters.nearestLongLiqPx, null);

  // HTTP 402 -> EIP-3009 settlement test
  const settledHash = `0x${"88".repeat(32)}`;
  const mockFetch = async (url, opts) => {
    const u = String(url);
    if (u.endsWith("/verify")) return { ok: true, status: 200, json: async () => ({ isValid: true }) };
    if (u.endsWith("/settle")) return { ok: true, status: 200, json: async () => ({ success: true, transaction: settledHash }) };
    if (u.includes("api.hyperliquid.xyz")) {
      const reqBody = JSON.parse(opts?.body || "{}");
      if (reqBody.type === "metaAndAssetCtxs") {
        return { ok: true, status: 200, json: async () => [{ universe: [{ name: "BTC" }] }, [{ markPx: "90000" }]] };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          marginSummary: { accountValue: "20000000" },
          assetPositions: [{ position: { coin: "BTC", szi: "-100", positionValue: "9000000", entryPx: "90000", liquidationPx: null } }],
        }),
      };
    }
    return { ok: false, status: 404, json: async () => ({}) };
  };

  const { server, engine } = await createProofMarketServer({
    port: 0,
    dataFilePath: null,
    ephemeralMemoryOnly: true,
    fetchImpl: mockFetch,
  });
  const quantgapWallet = "0x861Ac49F8299C45Cca6bD9F0254080Fd82061Ac4";
  if (!engine.stores.get("quantgap")) {
    engine.stores.set("quantgap", { handle: "quantgap", displayName: "QuantGap", payoutWalletUsdc: quantgapWallet, products: [] });
  }
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  const unpaid = await fetch(`${base}/api/quantgap/micro/hyperliquid-whales`);
  assert.equal(unpaid.status, 402);
  const q402 = await unpaid.json();
  assert.equal(q402.accepts[0].maxAmountRequired, "5000");
  assert.equal(q402.extensions?.bazaar?.discoverable, true);

  const goodHeader = Buffer.from(
    JSON.stringify({
      x402Version: 1,
      scheme: "exact",
      network: "base",
      payload: {
        signature: `0x${"33".repeat(65)}`,
        authorization: {
          from: "0x59986E581D01a1c4bD106D062A8fe9ac41c2EEe4",
          to: quantgapWallet,
          value: "5000",
          validAfter: "0",
          validBefore: "9999999999",
          nonce: `0x${"03".repeat(32)}`,
        },
      },
    }),
    "utf8"
  ).toString("base64");

  const paid = await fetch(`${base}/api/quantgap/micro/hyperliquid-whales`, { headers: { "X-PAYMENT": goodHeader } });
  assert.equal(paid.status, 200);
  assert.ok(paid.headers.get("x-payment-response"));
  const pJson = await paid.json();
  assert.equal(pJson.deliverable.productId, "quantgap-hyperliquid-whales-micro");
  assert.equal(pJson.deliverable.sampleTransparency.trackedVaultsCount, 16);
  assert.ok(pJson.deliverable.sampleTransparency.positionsWithNullLiquidationPxCount >= 1);
});

test("Zero-dependency Coinbase CDP JWT signer (Ed25519 EdDSA + EC P-256 ES256) & auto Mainnet facilitator routing", async () => {
  // 1. Ed25519 64-byte base64 key (seed + pub)
  const edPair = crypto.generateKeyPairSync("ed25519");
  const edJwk = edPair.privateKey.export({ format: "jwk" });
  const ed64 = Buffer.concat([Buffer.from(edJwk.d, "base64url"), Buffer.from(edJwk.x, "base64url")]).toString("base64");
  const edJwt = generateCdpBearerJwt({
    apiKeyId: "test-ed-key-id",
    apiKeySecret: ed64,
    requestMethod: "POST",
    requestHost: "api.cdp.coinbase.com",
    requestPath: "/platform/v2/x402/verify",
  });
  const [eh, ep, es] = edJwt.split(".");
  const edHeader = JSON.parse(Buffer.from(eh, "base64url").toString("utf8"));
  const edClaims = JSON.parse(Buffer.from(ep, "base64url").toString("utf8"));
  assert.equal(edHeader.alg, "EdDSA");
  assert.equal(edHeader.kid, "test-ed-key-id");
  assert.equal(edClaims.iss, "cdp");
  assert.deepEqual(edClaims.uris, ["POST api.cdp.coinbase.com/platform/v2/x402/verify"]);
  assert.equal(crypto.verify(null, Buffer.from(`${eh}.${ep}`), edPair.publicKey, Buffer.from(es, "base64url")), true);

  // 2. EC P-256 PEM key (ES256 IEEE P1363)
  const ecPair = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const ecPem = ecPair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const ecJwt = generateCdpBearerJwt({
    apiKeyId: "test-ec-key-id",
    apiKeySecret: ecPem.replace(/\n/g, "\\n"),
    requestMethod: "POST",
    requestHost: "api.cdp.coinbase.com",
    requestPath: "/platform/v2/x402/settle",
  });
  const [ch, cp, cs] = ecJwt.split(".");
  assert.equal(JSON.parse(Buffer.from(ch, "base64url").toString("utf8")).alg, "ES256");
  assert.equal(
    crypto.verify("sha256", Buffer.from(`${ch}.${cp}`), { key: ecPair.publicKey, dsaEncoding: "ieee-p1363" }, Buffer.from(cs, "base64url")),
    true
  );

  // 3. Auto-routes to Coinbase CDP Mainnet Facilitator with fresh Bearer JWTs on /verify and /settle
  const seenCalls = [];
  const mockCdp = async (url, opts) => {
    seenCalls.push({ url: String(url), auth: opts?.headers?.Authorization || "" });
    if (String(url).endsWith("/verify")) return { ok: true, status: 200, json: async () => ({ isValid: true }) };
    if (String(url).endsWith("/settle")) return { ok: true, status: 200, json: async () => ({ success: true, transaction: `0x${"77".repeat(32)}` }) };
    return { ok: false, status: 404, json: async () => ({}) };
  };
  const wallet = "0x861Ac49F8299C45Cca6bD9F0254080Fd82061Ac4";
  const hdr = Buffer.from(
    JSON.stringify({
      x402Version: 1,
      scheme: "exact",
      network: "base",
      payload: {
        signature: `0x${"44".repeat(65)}`,
        authorization: {
          from: "0x59986E581D01a1c4bD106D062A8fe9ac41c2EEe4",
          to: wallet,
          value: "5000",
          validAfter: "0",
          validBefore: "9999999999",
          nonce: `0x${"04".repeat(32)}`,
        },
      },
    }),
    "utf8"
  ).toString("base64");
  const res = await verifyAndSettleWithX402Facilitator({
    rawPaymentHeader: hdr,
    expectedRecipient: wallet,
    unitPriceUsdc: 0.005,
    cdpApiKeyId: "test-ed-key-id",
    cdpApiKeySecret: ed64,
    fetchImpl: mockCdp,
  });
  assert.equal(res.ok, true);
  assert.equal(seenCalls.length, 2);
  assert.equal(seenCalls[0].url, "https://api.cdp.coinbase.com/platform/v2/x402/verify");
  assert.equal(seenCalls[1].url, "https://api.cdp.coinbase.com/platform/v2/x402/settle");
  assert.ok(seenCalls[0].auth.startsWith("Bearer ") && seenCalls[1].auth.startsWith("Bearer "));
  assert.notEqual(seenCalls[0].auth, seenCalls[1].auth, "Each CDP request must sign a unique URI-scoped JWT");
});

test("Prepaid pm_pass_* header aliases: X-API-Key and Authorization Bearer pm_pass_* both redeem micro-USDC balance", async (t) => {
  const wallet = "0x861Ac49F8299C45Cca6bD9F0254080Fd82061Ac4";
  const mockFetch = async () => ({
    ok: true,
    status: 200,
    json: async () => [
      { universe: [{ name: "BTC" }] },
      [{ funding: "0.0001", openInterest: "1000", markPx: "90000", oraclePx: "90000", dayNtlVlm: "10000000" }],
    ],
  });
  const { server, engine, x402Ledger } = await createProofMarketServer({
    port: 0,
    dataFilePath: null,
    ephemeralMemoryOnly: true,
    fetchImpl: mockFetch,
  });
  if (!engine.getStore("quantgap", "http://127.0.0.1")) {
    engine.stores.set("quantgap", {
      handle: "quantgap",
      displayName: "QuantGap",
      payoutWalletUsdc: wallet,
      products: [],
    });
  }
  const pass = await x402Ledger.issueAccessPass({
    storeHandle: "quantgap",
    tier: "PASS_PACK_5",
    txHash: `0x${"88".repeat(32)}`,
    paidUsdc: 0.015,
    unitPriceUsdc: 0.005,
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  // 1. X-API-Key header alias works and deducts 5,000 micro-USDC
  const r1 = await fetch(`${base}/api/quantgap/micro/crypto-funding`, {
    headers: { "X-API-Key": pass.accessPassKey },
  });
  assert.equal(r1.status, 200);
  const j1 = await r1.json();
  assert.equal(j1.accessPassStatus.chargedMicroUsdc, 5000);
  assert.equal(j1.accessPassStatus.remainingMicroUsdc, 15000);

  // 2. Authorization: Bearer pm_pass_* alias works and deducts another 5,000 micro-USDC
  const r2 = await fetch(`${base}/api/quantgap/micro/crypto-funding`, {
    headers: { Authorization: `Bearer ${pass.accessPassKey}` },
  });
  assert.equal(r2.status, 200);
  const j2 = await r2.json();
  assert.equal(j2.accessPassStatus.chargedMicroUsdc, 5000);
  assert.equal(j2.accessPassStatus.remainingMicroUsdc, 10000);
});

test("402 Paywall X-Ray breakdown: tracks route, reason (including UNPARSED_X_PAYMENT_HEADER), attempt type & UA bucket without inflating totalExternalActions", async (t) => {
  const wallet = "0x861Ac49F8299C45Cca6bD9F0254080Fd82061Ac4";
  const { server, engine } = await createProofMarketServer({
    port: 0,
    dataFilePath: null,
    ephemeralMemoryOnly: true,
  });
  if (!engine.stores.get("quantgap")) {
    engine.stores.set("quantgap", {
      handle: "quantgap",
      displayName: "QuantGap",
      payoutWalletUsdc: wallet,
      products: [],
    });
  }
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  // 1. Quote probe from Coinbase Bazaar crawler
  const p1 = await fetch(`${base}/api/quantgap/micro/crypto-funding`, {
    headers: { "User-Agent": "Coinbase-CDP-Bazaar-Crawler/1.0" },
  });
  assert.equal(p1.status, 402);

  // 2. Unparsed X-PAYMENT header attempt on hyperliquid-whales
  const p2 = await fetch(`${base}/api/quantgap/micro/hyperliquid-whales`, {
    headers: { "User-Agent": "python-httpx/0.28.1", "X-PAYMENT": "not-valid-base64-v2" },
  });
  assert.equal(p2.status, 402);

  // 3. Operator test hit must NOT pollute breakdown
  const p3 = await fetch(`${base}/api/quantgap/micro/crypto-funding`, {
    headers: { "User-Agent": "curl/8.5", "x-proofmarket-test": "1" },
  });
  assert.equal(p3.status, 402);

  const metricsResp = await fetch(`${base}/api/metrics`);
  assert.equal(metricsResp.status, 200);
  const m = await metricsResp.json();
  assert.equal(m.conversionFunnel.x402PaywallHitsRest, 2);
  assert.equal(m.totalExternalActions, 2, "paywall402:* breakdown subkeys must NOT double-count totalExternalActions");
  assert.equal(m.x402PaywallBreakdown.byRoute["crypto-funding"], 1);
  assert.equal(m.x402PaywallBreakdown.byRoute["hyperliquid-whales"], 1);
  assert.equal(m.x402PaywallBreakdown.byReason.NO_PAYMENT_HEADER, 1);
  assert.equal(m.x402PaywallBreakdown.byReason.UNPARSED_X_PAYMENT_HEADER, 1);
  assert.equal(m.x402PaywallBreakdown.byAttemptType.quote_probe_only, 1);
  assert.equal(m.x402PaywallBreakdown.byAttemptType.with_payment_header, 1);
  assert.equal(m.x402PaywallBreakdown.byUserAgent["coinbase-bazaar"], 1);
  assert.equal(m.x402PaywallBreakdown.byUserAgent["python-httpx"], 1);
  assert.equal(m.x402PaywallBreakdown.recentAttempts.length, 2);
});

test("Dual x402 v1+v2 headers (PAYMENT-REQUIRED & PAYMENT-RESPONSE) and ERC-6492 Coinbase Smart Wallet long signatures", async (t) => {
  const wallet = "0x861Ac49F8299C45Cca6bD9F0254080Fd82061Ac4";
  const settledHash = `0x${"99".repeat(32)}`;
  const mockFetch = async (url) => {
    const u = String(url);
    if (u.endsWith("/verify")) return { ok: true, status: 200, json: async () => ({ isValid: true }) };
    if (u.endsWith("/settle")) return { ok: true, status: 200, json: async () => ({ success: true, transaction: settledHash }) };
    return {
      ok: true,
      status: 200,
      json: async () => [
        { universe: [{ name: "BTC" }] },
        [{ funding: "0.0001", openInterest: "1000", markPx: "90000", oraclePx: "90000", dayNtlVlm: "10000000" }],
      ],
    };
  };
  const { server, engine } = await createProofMarketServer({
    port: 0,
    dataFilePath: null,
    ephemeralMemoryOnly: true,
    fetchImpl: mockFetch,
  });
  if (!engine.stores.get("quantgap")) {
    engine.stores.set("quantgap", {
      handle: "quantgap",
      displayName: "QuantGap",
      payoutWalletUsdc: wallet,
      products: [],
    });
  }
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  // 1. 402 response carries BOTH X-PAYMENT-REQUIRED (v1) AND PAYMENT-REQUIRED (v2 with eip155:8453 & amount)
  const r402 = await fetch(`${base}/api/quantgap/micro/crypto-funding`);
  assert.equal(r402.status, 402);
  const v1Hdr = r402.headers.get("x-payment-required");
  const v2Hdr = r402.headers.get("payment-required");
  assert.ok(v1Hdr, "Must include v1 X-PAYMENT-REQUIRED");
  assert.ok(v2Hdr, "Must include v2 PAYMENT-REQUIRED");
  const v2Obj = JSON.parse(Buffer.from(v2Hdr, "base64").toString("utf8"));
  assert.equal(v2Obj.x402Version, 2);
  assert.equal(v2Obj.accepts[0].network, "eip155:8453");
  assert.equal(v2Obj.accepts[0].amount, "5000");
  assert.equal(v2Obj.extensions?.bazaar?.info?.input?.method, "GET");

  // 2. ERC-6492 Coinbase Smart Wallet long signature (640 hex chars) via v2 PAYMENT-SIGNATURE header settles 200 OK
  const erc6492Sig = `0x${"ab".repeat(320)}`;
  const v2Payment = Buffer.from(
    JSON.stringify({
      x402Version: 2,
      accepted: v2Obj.accepts[0],
      payload: {
        signature: erc6492Sig,
        authorization: {
          from: "0x59986E581D01a1c4bD106D062A8fe9ac41c2EEe4",
          to: wallet,
          value: "5000",
          validAfter: "0",
          validBefore: "9999999999",
          nonce: `0x${"09".repeat(32)}`,
        },
      },
    }),
    "utf8"
  ).toString("base64");
  const r200 = await fetch(`${base}/api/quantgap/micro/crypto-funding`, {
    headers: { "PAYMENT-SIGNATURE": v2Payment },
  });
  assert.equal(r200.status, 200);
  const respV1 = JSON.parse(Buffer.from(r200.headers.get("x-payment-response"), "base64").toString("utf8"));
  const respV2 = JSON.parse(Buffer.from(r200.headers.get("payment-response"), "base64").toString("utf8"));
  assert.equal(respV1.network, "base");
  assert.equal(respV2.network, "eip155:8453");
  assert.equal(respV2.transaction, settledHash);
});
