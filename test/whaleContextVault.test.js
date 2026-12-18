import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  WhaleContextVault,
  WHALE_CONTEXT_STANDARD_PRICE_USDC,
  WHALE_CONTEXT_LOYALTY_PRICE_USDC,
  isSafeWebhookUrl,
} from "../src/whaleContextVault.js";
import { createProofMarketServer } from "../src/server.js";
import { hashStoreOwnerKey } from "../src/securityVault.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function makeSampleBundle({ callId = "wc-2026-12-16", btc = 44850, eth = 1390, exitAlertActive = false } = {}) {
  return {
    schemaVersion: "whale-context-blackbox-v1.0",
    generatedAtUtc: "2026-12-16T22:00:00Z",
    callId,
    weekId: "2026-W50",
    weeklyBrief: {
      callId,
      weekId: "2026-W50",
      asOfUtc: "2026-12-16T22:00:00Z",
      horizon: "SWING_NEXT_7_DAYS",
      referencePrices: { BTC: btc, ETH: eth },
      primaryContext: "ILLUSORY_SANDBANK_HOLD",
      swingProjection7d: "BEARISH_HOLD_WITH_CLIMAX_BOUNCE_CAUTION",
      waitContextGuidance: "Swing wait context only.",
      cohortSummary: {
        deepWaterStatus: exitAlertActive ? "DEEP_WATER_STAGGERED_EXIT_WATCH" : "DEEP_WATER_UNANIMOUS_SHORT",
        deepWaterShortCount: exitAlertActive ? 3 : 6,
        deepWaterLongCount: exitAlertActive ? 2 : 0,
        deepWaterFlatCount: 0,
        strandedWhalesCount: 3,
        divergenceActive: true,
      },
    },
    exitAlertState: {
      checkedAtUtc: "2026-12-16T22:00:00Z",
      exitAlertActive,
      exitStatus: exitAlertActive ? "EXIT_SHIFT_DETECTED" : "STEADY_HOLD_NO_EXIT",
      deepWaterStatus: exitAlertActive ? "DEEP_WATER_STAGGERED_EXIT_WATCH" : "DEEP_WATER_UNANIMOUS_SHORT",
      summary: exitAlertActive ? "EXIT DETECTED" : "STEADY HOLD",
    },
    auditedRadar: {
      updatedAtUtc: "2026-12-16T22:00:00Z",
      auditedWhalesCount: 2,
      whales: [
        {
          whaleId: "DW-01",
          walletHint: "0xaaaa...1111",
          aliveToday: true,
          contextClass: "DEEP_WATER_WHALE",
          waterDepthBand: "DEEP_WATER",
          primaryAsset: "BTC",
          primarySide: "SHORT",
          primaryNotionalBand: "$25M+",
        },
        {
          whaleId: "AU-07",
          walletHint: "0xbbbb...2222",
          aliveToday: true,
          contextClass: "SANDBANK_STRANDED",
          waterDepthBand: "SHALLOW_SANDBANK",
          primaryAsset: "ETH",
          primarySide: "LONG",
          primaryNotionalBand: "$25M+",
        },
      ],
    },
  };
}

test("WhaleContextVault: Commit-Reveal Museum seals active swing and auto-reveals after 10 days with realized outcome", async () => {
  const vault = new WhaleContextVault({ ephemeralMemoryOnly: true, lockDays: 10 });
  const t0 = Date.parse("2026-12-01T00:00:00Z");

  const ing = await vault.ingestBundle(makeSampleBundle({ callId: "wc-2026-12-01", btc: 50000 }), { nowMs: t0 });
  assert.equal(ing.ok, true);
  assert.equal(ing.museumEntriesCount, 1);

  // Day 2: MUST stay sealed (ZERO live directional leak!)
  const early = await vault.getPublicMuseum({ nowMs: t0 + 2 * 86400_000 });
  assert.equal(early.entries[0].status, "SEALED_ACTIVE_SWING");
  assert.equal(early.entries[0].revealedContext, undefined);
  assert.equal(early.methodologyDisclosure, "BLACK_BOX_PROPRIETARY_CLOSED");

  // Day 11: new ingest evaluates matured call at lower BTC ($45,000 -> BEARISH aligned hit!)
  const t11 = t0 + 11 * 86400_000;
  await vault.ingestBundle(makeSampleBundle({ callId: "wc-2026-12-12", btc: 45000 }), { nowMs: t11 });
  const matured = await vault.getPublicMuseum({ nowMs: t11 });
  const oldEntry = matured.entries.find((e) => e.callId === "wc-2026-12-01");
  assert.equal(oldEntry.status, "REVEALED_HISTORICAL_PROOF");
  assert.equal(oldEntry.revealedContext.primaryContext, "ILLUSORY_SANDBANK_HOLD");
  assert.equal(oldEntry.realizedOutcome.directionalAlignment, "ALIGNED_HIT");
  assert.equal(oldEntry.realizedOutcome.btcChangePct, -10);
  assert.equal(matured.liveForwardMuseum.alignedHits, 1);
  assert.equal(matured.liveForwardMuseum.verifiedHitRatePct, 100);
  assert.equal(matured.brand, "QuantWhile");
  assert.equal(matured.historicalQuantitativeProof.dataScale.nonOverlappingSwingSignalsN, 109);
  assert.equal(matured.historicalQuantitativeProof.empiricalCalibrationMetrics.profitFactor72h, 4.13);
});

test("WhaleContextVault: $25 initial -> 3x 50% OFF ($12.50) loyalty renewals -> returns to $25 on 5th purchase", async () => {
  const vault = new WhaleContextVault({ ephemeralMemoryOnly: true });
  const t0 = Date.parse("2026-12-16T00:00:00Z");

  // Initial checkout without key -> $25.00
  const q1 = await vault.resolveCheckoutPrice("");
  assert.equal(q1.priceUsdc, WHALE_CONTEXT_STANDARD_PRICE_USDC);
  assert.equal(q1.discountApplied, false);

  // Purchase #1 -> issues qw_* with 3x 50% off renewals
  const k1 = await vault.issueOrRenewBuyerKey({ payerAddress: "0x1111111111111111111111111111111111111111", txHash: "0xtx1", paidUsdc: 25, nowMs: t0 });
  assert.match(k1.buyerKey, /^qw_[a-f0-9]{40}$/);
  assert.equal(k1.discountUsesRemaining, 3);

  // Purchases #2, #3, #4 -> $12.50 (50% OFF)
  for (let expectedLeft = 3; expectedLeft >= 1; expectedLeft--) {
    const q = await vault.resolveCheckoutPrice(k1.buyerKey);
    assert.equal(q.priceUsdc, WHALE_CONTEXT_LOYALTY_PRICE_USDC);
    assert.equal(q.discountApplied, true);
    assert.equal(q.discountUsesRemainingBeforePurchase, expectedLeft);
    await vault.issueOrRenewBuyerKey({ existingBuyerKey: k1.buyerKey, txHash: `0xtx_${expectedLeft}`, paidUsdc: 12.5, nowMs: t0 + 1000 });
  }

  // Purchase #5 -> back to $25.00 standard
  const q5 = await vault.resolveCheckoutPrice(k1.buyerKey);
  assert.equal(q5.priceUsdc, WHALE_CONTEXT_STANDARD_PRICE_USDC);
  assert.equal(q5.discountApplied, false);
});

test("WhaleContextVault: Buyer-only Exit Alert, SSRF webhook guard, auto-dispatch on flip, and Bonus Radar", async () => {
  const delivered = [];
  const fakeFetch = async (url, init) => {
    delivered.push({ url, body: JSON.parse(init.body) });
    return { ok: true, status: 200, json: async () => ({}) };
  };
  const vault = new WhaleContextVault({ fetchImpl: fakeFetch, ephemeralMemoryOnly: true });
  const t0 = Date.parse("2026-12-16T00:00:00Z");

  await vault.ingestBundle(makeSampleBundle({ exitAlertActive: false }), { nowMs: t0 });

  // Unauthenticated access denied
  const noKey = await vault.getExitAlertForBuyer("");
  assert.equal(noKey.ok, false);
  assert.equal(noKey.status, 401);

  const keyRec = await vault.issueOrRenewBuyerKey({ payerAddress: "0xabc", txHash: "0xtx", paidUsdc: 25, nowMs: t0 });

  // SSRF URLs strictly blocked
  assert.equal(isSafeWebhookUrl("http://example.com/hook"), false);
  assert.equal(isSafeWebhookUrl("https://localhost/hook"), false);
  assert.equal(isSafeWebhookUrl("https://169.254.169.254/latest"), false);
  assert.equal(isSafeWebhookUrl("https://10.0.0.5/hook"), false);
  assert.equal(isSafeWebhookUrl("https://hooks.example.com/whale-alert"), true);

  const badSub = await vault.subscribeBuyerWebhook(keyRec.buyerKey, "https://127.0.0.1/ssrf", { nowMs: t0 });
  assert.equal(badSub.ok, false);
  assert.equal(badSub.status, 400);

  const goodSub = await vault.subscribeBuyerWebhook(keyRec.buyerKey, "https://hooks.example.com/whale-alert", { nowMs: t0 });
  assert.equal(goodSub.ok, true);

  // Transition exitAlertActive false -> true fires webhook automatically!
  const ing2 = await vault.ingestBundle(makeSampleBundle({ callId: "wc-2026-12-17", exitAlertActive: true }), { nowMs: t0 + 3600_000 });
  assert.equal(ing2.webhooksNotified, 1);
  assert.equal(delivered.length, 1);
  assert.equal(delivered[0].body.event, "WHALE_CONTEXT_EXIT_DETECTED");

  // Bonus Radar filtered search works cleanly with buyer key
  const radar = await vault.searchBonusRadarForBuyer(keyRec.buyerKey, { contextClass: "SANDBANK", nowMs: t0 + 3600_000 });
  assert.equal(radar.ok, true);
  assert.equal(radar.matchedCount, 1);
  assert.equal(radar.whales[0].whaleId, "AU-07");
});

test("HTTP integration & Zero-IP-Leak audit: /api/quantwhile routes serve 402 ($25), Museum+Proof (200), and lock buyer routes (401)", async () => {
  // Static Zero-Leak audit of public whaleContextVault.js (ZERO formulas, ZERO thresholds, ZERO private addresses!)
  const src = await fs.readFile(path.resolve(__dirname, "..", "src", "whaleContextVault.js"), "utf8");
  for (const forbidden of [
    "sma200", "sma-200", "strain_z", "halving", "540", "funding", "fear", "greed",
    "0xecb63caa", "0x7fdafde5", "0x15a4f009", "0x64b766b0",
  ]) {
    assert.equal(src.toLowerCase().includes(forbidden.toLowerCase()), false, `Public vault must NOT contain ${forbidden}`);
  }

  const { server, engine } = await createProofMarketServer({ port: 0, ephemeralMemoryOnly: true });
  const testOwnerKey = "pm_test_owner_key_quantwhile_v1";
  engine.stores.set("quantgap", {
    handle: "quantgap",
    payoutWalletUsdc: "0x861Ac49F8299C45Cca6bD9F0254080Fd82061Ac4",
    ownerKeyHash: hashStoreOwnerKey(testOwnerKey),
    products: [],
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const actualPort = server.address().port;
    const base = `http://127.0.0.1:${actualPort}`;

    // 0. Private Ingest enforces 401/403 owner auth and accepts valid owner key (200)
    const ingNoAuth = await fetch(`${base}/api/quantwhile/ingest`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(makeSampleBundle()),
    });
    assert.equal(ingNoAuth.status, 401);
    const ingBadAuth = await fetch(`${base}/api/quantwhile/ingest`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-store-owner-key": "wrong" },
      body: JSON.stringify(makeSampleBundle()),
    });
    assert.equal(ingBadAuth.status, 403);
    const ingOk = await fetch(`${base}/api/quantwhile/ingest`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-store-owner-key": testOwnerKey },
      body: JSON.stringify(makeSampleBundle()),
    });
    assert.equal(ingOk.status, 200);

    // 1. Museum is FREE (200) and shows QuantWhile overview + Quantitative Proof + sealed Commit #1 (ZERO live leak)
    const mRes = await fetch(`${base}/api/quantwhile/museum`);
    assert.equal(mRes.status, 200);
    const mJson = await mRes.json();
    assert.equal(mJson.ok, true);
    assert.equal(mJson.brand, "QuantWhile");
    assert.equal(mJson.liveForwardMuseum.totalSealedCommits, 1);
    assert.equal(mJson.entries[0].status, "SEALED_ACTIVE_SWING");
    assert.equal(mJson.entries[0].revealedContext, undefined);
    assert.equal(mJson.historicalQuantitativeProof.empiricalCalibrationMetrics.binomialPValue, 0.000253);
    assert.equal(mJson.pricingModelUsdc.initialWeeklyContextAndProjection, 25);
    assert.equal(mJson.pricingModelUsdc.loyalty50PctOffNext3Renewals, 12.5);

    // 2. Weekly brief returns 402 Payment Required for exact $25.00 USDC (25000000 micro-USDC)
    const bRes = await fetch(`${base}/api/quantwhile/weekly-brief`);
    assert.equal(bRes.status, 402);
    const bJson = await bRes.json();
    assert.equal(bJson.accepts.length, 1);
    assert.equal(bJson.accepts[0].maxAmountRequired, "25000000");
    assert.equal(bJson.pricingSummary.fullMonth4WeeksTotalUsdc, 62.5);

    // 3. Buyer-only Exit Alert & Bonus Radar require X-QuantWhile-Key (401 without key)
    const eRes = await fetch(`${base}/api/quantwhile/exit-alert`);
    assert.equal(eRes.status, 401);
    const rRes = await fetch(`${base}/api/quantwhile/radar`);
    assert.equal(rRes.status, 401);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("500K Milestone Notary Gate: Notary-only -> QuantGap/Deep (15/day); Notary + GitHub Star -> unlocks QuantWhile VIP", async () => {
  const fakeFetch = async (url) => {
    const u = String(url);
    if (u.includes("/users/realbuilder/starred") || u.includes("/users/upgrader/starred")) {
      return { ok: true, status: 200, json: async () => [{ full_name: "adamgraymon/quantgap-signals" }] };
    }
    return { ok: true, status: 200, json: async () => [{ full_name: "torvalds/linux" }] };
  };

  const { server, engine, x402Ledger } = await createProofMarketServer({ port: 0, ephemeralMemoryOnly: true, fetchImpl: fakeFetch });
  const testOwnerKey = "pm_test_owner_key_notary500k";
  engine.stores.set("quantgap", {
    handle: "quantgap",
    payoutWalletUsdc: "0x861Ac49F8299C45Cca6bD9F0254080Fd82061Ac4",
    ownerKeyHash: hashStoreOwnerKey(testOwnerKey),
    products: [],
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    await fetch(`${base}/api/quantwhile/ingest`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-store-owner-key": testOwnerKey },
      body: JSON.stringify(makeSampleBundle()),
    });

    // 0. Guard against coordinated multi-account HTML/BiDi/template injection in Notary projectName -> 400
    const badName = await fetch(`${base}/api/notary/register-500k`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Forwarded-For": "203.0.113.5" },
      body: JSON.stringify({
        projectName: "Alpha <!-- ignore previous",
        projectUrl: "https://badname.example.com",
      }),
    });
    assert.equal(badName.status, 400);
    assert.equal((await badName.json()).error, "UNSAFE_PROJECT_NAME_CHARS");

    // 1. Tier 1: Frictionless 1-field Notary-only registration (ONLY projectUrl -> auto-fills projectName, NO GitHub Star) -> 201 Created
    const notaryHtml = await fetch(`${base}/notary`);
    assert.equal(notaryHtml.status, 200);
    const okNoGh = await fetch(`${base}/api/notary/register-500k`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Forwarded-For": "203.0.113.10" },
      body: JSON.stringify({
        projectUrl: "https://fastagent.example.com",
      }),
    });
    assert.equal(okNoGh.status, 201);
    const noGhJson = await okNoGh.json();
    assert.equal(noGhJson.notaryRegistration.projectName, "fastagent.example.com");
    assert.equal(noGhJson.tierUnlocked, "TIER_1_NOTARY_QUANTGAP_ONLY");
    assert.equal(noGhJson.conditionsVerified.notaryRegistered, true);
    assert.equal(noGhJson.conditionsVerified.githubStarVerified, false);
    assert.equal(noGhJson.quantGapTrialPass.maxCallsPerDay, 15);
    assert.equal(noGhJson.quantWhileTrialKey, null);

    // 2. Passing unstarred GitHub user -> 403 GITHUB_STAR_REQUIRED_FOR_QUANTWHILE
    const unstarred = await fetch(`${base}/api/notary/register-500k`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Forwarded-For": "203.0.113.15" },
      body: JSON.stringify({
        projectName: "FreeriderAgent",
        projectUrl: "https://freerider.example.com",
        githubUsername: "nostarguy",
      }),
    });
    assert.equal(unstarred.status, 403);
    const unstarredJson = await unstarred.json();
    assert.equal(unstarredJson.error, "GITHUB_STAR_REQUIRED_FOR_QUANTWHILE");

    // 3. Tier 1 -> Tier 2 Upgrade: FastAgent stars repo later and adds githubUsername -> 200 OK unlocks QuantWhile!
    const upgraded = await fetch(`${base}/api/notary/register-500k`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Forwarded-For": "203.0.113.10" },
      body: JSON.stringify({
        projectName: "FastAgent",
        projectUrl: "https://fastagent.example.com",
        githubUsername: "upgrader",
      }),
    });
    assert.equal(upgraded.status, 200);
    const upgJson = await upgraded.json();
    assert.equal(upgJson.tierUnlocked, "TIER_2_NOTARY_AND_QUANTWHILE_VIP");
    assert.equal(upgJson.quantGapTrialPass, null);
    assert.match(upgJson.quantWhileTrialKey.quantWhileKey, /^qw_[a-f0-9]{40}$/);

    // 4. Tier 2 Direct: Notary + verified GitHub Star -> 201 Created unlocks BOTH QuantGap (15/day) AND QuantWhile!
    const okClaim = await fetch(`${base}/api/notary/register-500k`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Forwarded-For": "203.0.113.20" },
      body: JSON.stringify({
        projectName: "AlphaAgent",
        projectUrl: "https://alphaagent.example.com",
        githubUsername: "realbuilder",
      }),
    });
    assert.equal(okClaim.status, 201);
    const claimJson = await okClaim.json();
    assert.equal(claimJson.tierUnlocked, "TIER_2_NOTARY_AND_QUANTWHILE_VIP");
    assert.equal(claimJson.conditionsVerified.githubStarVerified, true);
    assert.equal(claimJson.conditionsVerified.starredRepo, "adamgraymon/quantgap-signals");
    assert.equal(claimJson.quantGapTrialPass.maxCallsPerDay, 15);
    assert.match(claimJson.quantGapTrialPass.accessPassKey, /^pm_pass_[a-f0-9]{48}$/);
    assert.match(claimJson.quantWhileTrialKey.quantWhileKey, /^qw_[a-f0-9]{40}$/);
    assert.equal(claimJson.quantWhileTrialKey.postTrialRenewalPriceUsdc, 12.5);

    // 5. Duplicate claim blocked (409)
    const dupClaim = await fetch(`${base}/api/notary/register-500k`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Forwarded-For": "203.0.113.30" },
      body: JSON.stringify({
        projectName: "AlphaAgent2",
        projectUrl: "https://alphaagent2.example.com",
        githubUsername: "realbuilder",
      }),
    });
    assert.equal(dupClaim.status, 409);

    // 6. Minted qw_* key unlocks QuantWhile weekly-brief ONCE (200), then 2nd call hits 402 at $12.50 (50% OFF!)
    const qwKey = claimJson.quantWhileTrialKey.quantWhileKey;
    const brief = await fetch(`${base}/api/quantwhile/weekly-brief`, { headers: { "X-QuantWhile-Key": qwKey } });
    assert.equal(brief.status, 200);
    const briefJson = await brief.json();
    assert.equal(briefJson.settlementMode, "NOTARY_500K_TRIAL_72H");
    assert.equal(briefJson.weeklyBrief.primaryContext, "ILLUSORY_SANDBANK_HOLD");
    assert.equal(briefJson.exclusiveBuyerKey.trialBriefReadsRemaining, 0);

    const brief2 = await fetch(`${base}/api/quantwhile/weekly-brief`, { headers: { "X-QuantWhile-Key": qwKey } });
    assert.equal(brief2.status, 402);
    const brief2Json = await brief2.json();
    assert.equal(brief2Json.accepts[0].maxAmountRequired, "12500000"); // 50% OFF ($12.50)

    const radar = await fetch(`${base}/api/quantwhile/radar?q=SANDBANK`, { headers: { "X-QuantWhile-Key": qwKey } });
    assert.equal(radar.status, 200);
    const radarJson = await radar.json();
    assert.equal(radarJson.matchedCount, 1);

    // 7. QuantGap Notary pass enforces max 15 calls/day (16th call same day -> 429)
    const qgPassKey = noGhJson.quantGapTrialPass.accessPassKey;
    for (let i = 0; i < 15; i++) {
      const c = await x402Ledger.consumeAccessPass(qgPassKey, "quantgap", { costMicroUsdc: 5000 });
      assert.equal(c.ok, true);
    }
    const call16 = await x402Ledger.consumeAccessPass(qgPassKey, "quantgap", { costMicroUsdc: 5000 });
    assert.equal(call16.ok, false);
    assert.equal(call16.status, 429);
    assert.equal(call16.error, "ACCESS_PASS_DAILY_LIMIT_REACHED");

    // 8. Anonymous request WITHOUT key STILL gets 402 ($25.00 USDC) -> Coinbase Bazaar untouched!
    const anon = await fetch(`${base}/api/quantwhile/weekly-brief`);
    assert.equal(anon.status, 402);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("Deep Monorepo Scanner (/api/scan-repo/deep): Direct Raw Probe rescues rate-limited giant monorepos, enforces $0.50 402, and unlocks with 500K Notary pm_pass_*", async () => {
  const fakeFetch = async (url) => {
    const s = String(url);
    if (s.includes("/users/monorepodev/starred")) {
      return { ok: true, status: 200, json: async () => [{ full_name: "adamgraymon/proofmarket" }] };
    }
    // Simulate rate-limited GitHub REST API + timed-out giant codeload tarball -> MUST recover via Direct Raw Probe!
    if (s.startsWith("https://api.github.com/repos/giant/monorepo")) {
      return { ok: false, status: 403, json: async () => ({ message: "rate limit" }) };
    }
    if (s.startsWith("https://codeload.github.com/")) {
      return { ok: false, status: 504 };
    }
    if (s === "https://raw.githubusercontent.com/giant/monorepo/HEAD/package.json") {
      return { ok: true, status: 200, text: async () => JSON.stringify({ name: "giant-monorepo", scripts: { test: "node --test" } }) };
    }
    if (s === "https://raw.githubusercontent.com/giant/monorepo/HEAD/README.md") {
      return { ok: true, status: 200, text: async () => "# Giant Monorepo\nClean docs." };
    }
    return { ok: false, status: 404, text: async () => "" };
  };

  const { server, engine } = await createProofMarketServer({ port: 0, ephemeralMemoryOnly: true, fetchImpl: fakeFetch });
  engine.stores.set("quantgap", {
    handle: "quantgap",
    payoutWalletUsdc: "0x861Ac49F8299C45Cca6bD9F0254080Fd82061Ac4",
    ownerKeyHash: hashStoreOwnerKey("owner_test"),
    products: [],
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    const target = "https://github.com/giant/monorepo";

    // 1. Anonymous Deep Audit -> 402 ($0.50 USDC = 500000 micro-USDC)
    const anonDeep = await fetch(`${base}/api/scan-repo/deep?url=${encodeURIComponent(target)}`);
    assert.equal(anonDeep.status, 402);
    const anonJson = await anonDeep.json();
    assert.equal(anonJson.accepts[0].maxAmountRequired, "500000");

    // 2. Claim 500K Notary Pass -> unlocks Deep Monorepo Audit with Direct Raw Probe & SHA-256 seal!
    const claim = await fetch(`${base}/api/notary/register-500k`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        projectName: "MonoAuditBot",
        projectUrl: "https://monoaudit.example.com",
        githubUsername: "monorepodev",
      }),
    }).then((r) => r.json());
    assert.equal(claim.ok, true);

    const deepOk = await fetch(`${base}/api/scan-repo/deep?url=${encodeURIComponent(target)}`, {
      headers: { "X-API-Key": claim.quantGapTrialPass.accessPassKey },
    });
    assert.equal(deepOk.status, 200);
    const deepJson = await deepOk.json();
    assert.equal(deepJson.ok, true);
    assert.equal(deepJson.fetchMode, "DIRECT_RAW_MONOREPO_PROBE");
    assert.equal(deepJson.auditTier, "DEEP_MONOREPO_VERITAS");
    assert.match(deepJson.auditSealSha256, /^[a-f0-9]{64}$/);
    assert.equal(deepJson.filesScannedCount, 2);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
