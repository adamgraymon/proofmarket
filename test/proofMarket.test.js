import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { runProofMarketRedTeamBenchmark } from "../src/proofMarketRedTeam.js";
import { createProofMarketServer } from "../src/server.js";

test("ProofMarket Red Team 36/36: proves 100% functional promise coverage, AES-256-GCM vault & canonical SHA-256", async () => {
  const scorecard = await runProofMarketRedTeamBenchmark();
  assert.equal(scorecard.summary.totalScenarios, 36);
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
  assert.equal(mcpList.result.tools.length, 5);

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
  assert.equal(sc.summary.passedCount, 36);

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
  assert.equal(agentCard.skills.length, 4);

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

  // 6. Persistent Redis/Memory telemetry metrics endpoint (/api/metrics)
  const metricsResp = await fetch(`${base}/api/metrics`).then((r) => r.json());
  assert.equal(metricsResp.ok, true);
  assert.ok(metricsResp.counters.translatorViews >= 1);
  assert.ok(metricsResp.counters.crossAiTranslations >= 1);
  assert.ok(metricsResp.counters.deepAuditRequests >= 1);
});
