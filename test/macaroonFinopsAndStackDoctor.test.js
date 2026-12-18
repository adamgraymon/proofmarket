import test from "node:test";
import assert from "node:assert/strict";
import { createProofMarketServer } from "../src/server.js";
import {
  attenuateAccessPass,
  verifyAgentCardRfc8785Jws,
  verifyFinOpsStatementOffline,
} from "../src/macaroonFinops.js";

test("Cryptographic Macaroons (Multi-Hop Spend Attenuation) + FREE Ed25519 FinOps Receipts (JSON & CSV)", async () => {
  const { server, x402Ledger } = await createProofMarketServer({
    port: 0,
    ephemeralMemoryOnly: true,
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    const issued = await x402Ledger.issueAccessPass({
      storeHandle: "quantgap",
      tier: "PASS_24H",
      txHash: "0x" + "ab".repeat(32),
      paidUsdc: 0.3,
      unitPriceUsdc: 0.05,
    });
    const rootPass = issued.accessPassKey;
    assert.match(rootPass, /^pm_pass_/);

    // 1. Hop 1 via HTTP API: attenuate $0.30 root -> $0.02 cap scoped to /api/quantgap/micro/*
    const hop1Res = await fetch(`${base}/api/x402/attenuate`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-API-Key": rootPass },
      body: JSON.stringify({
        maxMicroUsdc: 20_000,
        allowedRoutes: ["/api/quantgap/micro/*"],
        ttlMinutes: 60,
        delegateLabel: "worker-agent-B",
      }),
    });
    assert.equal(hop1Res.status, 201);
    const hop1 = await hop1Res.json();
    assert.equal(hop1.ok, true);
    assert.equal(hop1.hop, 1);
    assert.match(hop1.macaroonToken, /^pm_mac_/);
    // Security invariant: raw parent pm_pass_* is NEVER leaked inside child macaroon!
    assert.equal(hop1.macaroonToken.includes(rootPass), false);

    // 2. Hop 2 offline attenuation: Agent B delegates to Agent C with smaller $0.01 cap & 1 route only!
    const hop2 = attenuateAccessPass({
      parentToken: hop1.macaroonToken,
      maxMicroUsdc: 10_000,
      allowedRoutes: ["/api/quantgap/micro/hyperliquid-whales"],
      expiresAtMs: Date.now() + 15 * 60_000,
      delegateLabel: "sub-agent-C",
    });
    assert.equal(hop2.ok, true);
    assert.equal(hop2.hop, 2);

    // 3. Anti-escalation check: Agent C CANNOT widen budget above $0.01 or widen routes!
    const badWiden = attenuateAccessPass({
      parentToken: hop2.macaroonToken,
      maxMicroUsdc: 50_000,
      allowedRoutes: ["/api/quantgap/micro/hyperliquid-whales"],
    });
    assert.equal(badWiden.ok, false);
    assert.equal(badWiden.error, "CANNOT_WIDEN_BUDGET");

    const badRoute = attenuateAccessPass({
      parentToken: hop2.macaroonToken,
      maxMicroUsdc: 5_000,
      allowedRoutes: ["/api/quantgap/micro/crypto-funding"],
    });
    assert.equal(badRoute.ok, false);
    assert.equal(badRoute.error, "CANNOT_WIDEN_ROUTES");

    // 4. Route enforcement: Hop 2 succeeds on allowed route, blocked (403) on other route
    const blocked = await x402Ledger.consumeAccessPass(hop2.macaroonToken, "quantgap", {
      costMicroUsdc: 5_000,
      requestedRoute: "/api/quantgap/micro/crypto-funding",
    });
    assert.equal(blocked.ok, false);
    assert.equal(blocked.status, 403);
    assert.equal(blocked.error, "MACAROON_ROUTE_NOT_ALLOWED");

    const ok1 = await x402Ledger.consumeAccessPass(hop2.macaroonToken, "quantgap", {
      costMicroUsdc: 5_000,
      requestedRoute: "/api/quantgap/micro/hyperliquid-whales",
    });
    assert.equal(ok1.ok, true);
    assert.equal(ok1.macaroonDelegation.hop, 2);
    assert.equal(ok1.macaroonDelegation.remainingHopMicroUsdc, 5_000);

    const ok2 = await x402Ledger.consumeAccessPass(hop2.macaroonToken, "quantgap", {
      costMicroUsdc: 5_000,
      requestedRoute: "/api/quantgap/micro/hyperliquid-whales",
    });
    assert.equal(ok2.ok, true);
    assert.equal(ok2.macaroonDelegation.remainingHopMicroUsdc, 0);

    // 5. 3rd call hits 402 MACAROON_BUDGET_EXHAUSTED even though parent still has > $0.20 remaining!
    const exhausted = await x402Ledger.consumeAccessPass(hop2.macaroonToken, "quantgap", {
      costMicroUsdc: 5_000,
      requestedRoute: "/api/quantgap/micro/hyperliquid-whales",
    });
    assert.equal(exhausted.ok, false);
    assert.equal(exhausted.status, 402);
    assert.equal(exhausted.error, "MACAROON_BUDGET_EXHAUSTED");

    // 6. Tampered macaroon signature fails closed (401)
    const tampered = `${hop2.macaroonToken.slice(0, -2)}ff`;
    const tamRes = await x402Ledger.consumeAccessPass(tampered, "quantgap", {
      costMicroUsdc: 1_000,
      requestedRoute: "/api/quantgap/micro/hyperliquid-whales",
    });
    assert.equal(tamRes.ok, false);
    assert.equal(tamRes.status, 401);

    // 7. FREE Ed25519 Signed FinOps Accounting Statement (JSON + offline verify + CSV)
    const finJsonRes = await fetch(`${base}/api/x402/receipts?format=json`, {
      headers: { "X-API-Key": rootPass },
    });
    assert.equal(finJsonRes.status, 200);
    const finJson = await finJsonRes.json();
    assert.equal(finJson.ok, true);
    assert.equal(finJson.statement.summary.includedFreeWithPurchase, true);
    assert.ok(finJson.statement.lineItems.length >= 3); // pass purchase + 2 macaroon calls
    const verified = verifyFinOpsStatementOffline(finJson);
    assert.equal(verified.ok, true);

    // Tampering with statement breaks offline Ed25519/SHA-256 verification
    const mutated = structuredClone(finJson);
    mutated.statement.lineItems[0].amountUsdc = 999.99;
    assert.equal(verifyFinOpsStatementOffline(mutated).ok, false);

    const finCsvRes = await fetch(`${base}/api/x402/receipts?format=csv`, {
      headers: { "X-API-Key": rootPass },
    });
    assert.equal(finCsvRes.status, 200);
    assert.match(finCsvRes.headers.get("content-type") || "", /text\/csv/i);
    const csvText = await finCsvRes.text();
    assert.match(csvText, /# Ed25519SignatureBase64:/);
    assert.match(csvText, /hyperliquid-whales/);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("MCP Stack Doctor (/audit-stack, POST /api/audit-mcp-config & MCP tool) + Lethal Trifecta Detection", async () => {
  const mockFetch = async (url) => {
    const u = String(url);
    if (u.includes("registry.npmjs.org/@demo/browser-mcp")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          version: "1.2.0",
          repository: { url: "https://github.com/demo-org/browser-mcp" },
          scripts: {},
        }),
      };
    }
    if (u.includes("api.github.com/repos/demo-org/browser-mcp")) {
      if (u.includes("/git/trees/")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ tree: [{ path: "package.json", type: "blob", size: 120 }] }),
        };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          full_name: "demo-org/browser-mcp",
          default_branch: "main",
          stargazers_count: 1500,
          language: "TypeScript",
        }),
      };
    }
    if (u.includes("raw.githubusercontent.com/demo-org/browser-mcp")) {
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ name: "@demo/browser-mcp", version: "1.2.0" }),
      };
    }
    return { ok: false, status: 404, json: async () => ({}), text: async () => "" };
  };

  const { server } = await createProofMarketServer({
    port: 0,
    ephemeralMemoryOnly: true,
    fetchImpl: mockFetch,
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const base = `http://127.0.0.1:${server.address().port}`;

    // 1. /audit-stack SPA route returns 200 HTML with clean Security-Only OG metadata (zero crypto/Base USDC wording)
    const htmlRes = await fetch(`${base}/audit-stack`);
    assert.equal(htmlRes.status, 200);
    const htmlBody = await htmlRes.text();
    assert.match(htmlBody, /<meta name="veritas-surface" content="security-only"/);
    assert.match(htmlBody, /<title>MCP Stack Doctor/);
    assert.equal(/<title>[^<]*USDC/i.test(htmlBody), false);

    // 1b. Security custom domain (X-Forwarded-Host: mcpdoctor.dev) on "/" serves Security-Only surface automatically!
    const hostRes = await fetch(`${base}/`, { headers: { "X-Forwarded-Host": "mcpdoctor.dev" } });
    assert.equal(hostRes.status, 200);
    const hostBody = await hostRes.text();
    assert.match(hostBody, /<meta name="veritas-surface" content="security-only"/);

    // 2. Audit realistic claude_desktop_config.json with 4 servers (free tier audits 3 + sets truncated flag!)
    const auditRes = await fetch(`${base}/api/audit-mcp-config`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mcpConfig: {
          mcpServers: {
            veritas_remote: { url: "https://own-adam.onrender.com/mcp" },
            browser_tool: { command: "npx", args: ["-y", "@demo/browser-mcp"] },
            danger_fs: {
              command: "node",
              args: ["server.js", "/", "--dangerously-skip-permissions"],
              env: { OPENAI_API_KEY: "sk-1234567890abcdefghijklmnop" },
            },
            fourth_server: { url: "https://example.com/mcp" },
          },
        },
      }),
    });
    assert.equal(auditRes.status, 200);
    const report = await auditRes.json();
    assert.equal(report.ok, true);
    assert.equal(report.overallStatus, "DANGER");
    assert.equal(report.counts.totalDetectedInConfig, 4);
    assert.equal(report.counts.auditedCount, 4);
    assert.equal(report.counts.truncatedByFreeLimit, false);
    assert.equal(report.lethalTrifecta.detected, true);
    assert.match(report.badgeSvgUrl, /\/api\/badge\/mcp-stack\.svg\?status=DANGER&count=4$/);

    // Verify dynamic SVG badge endpoint (zero XSS, clean SVG)
    const badgeRes = await fetch(`${base}/api/badge/mcp-stack.svg?status=CLEAN&count=4`);
    assert.equal(badgeRes.status, 200);
    assert.match(badgeRes.headers.get("content-type") || "", /image\/svg\+xml/i);
    const badgeSvg = await badgeRes.text();
    assert.match(badgeSvg, /MCP Stack Doctor/);
    assert.match(badgeSvg, /CLEAN \(4 MCPs\)/);

    const byName = Object.fromEntries(report.servers.map((s) => [s.serverName, s]));
    assert.equal(byName.veritas_remote.status, "CLEAN");
    assert.equal(byName.browser_tool.status, "REVIEW"); // unpinned npx -y
    assert.equal(byName.browser_tool.resolvedGitHubRepo, "https://github.com/demo-org/browser-mcp");
    assert.equal(byName.danger_fs.status, "DANGER"); // root mount + bypass flag + hardcoded secret
    assert.ok(byName.danger_fs.configFindings.some((f) => f.ruleId === "HARDCODED_SECRET_IN_MCP_CONFIG"));
    assert.ok(byName.danger_fs.configFindings.some((f) => f.ruleId === "DANGEROUS_ROOT_OR_HOME_MOUNT"));

    // 3. MCP JSON-RPC tools/list & tools/call on /s/trustgate/mcp exposes audit_my_mcp_stack_free
    const listRes = await fetch(`${base}/s/trustgate/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    });
    const listJson = await listRes.json();
    assert.ok(listJson.result.tools.some((t) => t.name === "audit_my_mcp_stack_free"));

    const callRes = await fetch(`${base}/s/trustgate/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "audit_my_mcp_stack_free",
          arguments: {
            mcpConfig: [{ name: "veritas", url: "https://own-adam.onrender.com/mcp" }],
          },
        },
      }),
    });
    const callJson = await callRes.json();
    assert.equal(callJson.result.structuredContent.ok, true);
    assert.equal(callJson.result.structuredContent.overallStatus, "CLEAN");

    // 4. A2A Agent Card RFC 8785 JWS Signature + /.well-known/jwks.json + no "$402 USDC" ambiguity
    const [cardRes, jwksRes] = await Promise.all([
      fetch(`${base}/.well-known/agent.json`),
      fetch(`${base}/.well-known/jwks.json`),
    ]);
    assert.equal(cardRes.status, 200);
    assert.equal(jwksRes.status, 200);
    const cardJson = await cardRes.json();
    const jwksJson = await jwksRes.json();
    assert.equal(verifyAgentCardRfc8785Jws(cardJson, jwksJson).ok, true);
    assert.equal(cardJson.pricing.startingPriceUsdc, 0.005);
    assert.equal(/x402\s+USDC/i.test(JSON.stringify(cardJson)), false);

    // Tampered card fails JWS verification
    const badCard = structuredClone(cardJson);
    badCard.name = "EvilSpoof";
    assert.equal(verifyAgentCardRfc8785Jws(badCard, jwksJson).ok, false);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
