/**
 * Privacy-preserving persistent telemetry for ProofMarket (`proofmarket:metrics:v1`).
 * Tracks counts only (no IPs or PII stored in Redis). Falls back to memory when Redis is unset.
 */

import { activePersistenceBackend, runUpstashCommand, runUpstashCommandWithMeta } from "./redisStore.js";

const REDIS_METRICS_KEY = "proofmarket:metrics:v1";

const ALLOWED_PAYWALL_ROUTES = new Set([
  "crypto-funding",
  "hyperliquid-whales",
  "x402-fulfill",
  "mcp-buy",
  "other",
]);

export function classifyUserAgentBucket(rawUa = "") {
  const ua = String(rawUa || "").trim();
  if (!ua) return "empty";
  const low = ua.toLowerCase();
  if (low.includes("scoutscore")) return "scoutscore";
  if (low.includes("x402scan")) return "x402scan";
  if (low.includes("coinbase") || low.includes("cdp") || low.includes("bazaar")) return "coinbase-bazaar";
  if (low.includes("quantgap-sdk")) return "quantgap-sdk";
  if (low.includes("quantgap-agentkit")) return "quantgap-agentkit";
  if (low.includes("x402")) return "x402-client";
  if (low.includes("agentkit") || low.includes("eliza")) return "agent-framework";
  if (low.includes("modelcontextprotocol") || low.includes("mcp")) return "mcp-client";
  if (low.includes("glama") || low.includes("smithery") || low.includes("pulsemcp")) return "mcp-directory";
  if (low.includes("python-httpx") || low.includes("httpx")) return "python-httpx";
  if (low.includes("python-requests")) return "python-requests";
  if (low.includes("python-urllib") || low.includes("urllib")) return "python-urllib";
  if (low.includes("aiohttp")) return "python-aiohttp";
  if (low.includes("curl/")) return "curl";
  if (low.includes("undici") || low.includes("node-fetch") || low === "node") return "node-fetch";
  if (low.includes("axios")) return "axios";
  if (low.includes("go-http-client")) return "go-http-client";
  if (low.includes("cloudflare")) return "cloudflare-worker";
  if (low.includes("bot") || low.includes("crawler") || low.includes("spider") || low.includes("scanner")) {
    return "bot-crawler";
  }
  if (low.includes("mozilla/") && (low.includes("chrome/") || low.includes("safari/") || low.includes("firefox/"))) {
    return "browser";
  }
  const token = low.split(/[\s/;()]+/)[0].replace(/[^a-z0-9_-]/g, "").slice(0, 20);
  if (token.length >= 2 && token !== "__proto__" && token !== "constructor" && token !== "prototype") {
    return token;
  }
  return "other-agent";
}

function sanitizePaywallRoute(route) {
  const clean = String(route || "other").trim().toLowerCase();
  return ALLOWED_PAYWALL_ROUTES.has(clean) ? clean : "other";
}

function sanitizePaywallReason(reason) {
  const clean = String(reason || "NO_PAYMENT_HEADER")
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9_]/g, "_")
    .slice(0, 40);
  return clean || "OTHER";
}

const DEFAULT_COUNTERS = Object.freeze([
  "storefrontViews",
  "scannerViews",
  "repoScans",
  "translatorViews",
  "crossAiTranslations",
  "deepAuditRequests",
  "extensionsCatalogReads",
  "directoryReads",
  "mcpRequests",
  "a2aRequests",
  "storesCreated",
  "productsPublished",
  "quantgapFreePulseCalls",
  "quantgapGapRadarCalls",
  "quantgapHallOfProofCalls",
  "quantgapSampleUnlockedViews",
  "x402PaywallHits",
  "x402PaywallHitsMcp",
  "paidOrdersCount",
  "passRedemptionsCount",
  "paidUsdcMicroUnits",
  "operatorTests",
]);

export class ProofMarketMetricsStore {
  constructor({ fetchImpl = fetch } = {}) {
    this.fetchImpl = fetchImpl;
    this.memory = Object.fromEntries(DEFAULT_COUNTERS.map((k) => [k, 0]));
    this.writeErrors = 0;
    this.lastWriteErrorCode = null;
    this.startedAt = new Date().toISOString();
    this.recentScannedTargets = [];
    this.recent402Attempts = [];
    this.customUaBuckets = new Set();
  }

  recordX402PaywallHit({
    route = "other",
    method = "GET",
    reason = "NO_PAYMENT_HEADER",
    hadPaymentHeader = false,
    userAgent = "",
    isOperatorTest = false,
    isMcp = false,
  } = {}) {
    this.record(isMcp ? "x402PaywallHitsMcp" : "x402PaywallHits", { isOperatorTest });
    if (isOperatorTest) return;

    const cleanRoute = sanitizePaywallRoute(route);
    const cleanMethod = String(method || "GET").toUpperCase() === "POST" ? "POST" : "GET";
    const cleanReason = sanitizePaywallReason(reason);
    const attemptKind = hadPaymentHeader ? "with_payment_header" : "quote_probe_only";
    let uaBucket = classifyUserAgentBucket(userAgent);
    if (this.customUaBuckets.size >= 30 && !this.customUaBuckets.has(uaBucket)) {
      uaBucket = "other-agent";
    } else {
      this.customUaBuckets.add(uaBucket);
    }

    this.recent402Attempts.unshift({
      at: new Date().toISOString(),
      route: cleanRoute,
      method: cleanMethod,
      reason: cleanReason,
      hadPaymentHeader: Boolean(hadPaymentHeader),
      userAgentBucket: uaBucket,
    });
    if (this.recent402Attempts.length > 20) this.recent402Attempts.length = 20;

    const subFields = [
      `paywall402:route:${cleanRoute}`,
      `paywall402:method:${cleanMethod}`,
      `paywall402:reason:${cleanReason}`,
      `paywall402:attempt:${attemptKind}`,
      `paywall402:ua:${uaBucket}`,
    ];
    for (const sf of subFields) {
      this.record(sf, { isOperatorTest: false });
    }
  }

  record(metricName, { isOperatorTest = false, scannedTarget = null, incrementBy = 1 } = {}) {
    const field = isOperatorTest ? "operatorTests" : metricName;
    const delta = isOperatorTest ? 1 : Math.max(1, Math.round(Number(incrementBy) || 1));
    if (!(field in this.memory)) this.memory[field] = 0;
    this.memory[field] += delta;

    if (scannedTarget && !isOperatorTest) {
      const clean = String(scannedTarget).slice(0, 180);
      this.recentScannedTargets.unshift({ target: clean, at: new Date().toISOString() });
      if (this.recentScannedTargets.length > 15) this.recentScannedTargets.length = 15;
    }

    if (activePersistenceBackend() === "upstash-redis") {
      runUpstashCommandWithMeta(["HINCRBY", REDIS_METRICS_KEY, field, delta], { fetchImpl: this.fetchImpl })
        .then((res) => {
          if (!res.ok) {
            this.writeErrors += 1;
            this.lastWriteErrorCode = res.errorCode;
          }
        })
        .catch(() => {
          this.writeErrors += 1;
          this.lastWriteErrorCode = "UNEXPECTED_ERROR";
        });
    }
  }

  async snapshot() {
    const backend = activePersistenceBackend();
    const counters = { ...this.memory };
    if (backend === "upstash-redis") {
      try {
        const flat = await runUpstashCommand(["HGETALL", REDIS_METRICS_KEY], { fetchImpl: this.fetchImpl });
        if (Array.isArray(flat)) {
          for (let i = 0; i + 1 < flat.length; i += 2) {
            const key = String(flat[i]);
            const val = Number(flat[i + 1]);
            if (Number.isFinite(val)) {
              counters[key] = Math.max(counters[key] || 0, val);
            }
          }
        }
      } catch {
        /* keep in-memory counts */
      }
    }
    const totalActivity = Object.entries(counters)
      .filter(
        ([k]) =>
          k !== "operatorTests" &&
          k !== "paidUsdcMicroUnits" &&
          !k.startsWith("store:") &&
          !k.startsWith("paywall402:")
      )
      .reduce((acc, [, v]) => acc + Number(v || 0), 0);

    const totalUsdcSettled = Number(((Number(counters.paidUsdcMicroUnits || 0)) / 1e6).toFixed(6));

    const byStore = {};
    const x402PaywallBreakdown = {
      byRoute: {},
      byMethod: {},
      byReason: {},
      byAttemptType: {},
      byUserAgent: {},
      recentAttempts: this.recent402Attempts,
    };
    for (const [k, v] of Object.entries(counters)) {
      const m = k.match(/^store:([a-z0-9_-]+):(mcp|a2a|views)$/i);
      if (m) {
        const [, handle, kind] = m;
        if (!byStore[handle]) byStore[handle] = { mcp: 0, a2a: 0, views: 0 };
        byStore[handle][kind] = Number(v || 0);
        continue;
      }
      const p = k.match(/^paywall402:(route|method|reason|attempt|ua):([a-z0-9_-]+)$/i);
      if (p) {
        const [, dim, bucket] = p;
        const count = Number(v || 0);
        if (dim === "route") x402PaywallBreakdown.byRoute[bucket] = count;
        else if (dim === "method") x402PaywallBreakdown.byMethod[bucket] = count;
        else if (dim === "reason") x402PaywallBreakdown.byReason[bucket] = count;
        else if (dim === "attempt") x402PaywallBreakdown.byAttemptType[bucket] = count;
        else if (dim === "ua") x402PaywallBreakdown.byUserAgent[bucket] = count;
      }
    }

    const globalCounters = Object.fromEntries(
      Object.entries(counters).filter(([k]) => !k.startsWith("store:") && !k.startsWith("paywall402:"))
    );

    return {
      ok: true,
      storage: backend,
      writeErrors: this.writeErrors,
      lastWriteErrorCode: this.lastWriteErrorCode,
      startedAt: this.startedAt,
      totalExternalActions: totalActivity,
      revenueSummary: {
        paidOrdersCount: Number(counters.paidOrdersCount || 0),
        passRedemptionsCount: Number(counters.passRedemptionsCount || 0),
        totalUsdcSettled,
      },
      conversionFunnel: {
        freePulseCalls: Number(counters.quantgapFreePulseCalls || 0),
        gapRadarCalls: Number(counters.quantgapGapRadarCalls || 0),
        sampleUnlockedViews: Number(counters.quantgapSampleUnlockedViews || 0),
        x402PaywallHitsRest: Number(counters.x402PaywallHits || 0),
        x402PaywallHitsMcp: Number(counters.x402PaywallHitsMcp || 0),
        paidOrdersCount: Number(counters.paidOrdersCount || 0),
        passRedemptionsCount: Number(counters.passRedemptionsCount || 0),
      },
      x402PaywallBreakdown,
      counters: globalCounters,
      byStore,
      recentScannedTargets: this.recentScannedTargets,
    };
  }
}
