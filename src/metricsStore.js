/**
 * Privacy-preserving persistent telemetry for ProofMarket (`proofmarket:metrics:v1`).
 * Tracks counts only (no IPs or PII stored in Redis). Falls back to memory when Redis is unset.
 */

import { activePersistenceBackend, runUpstashCommand, runUpstashCommandWithMeta } from "./redisStore.js";

const REDIS_METRICS_KEY = "proofmarket:metrics:v1";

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
      .filter(([k]) => k !== "operatorTests" && k !== "paidUsdcMicroUnits" && !k.startsWith("store:"))
      .reduce((acc, [, v]) => acc + Number(v || 0), 0);

    const totalUsdcSettled = Number(((Number(counters.paidUsdcMicroUnits || 0)) / 1e6).toFixed(6));

    const byStore = {};
    for (const [k, v] of Object.entries(counters)) {
      const m = k.match(/^store:([a-z0-9_-]+):(mcp|a2a|views)$/i);
      if (m) {
        const [, handle, kind] = m;
        if (!byStore[handle]) byStore[handle] = { mcp: 0, a2a: 0, views: 0 };
        byStore[handle][kind] = Number(v || 0);
      }
    }

    const globalCounters = Object.fromEntries(
      Object.entries(counters).filter(([k]) => !k.startsWith("store:"))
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
      counters: globalCounters,
      byStore,
      recentScannedTargets: this.recentScannedTargets,
    };
  }
}
