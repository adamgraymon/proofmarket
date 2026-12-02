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

  record(metricName, { isOperatorTest = false, scannedTarget = null } = {}) {
    const field = isOperatorTest ? "operatorTests" : metricName;
    if (!(field in this.memory)) this.memory[field] = 0;
    this.memory[field] += 1;

    if (scannedTarget && !isOperatorTest) {
      const clean = String(scannedTarget).slice(0, 180);
      this.recentScannedTargets.unshift({ target: clean, at: new Date().toISOString() });
      if (this.recentScannedTargets.length > 15) this.recentScannedTargets.length = 15;
    }

    if (activePersistenceBackend() === "upstash-redis") {
      runUpstashCommandWithMeta(["HINCRBY", REDIS_METRICS_KEY, field, 1], { fetchImpl: this.fetchImpl })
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
      .filter(([k]) => k !== "operatorTests" && !k.startsWith("store:"))
      .reduce((acc, [, v]) => acc + Number(v || 0), 0);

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
      counters: globalCounters,
      byStore,
      recentScannedTargets: this.recentScannedTargets,
    };
  }
}
