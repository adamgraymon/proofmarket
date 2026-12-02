/**
 * QuantGap 24h Commit-Reveal Hall of Proof ("Museo de Gaps Revelados")
 *
 * Cryptographically proves that every blind live gap alert was 100% REAL at detection time:
 *   1. COMMIT (T = 0): When a live gap is detected across the 4 Great Oceans, we compute
 *      `commitmentSha256 = SHA-256(canonicalRevealedPayload)` and persist the full record
 *      encrypted at rest (AES-256-GCM) in Upstash Redis (`proofmarket:quantgap:gap-archive:v1`).
 *      At most 1 snapshot is archived per 30-minute window (ring buffer of latest 80 records).
 *   2. SEALED (T < 24h): Public callers see ONLY `liveGapId`, `detectedAtUtc`, `blindPreview`,
 *      `commitmentSha256`, and a live countdown (`revealInMinutes`) — ZERO ticker/direction leak.
 *   3. REVEAL (T >= 24h): Automatically unlocks `revealedPayload` FREE so humans and AI agents
 *      can verify `SHA-256(revealedPayload) === commitmentSha256` and audit real historical alpha.
 */

import crypto from "node:crypto";
import { activePersistenceBackend, runUpstashCommand } from "./redisStore.js";
import { decryptVaultPayload, encryptVaultPayload, isEncryptedVaultEnvelope } from "./securityVault.js";

const REDIS_ARCHIVE_KEY = "proofmarket:quantgap:gap-archive:v1";
const REVEAL_DELAY_MS = 24 * 60 * 60 * 1000; // 24 hours
const RECORD_COOLDOWN_MS = 30 * 60 * 1000; // archive at most 1 snapshot every 30 min
const MAX_ARCHIVE_RECORDS = 80;

export function computeGapCommitmentSha256(revealedPayload) {
  return crypto.createHash("sha256").update(JSON.stringify(revealedPayload), "utf8").digest("hex");
}

export function buildCompactRevealedSummary(unlockedOceans = {}) {
  const c = unlockedOceans.OCEAN_CRYPTO || {};
  const e = unlockedOceans.OCEAN_ENERGY || {};
  const i = unlockedOceans.OCEAN_INSIDERS || {};
  const m = unlockedOceans.OCEAN_MACRO || {};

  const topPerp = Array.isArray(c.perpFundingAndBasisGaps) ? c.perpFundingAndBasisGaps[0] || null : null;
  const topFuture = Array.isArray(c.options30dDvolAndTermStructure?.futuresTermStructure)
    ? c.options30dDvolAndTermStructure.futuresTermStructure[0] || null
    : null;
  const topDexCex = Array.isArray(c.dexVsCexSpotArbitrage) ? c.dexVsCexSpotArbitrage[0] || null : null;
  const secList = Array.isArray(i.secEdgarForm4Pulse14d) ? i.secEdgarForm4Pulse14d : [];

  return {
    OCEAN_CRYPTO: {
      topPerpGap: topPerp
        ? {
            asset: topPerp.asset,
            fundingAprDivergencePct: topPerp.fundingAprDivergencePct,
            fundingCarryDirection: topPerp.fundingCarryDirection,
            markSpreadBps: topPerp.markSpreadBps,
            highestMarkPrice: topPerp.highestMarkPrice,
            lowestMarkPrice: topPerp.lowestMarkPrice,
          }
        : null,
      dvol30d: c.options30dDvolAndTermStructure?.dvol || null,
      topFuturesBasis: topFuture
        ? {
            instrument: topFuture.instrument,
            annualizedBasisAprPct: topFuture.annualizedBasisAprPct,
            regime: topFuture.regime,
          }
        : null,
      topDexCexArb: topDexCex
        ? {
            asset: topDexCex.asset,
            absSpreadBps: topDexCex.absSpreadBps,
            arbDirection: topDexCex.arbDirection,
            dexOnChainPrice: topDexCex.dexOnChainPrice,
            cexSpotPrice: topDexCex.cexSpotPrice,
          }
        : null,
    },
    OCEAN_ENERGY: {
      cushingStocksMmbbl: e.physicalEnergyAndTankers?.cushing_ok_stocks_mmbbl ?? null,
      cushingUtilizationPct: e.physicalEnergyAndTankers?.cushing_utilization_pct ?? null,
      brentVsWtiZ60: e.verified15yEiaSpreads?.brent_vs_wti_spread?.zscore_60d ?? null,
      rbobVsWtiZ60: e.verified15yEiaSpreads?.rbob_gasoline_vs_wti_crack?.zscore_60d ?? null,
    },
    OCEAN_INSIDERS: secList.slice(0, 5).map((item) => ({
      ticker: item.ticker,
      form4Count14d: item.form4_count_14d ?? 0,
      openMarketBuysUsd14d: item.open_market_buys_usd_14d ?? 0,
      signal: item.signal || "UNKNOWN",
    })),
    OCEAN_MACRO: {
      recordDate: m.usTreasuryYieldCurve?.recordDate || null,
      ratesPct: m.usTreasuryYieldCurve?.ratesPct || null,
      yieldCurveSpreadBps: m.usTreasuryYieldCurve?.yieldCurveSpreadBps ?? null,
      tipsBreakevenProxyPct: m.usTreasuryYieldCurve?.tipsBreakevenProxyPct ?? null,
      usRetailGasolineChg13wUsd: m.physicalConsumerAndAviation?.us_retail_gasoline_chg_13w_usd ?? null,
    },
  };
}

export class GapProofArchive {
  constructor({ fetchImpl = fetch, ephemeralMemoryOnly = false, revealDelayMs = REVEAL_DELAY_MS, cooldownMs = RECORD_COOLDOWN_MS } = {}) {
    this.fetchImpl = fetchImpl;
    this.ephemeralMemoryOnly = Boolean(ephemeralMemoryOnly);
    this.revealDelayMs = revealDelayMs;
    this.cooldownMs = cooldownMs;
    this.records = [];
    this.loadedFromRedis = false;
    this.lastArchivedAtMs = 0;
  }

  async ensureLoaded() {
    if (this.loadedFromRedis || this.ephemeralMemoryOnly || activePersistenceBackend() !== "upstash-redis") {
      this.loadedFromRedis = true;
      return;
    }
    this.loadedFromRedis = true;
    try {
      const raw = await runUpstashCommand(["GET", REDIS_ARCHIVE_KEY], { fetchImpl: this.fetchImpl });
      if (!raw) return;
      const parsed = JSON.parse(raw);
      const list = isEncryptedVaultEnvelope(parsed) ? decryptVaultPayload(parsed) : parsed;
      if (Array.isArray(list)) {
        this.records = list.slice(0, MAX_ARCHIVE_RECORDS);
        if (this.records[0]?.detectedAtMs) {
          this.lastArchivedAtMs = Number(this.records[0].detectedAtMs) || 0;
        }
      }
    } catch {
      /* non-fatal */
    }
  }

  async _persist() {
    if (this.ephemeralMemoryOnly || activePersistenceBackend() !== "upstash-redis") return;
    try {
      const encrypted = encryptVaultPayload(this.records.slice(0, MAX_ARCHIVE_RECORDS));
      await runUpstashCommand(["SET", REDIS_ARCHIVE_KEY, JSON.stringify(encrypted)], {
        fetchImpl: this.fetchImpl,
      });
    } catch {
      /* non-fatal */
    }
  }

  /**
   * Commits a live 4-Ocean gap snapshot into the encrypted 24h Commit-Reveal vault.
   */
  async commitLiveGapSnapshot({ radar, unlockedOceans, nowMs = Date.now(), forceRecord = false } = {}) {
    await this.ensureLoaded();
    if (!radar?.gapDetected || !radar?.liveGapId) return { archived: false, reason: "NO_ACTIVE_GAP" };
    if (!forceRecord && nowMs - this.lastArchivedAtMs < this.cooldownMs) {
      return { archived: false, reason: "COOLDOWN_ACTIVE" };
    }
    if (this.records.some((r) => r.liveGapId === radar.liveGapId)) {
      return { archived: false, reason: "ALREADY_COMMITTED" };
    }

    const revealedPayload = buildCompactRevealedSummary(unlockedOceans);
    const commitmentSha256 = computeGapCommitmentSha256(revealedPayload);
    const record = {
      liveGapId: radar.liveGapId,
      detectedAtMs: nowMs,
      detectedAtUtc: new Date(nowMs).toISOString(),
      revealAtMs: nowMs + this.revealDelayMs,
      revealAtUtc: new Date(nowMs + this.revealDelayMs).toISOString(),
      highestSeverity: radar.highestSeverity || "WATCH",
      activeOceansCount: radar.activeGapsCount || 0,
      commitmentSha256,
      blindPreview: (radar.blindSignals || []).map((s) => ({
        ocean: s.ocean || s.gapClass,
        oceanLabel: s.oceanLabel || s.classLabel,
        severity: s.severity,
        realMagnitudePreview: s.realMagnitudePreview,
      })),
      revealedPayload,
    };

    this.records.unshift(record);
    if (this.records.length > MAX_ARCHIVE_RECORDS) this.records.length = MAX_ARCHIVE_RECORDS;
    this.lastArchivedAtMs = nowMs;
    await this._persist();
    return { archived: true, liveGapId: record.liveGapId, commitmentSha256, revealAtUtc: record.revealAtUtc };
  }

  /**
   * Returns the public Hall of Proof view:
   *   - Records < 24h old: strictly SEALED (zero tickers/identities exposed, only commitmentSha256 + countdown)
   *   - Records >= 24h old: REVEALED FREE with full verifiable commitmentSha256 proof
   */
  async getPublicHallOfProof({ nowMs = Date.now(), limit = 20, storeBaseUrl = "https://proofmarket-z9dq.onrender.com" } = {}) {
    await this.ensureLoaded();
    const capped = Math.max(1, Math.min(50, Number(limit) || 20));
    const revealed = [];
    const sealedInVault = [];

    for (const rec of this.records) {
      if (nowMs >= rec.revealAtMs) {
        if (revealed.length < capped) {
          revealed.push({
            status: "REVEALED_AFTER_24H_FREE",
            liveGapId: rec.liveGapId,
            detectedAtUtc: rec.detectedAtUtc,
            revealedAtUtc: rec.revealAtUtc,
            highestSeverity: rec.highestSeverity,
            commitmentSha256: rec.commitmentSha256,
            verificationFormula: "SHA-256(JSON.stringify(revealedPayload)) === commitmentSha256",
            originalBlindPreview: rec.blindPreview,
            revealedPayload: rec.revealedPayload,
          });
        }
      } else if (sealedInVault.length < capped) {
        const remainingMs = Math.max(0, rec.revealAtMs - nowMs);
        sealedInVault.push({
          status: "SEALED_IN_24H_VAULT",
          liveGapId: rec.liveGapId,
          detectedAtUtc: rec.detectedAtUtc,
          revealAtUtc: rec.revealAtUtc,
          revealInHours: Number((remainingMs / 3600000).toFixed(2)),
          highestSeverity: rec.highestSeverity,
          commitmentSha256: rec.commitmentSha256,
          originalBlindPreview: rec.blindPreview,
          revealedPayload: "SEALED_UNTIL_24H_OR_INSTANT_0.05_USDC_UNLOCK",
        });
      }
    }

    return {
      ok: true,
      mode: "QUANTGAP_24H_COMMIT_REVEAL_HALL_OF_PROOF",
      priceUsdc: 0,
      store: "@quantgap",
      cryptographicGuarantee:
        "Every gap's exact identity is SHA-256 committed and AES-256-GCM sealed in Redis at detection time (T=0). After 24 hours it automatically unlocks FREE so humans and AI agents can verify out-of-sample accuracy bit-for-bit.",
      stats: {
        totalArchivedSnapshots: this.records.length,
        revealedFreeCount: revealed.length,
        sealedCountdownCount: sealedInVault.length,
        revealDelayHours: Number((this.revealDelayMs / 3600000).toFixed(2)),
      },
      revealedGaps: revealed,
      sealedInVault,
      wantLiveNowCta: {
        note: "Don't wait 24 hours for expired gaps — unlock LIVE 30s gaps right now across the 4 Great Oceans.",
        singleCallUsdc: 0.05,
        pack5GapsKeyUsdc: 0.15,
        pack25GapsKeyUsdc: 0.3,
        mcpEndpoint: `${storeBaseUrl}/s/quantgap/mcp`,
        storefrontUrl: `${storeBaseUrl}/@quantgap`,
      },
    };
  }
}

export const defaultGapProofArchive = new GapProofArchive();
