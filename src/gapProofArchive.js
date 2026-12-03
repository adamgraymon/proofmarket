/**
 * QuantGap Horizon-Aware Commit-Reveal Hall of Proof (v0.7.2)
 *
 * Each Great Ocean is cryptographically committed (SHA-256) and AES-256-GCM sealed at T=0,
 * and ONLY auto-reveals FREE once its real trading horizon has expired (too late to enter):
 *   - OCEAN_CRYPTO   : 24 hours (1 day)   — 30s perp funding / IV / DEX-CEX fast-gaps
 *   - OCEAN_INSIDERS : 21 days  (504h)    — SEC EDGAR Form 4 14d insider clusters
 *   - OCEAN_ENERGY   : 30 days  (720h)    — Physical Cushing roof shadow, VLCC tankers & 15y EIA (16-20d hold)
 *   - OCEAN_MACRO    : 45 days  (1080h)   — U.S. Treasury monthly yield curve, TIPS & 13w retail cycle
 *
 * Zero live alpha is EVER leaked early; every Ocean gets its own independent SHA-256 commitment
 * and countdown timer so humans and AI agents can audit expired signals bit-for-bit.
 */

import crypto from "node:crypto";
import { activePersistenceBackend, runUpstashCommand } from "./redisStore.js";
import { decryptVaultPayload, encryptVaultPayload, isEncryptedVaultEnvelope } from "./securityVault.js";

const REDIS_ARCHIVE_KEY = "proofmarket:quantgap:gap-archive:v3";
const RECORD_COOLDOWN_MS = 30 * 60 * 1000; // archive at most 1 snapshot per 30 min
const MAX_ARCHIVE_RECORDS = 80;
const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

export const OCEAN_REVEAL_HORIZONS = Object.freeze({
  OCEAN_CRYPTO: {
    ocean: "OCEAN_CRYPTO",
    label: "🌊 Ocean 1 · Crypto & Derivatives",
    horizonClass: "FAST_INTRADAY",
    revealDelayMs: 1 * DAY_MS,
    revealDelayLabel: "24 hours (1 day)",
    rationale: "Perp funding, DVOL & DEX-CEX spreads decay within hours; expired after 24h.",
  },
  OCEAN_INSIDERS: {
    ocean: "OCEAN_INSIDERS",
    label: "🏛️ Ocean 3 · Equities & SEC Insiders",
    horizonClass: "SWING_MULTI_WEEK",
    revealDelayMs: 21 * DAY_MS,
    revealDelayLabel: "21 days",
    rationale: "SEC Form 4 open-market cash clusters play out over 2-3 weeks; locked until day 21.",
  },
  OCEAN_ENERGY: {
    ocean: "OCEAN_ENERGY",
    label: "🛢️ Ocean 2 · Physical Energy & Commodities",
    horizonClass: "PHYSICAL_CYCLE_MONTHLY",
    revealDelayMs: 30 * DAY_MS,
    revealDelayLabel: "30 days",
    rationale: "Cushing storage/roof shadow, VLCC tankers & 15y EIA spreads average 16-20d holds; locked 30 days.",
  },
  OCEAN_MACRO: {
    ocean: "OCEAN_MACRO",
    label: "💵 Ocean 4 · Macro, Treasuries & Retail",
    horizonClass: "MACRO_MONTHLY_CYCLE",
    revealDelayMs: 45 * DAY_MS,
    revealDelayLabel: "45 days",
    rationale: "U.S. Treasury yield curve & retail fuel cycles span full monthly prints; locked 45 days.",
  },
});

export function computeGapCommitmentSha256(revealedPayload) {
  return crypto.createHash("sha256").update(JSON.stringify(revealedPayload), "utf8").digest("hex");
}

export function buildPerOceanRevealedPayloads(unlockedOceans = {}) {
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
      cushingFlow4wMmbbl: e.physicalEnergyAndTankers?.cushing_flow_4w_mmbbl ?? null,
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

function formatRemainingCountdown(ms) {
  const hours = ms / HOUR_MS;
  if (hours >= 48) return `${(hours / 24).toFixed(1)} days`;
  return `${hours.toFixed(1)} hours`;
}

export class GapProofArchive {
  constructor({ fetchImpl = fetch, ephemeralMemoryOnly = false, cooldownMs = RECORD_COOLDOWN_MS, horizonOverrides = null } = {}) {
    this.fetchImpl = fetchImpl;
    this.ephemeralMemoryOnly = Boolean(ephemeralMemoryOnly);
    this.cooldownMs = cooldownMs;
    this.horizons = horizonOverrides || OCEAN_REVEAL_HORIZONS;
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
   * Commits each active Ocean independently with its own horizon-matched reveal timer and SHA-256 commitment.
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

    const perOceanPayloads = buildPerOceanRevealedPayloads(unlockedOceans);
    const oceanEntries = {};

    for (const sig of radar.blindSignals || []) {
      const oc = sig.ocean || sig.gapClass;
      const hSpec = this.horizons[oc];
      if (!hSpec) continue;
      const revealedPayload = perOceanPayloads[oc] ?? null;
      const commitmentSha256 = computeGapCommitmentSha256(revealedPayload);
      oceanEntries[oc] = {
        ocean: oc,
        oceanLabel: sig.oceanLabel || hSpec.label,
        horizonClass: hSpec.horizonClass,
        revealDelayLabel: hSpec.revealDelayLabel,
        revealAtMs: nowMs + hSpec.revealDelayMs,
        revealAtUtc: new Date(nowMs + hSpec.revealDelayMs).toISOString(),
        severity: sig.severity || "WATCH",
        blindPreview: sig.realMagnitudePreview,
        commitmentSha256,
        revealedPayload,
      };
    }

    const record = {
      liveGapId: radar.liveGapId,
      detectedAtMs: nowMs,
      detectedAtUtc: new Date(nowMs).toISOString(),
      highestSeverity: radar.highestSeverity || "WATCH",
      oceanEntries,
    };

    this.records.unshift(record);
    if (this.records.length > MAX_ARCHIVE_RECORDS) this.records.length = MAX_ARCHIVE_RECORDS;
    this.lastArchivedAtMs = nowMs;
    await this._persist();
    return {
      archived: true,
      liveGapId: record.liveGapId,
      committedOceans: Object.fromEntries(
        Object.entries(oceanEntries).map(([k, v]) => [k, { commitmentSha256: v.commitmentSha256, revealAtUtc: v.revealAtUtc }])
      ),
    };
  }

  /**
   * Returns the public Hall of Proof where EACH Ocean unlocks strictly on its own expired horizon:
   *   - Ocean < revealAtMs : SEALED with commitmentSha256 + countdown (zero identity leak)
   *   - Ocean >= revealAtMs: REVEALED FREE with bit-for-bit verifiable SHA-256 proof
   */
  async getPublicHallOfProof({ nowMs = Date.now(), limit = 20, storeBaseUrl = "https://proofmarket-z9dq.onrender.com" } = {}) {
    await this.ensureLoaded();
    const capped = Math.max(1, Math.min(50, Number(limit) || 20));
    const revealed = [];
    const sealedInVault = [];

    for (const rec of this.records) {
      for (const entry of Object.values(rec.oceanEntries || {})) {
        if (nowMs >= entry.revealAtMs) {
          if (revealed.length < capped) {
            revealed.push({
              status: "REVEALED_AFTER_HORIZON_EXPIRED_FREE",
              liveGapId: rec.liveGapId,
              ocean: entry.ocean,
              oceanLabel: entry.oceanLabel,
              horizonClass: entry.horizonClass,
              revealDelayLabel: entry.revealDelayLabel,
              detectedAtUtc: rec.detectedAtUtc,
              revealedAtUtc: entry.revealAtUtc,
              severity: entry.severity,
              commitmentSha256: entry.commitmentSha256,
              verificationFormula: "SHA-256(JSON.stringify(revealedPayload)) === commitmentSha256",
              offlineVerifyCommand: `node -e "import('node:crypto').then(c=>{const p=/* paste revealedPayload JSON */;console.log(c.createHash('sha256').update(JSON.stringify(p),'utf8').digest('hex')==='${entry.commitmentSha256}')})"`,
              originalBlindPreview: entry.blindPreview,
              revealedPayload: entry.revealedPayload,
            });
          }
        } else if (sealedInVault.length < capped) {
          const remainingMs = Math.max(0, entry.revealAtMs - nowMs);
          sealedInVault.push({
            status: "SEALED_LIVE_ALPHA_PROTECTED",
            liveGapId: rec.liveGapId,
            ocean: entry.ocean,
            oceanLabel: entry.oceanLabel,
            horizonClass: entry.horizonClass,
            revealDelayLabel: entry.revealDelayLabel,
            detectedAtUtc: rec.detectedAtUtc,
            revealAtUtc: entry.revealAtUtc,
            revealIn: formatRemainingCountdown(remainingMs),
            revealInHours: Number((remainingMs / HOUR_MS).toFixed(1)),
            severity: entry.severity,
            commitmentSha256: entry.commitmentSha256,
            originalBlindPreview: entry.blindPreview,
            revealedPayload: `SEALED_FOR_${entry.revealDelayLabel.toUpperCase().replace(/[^A-Z0-9]+/g, "_")}_OR_UNLOCK_NOW_0.05_USDC`,
          });
        }
      }
    }

    return {
      ok: true,
      mode: "QUANTGAP_HORIZON_AWARE_COMMIT_REVEAL_HALL_OF_PROOF",
      priceUsdc: 0,
      store: "@quantgap",
      horizonRevealSchedule: Object.values(this.horizons).map((h) => ({
        ocean: h.ocean,
        label: h.label,
        horizonClass: h.horizonClass,
        freeRevealAfter: h.revealDelayLabel,
        rationale: h.rationale,
      })),
      cryptographicGuarantee:
        "Every Ocean's signal is SHA-256 committed and AES-256-GCM sealed at detection time (T=0) and ONLY unlocks free once its real trading horizon has expired (24h Crypto · 21d SEC Insiders · 30d Physical Energy · 45d Macro Treasuries). Zero live alpha is ever revealed early.",
      stats: {
        totalArchivedSnapshots: this.records.length,
        revealedFreeCount: revealed.length,
        sealedLiveProtectedCount: sealedInVault.length,
      },
      revealedGaps: revealed,
      sealedInVault,
      wantLiveNowCta: {
        note: "Signals in the sealed vault are STILL LIVE — unlock right now instead of waiting 24h–45d for expiration.",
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
