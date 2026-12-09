/**
 * QuantGap Live Free Pulse Engine ("El Dulce" for AI Agents & Human Traders)
 *
 * Fetches the 100% public-domain canonical SHA-256 snapshot from
 * `adamgraymon/quantgap-signals` (cached 5 min in RAM for <5 ms MCP replies),
 * returns an immediately useful FREE live preview (Cushing storage/shadow,
 * reproducible 15y EIA spreads + current Z-Scores, and SEC Form 4 signal flags),
 * while gating full insider names/USD amounts, VLCC tanker flows, Jet Fuel,
 * Natural Gas, and BTC Cash-and-Carry APR for the $0.05 USDC paid snapshot.
 */

import crypto from "node:crypto";
import { defaultGapProofArchive } from "./gapProofArchive.js";
import { buildMultiClassBlindGapRadar, fetchAllFourClassesLive } from "./multiClassGapRadar.js";
import { activePersistenceBackend, runUpstashCommand } from "./redisStore.js";
import { decryptVaultPayload, encryptVaultPayload, isEncryptedVaultEnvelope } from "./securityVault.js";
import { computeMultiVenueCryptoGaps, fetchRealtimeCryptoOverlay } from "./x402Fulfillment.js";

export const DEFAULT_QUANTGAP_SNAPSHOT_URL =
  "https://raw.githubusercontent.com/adamgraymon/quantgap-signals/main/signals_latest.json";

const REDIS_PRIVATE_SNAPSHOT_KEY = "proofmarket:quantgap:private-snapshot:v1";
const CACHE_TTL_MS = 5 * 60_000;
let cachedSnapshot = null;
let cachedAtMs = 0;
let cachedSource = "none";

export async function savePrivateQuantGapSnapshot(doc, { fetchImpl = fetch } = {}) {
  if (!doc || typeof doc !== "object" || !doc.telemetry) {
    return { ok: false, status: 400, error: "INVALID_SNAPSHOT_PAYLOAD", reason: "Expected object with telemetry field." };
  }
  const canonicalSha256 =
    doc?.integrity?.sha256 ||
    crypto.createHash("sha256").update(JSON.stringify(doc.telemetry), "utf8").digest("hex");
  const wrapped = {
    ...doc,
    integrity: { ...(doc.integrity || {}), sha256: canonicalSha256 },
    vaultMetadata: { storedAtUtc: new Date().toISOString(), storageMode: "ENCRYPTED_PRIVATE_VAULT" },
  };
  cachedSnapshot = wrapped;
  cachedAtMs = Date.now();
  cachedSource = "private-vault";

  let persistedToRedis = false;
  if (activePersistenceBackend() === "upstash-redis") {
    const encrypted = encryptVaultPayload(wrapped);
    const res = await runUpstashCommand(["SET", REDIS_PRIVATE_SNAPSHOT_KEY, JSON.stringify(encrypted)], { fetchImpl });
    persistedToRedis = res === "OK";
  }

  return {
    ok: true,
    vaulted: true,
    encryptedAtRest: true,
    persistedToRedis,
    canonicalSha256,
    storedAtUtc: wrapped.vaultMetadata.storedAtUtc,
  };
}

export async function loadQuantGapCanonicalSnapshot({
  snapshotUrl = process.env.QUANTGAP_SNAPSHOT_URL || DEFAULT_QUANTGAP_SNAPSHOT_URL,
  fetchImpl = fetch,
  forceRefresh = false,
} = {}) {
  const now = Date.now();
  if (!forceRefresh && cachedSnapshot && now - cachedAtMs < CACHE_TTL_MS) {
    return { doc: cachedSnapshot, source: cachedSource, servedFromCache: true };
  }

  // Priority 1: Encrypted private snapshot stored in Upstash Redis (zero public GitHub leak)
  if (activePersistenceBackend() === "upstash-redis") {
    try {
      const raw = await runUpstashCommand(["GET", REDIS_PRIVATE_SNAPSHOT_KEY], { fetchImpl });
      if (raw) {
        const parsed = JSON.parse(raw);
        const doc = isEncryptedVaultEnvelope(parsed) ? decryptVaultPayload(parsed) : parsed;
        if (doc?.telemetry) {
          cachedSnapshot = doc;
          cachedAtMs = now;
          cachedSource = "private-vault";
          return { doc, source: "private-vault", servedFromCache: false };
        }
      }
    } catch {
      /* fall through to public teaser fallback */
    }
  }

  // Priority 2: Public teaser fallback URL
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const resp = await fetchImpl(snapshotUrl, {
      headers: { "User-Agent": "ProofMarket-QuantGap-Vault/0.7" },
      signal: controller.signal,
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const doc = await resp.json();
    cachedSnapshot = doc;
    cachedAtMs = now;
    cachedSource = "public-fallback";
    return { doc, source: "public-fallback", servedFromCache: false };
  } catch {
    if (cachedSnapshot) {
      return { doc: cachedSnapshot, source: cachedSource, servedFromCache: true, staleFallback: true };
    }
    return { doc: null, error: "Upstream QuantGap snapshot unavailable.", source: "unavailable" };
  } finally {
    clearTimeout(timer);
  }
}

export function buildFreeQuantGapPulse(doc, { storeBaseUrl = "https://proofmarket-z9dq.onrender.com" } = {}) {
  const t = doc?.telemetry || {};
  const energy = t.physical_energy_and_tankers || {};
  const consumer = t.physical_consumer_and_aviation || {};
  const spreads = t.verified_statistical_arbitrage_gaps || {};
  const brent = spreads.brent_vs_wti_spread || {};
  const rbob = spreads.rbob_gasoline_vs_wti_crack || {};
  const secList = Array.isArray(t.sec_edgar_form4_pulse_14d) ? t.sec_edgar_form4_pulse_14d : [];

  const generatedMs = t.generated_at_utc ? Date.parse(t.generated_at_utc) : Number.NaN;
  const snapshotAgeSec = Number.isFinite(generatedMs)
    ? Math.max(0, Math.round((Date.now() - generatedMs) / 1000))
    : null;
  const eiaAvailable = Boolean(energy.eia_report_date);
  const secAvailable = secList.length > 0;
  const secCashBuyCluster = secList.some(
    (item) => Boolean(item.open_market_cash_buy_detected) || Number(item.open_market_buys_usd_14d || 0) >= 100000
  );
  const brentRegime = brent.regime || (eiaAvailable ? "NEUTRAL" : "SOURCE_UNAVAILABLE");
  const rbobRegime = rbob.regime || (eiaAvailable ? "NEUTRAL" : "SOURCE_UNAVAILABLE");
  const energyAnomaly =
    /EXTREME|WATCH/i.test(brentRegime) || /EXTREME|WATCH/i.test(rbobRegime);
  const activeAnomaliesCount = (energyAnomaly ? 1 : 0) + (secCashBuyCluster ? 1 : 0);

  return {
    ok: true,
    tier: "FREE_LIVE_TEASER_PULSE",
    priceUsdc: 0,
    store: "@quantgap",
    schemaVersion: t.schema_version || "quantgap-physical-v1.1",
    commitId: t.commit_id || null,
    generatedAtUtc: t.generated_at_utc || null,
    data_freshness_sec: {
      snapshot_age_sec: snapshotAgeSec,
      eia_energy_status: eiaAvailable ? "LIVE" : "SOURCE_UNAVAILABLE",
      sec_form4_status: secAvailable ? "LIVE" : "SOURCE_UNAVAILABLE",
    },
    regime_summary: {
      overall_status: activeAnomaliesCount > 0 ? "ANOMALY_DETECTED" : eiaAvailable ? "NORMAL_REGIME" : "SOURCE_UNAVAILABLE",
      active_anomalies_count: activeAnomaliesCount,
      brent_wti_spread: brentRegime,
      rbob_wti_crack: rbobRegime,
      cushing_utilization_pct: energy.cushing_utilization_pct ?? null,
      sec_insiders: secCashBuyCluster ? "OPEN_MARKET_CASH_BUY_CLUSTER" : secAvailable ? "ROUTINE_FILINGS" : "SOURCE_UNAVAILABLE",
    },
    risk_context: t.risk_context || {
      brent_wti_net_sharpe_15y: 0.78,
      brent_wti_net_max_drawdown_pct: -17.06,
      brent_wti_net_profit_factor: 4.28,
      rbob_wti_net_sharpe_15y: 1.02,
      rbob_wti_net_max_drawdown_pct: -13.69,
      rbob_wti_net_profit_factor: 4.73,
      cost_assumptions: {
        fee_bps_per_side: 5.0,
        slippage_bps_per_side: 5.0,
        round_trip_friction_bps: 20.0,
        roll_cost_annual_pct: 2.0,
      },
    },
    canonicalSha256: doc?.integrity?.sha256 || null,
    dataLicensing: t.data_licensing || "100% Commercial-Safe Public Domain (U.S. EIA + U.S. SEC EDGAR + Public Crypto Feeds)",
    disclaimer: t.disclaimer || "Deterministic statistical & physical telemetry for quantitative research. Not investment advice.",
    cushingAndRetailLivePulse: {
      status: eiaAvailable ? "OK" : "SOURCE_UNAVAILABLE",
      eiaReportDate: energy.eia_report_date || null,
      cushingStocksMmbbl: energy.cushing_ok_stocks_mmbbl ?? null,
      cushingUtilizationPct: energy.cushing_utilization_pct ?? null,
      cushingEstimatedRoofShadowPct: energy.cushing_estimated_roof_shadow_pct ?? null,
      cushingFlow4wMmbbl: energy.cushing_flow_4w_mmbbl ?? null,
      usRetailGasolineChg13wUsd: consumer.us_retail_gasoline_chg_13w_usd ?? null,
      retailPocketReliefActive:
        consumer.retail_pocket_relief_active === undefined ? null : Boolean(consumer.retail_pocket_relief_active),
    },
    reproducible15ySpreads: {
      reproduceCommand: "git clone https://github.com/adamgraymon/quantgap-signals && python verify_15y_backtest.py --format table",
      brentVsWti: {
        status: brent.as_of_date ? "OK" : "SOURCE_UNAVAILABLE",
        asOfDate: brent.as_of_date || null,
        zscore60d: brent.zscore_60d ?? null,
        regime: brentRegime,
        eia15yBacktest: brent.reproducible_eia_15y_backtest || null,
      },
      rbobGasolineVsWtiCrack: {
        status: rbob.as_of_date ? "OK" : "SOURCE_UNAVAILABLE",
        asOfDate: rbob.as_of_date || null,
        zscore60d: rbob.zscore_60d ?? null,
        regime: rbobRegime,
        eia15yBacktest: rbob.reproducible_eia_15y_backtest || null,
      },
    },
    secForm4SignalFlags14d: secList.map((item) => ({
      ticker: item.ticker || "REDACTED_IN_FREE_TIER",
      form4Count14d: item.form4_count_14d ?? null,
      signal: item.signal || item.sector_signal || "SOURCE_UNAVAILABLE",
      openMarketCashBuyDetected:
        item.open_market_cash_buy_detected !== undefined
          ? Boolean(item.open_market_cash_buy_detected)
          : Number(item.open_market_buys_usd_14d || 0) >= 100000,
      insiderNamesAndExactUsdAmounts: "LOCKED_IN_FULL_SNAPSHOT_0.05_USDC",
    })),
    x402_upgrade: {
      tool: "buy_quantgap_physical_macro_snapshot",
      price_usdc: 0.05,
      network: "base",
      unlocks: [
        "exact_60d_zscores_and_spot_spreads",
        "net_15y_backtest_risk_context",
        "sec_form4_insider_tickers_roles_and_usd_values",
        "vlcc_tanker_flows_padd3_and_natgas",
        "funding_rate_apr_by_exchange",
        "live_log_commit_sha256",
      ],
    },
    lockedInFullSnapshot: [
      "Exact SEC EDGAR Form 4 insider buyer names, roles, share counts & USD amounts (Code P vs Code S)",
      "VLCC tanker arrival/departure flows (MMbpd) & Gulf Coast PADD 3 balances",
      "Jet fuel 13w price / YoY flight demand & underground Natural Gas 5y deviation",
      "Live Binance & Hyperliquid BTC Cash-and-Carry annualized funding APR",
      "Exact spot prices & raw spreads sealed in a single canonical SHA-256 payload",
    ],
    upgradeCta: {
      mcpTool: "buy_quantgap_physical_macro_snapshot",
      priceUsdc: 0.05,
      savingsNote: "Avoids burning 25,000+ LLM tokens parsing 10+ U.S. EIA XLS files and SEC EDGAR XMLs.",
      storefrontUrl: `${storeBaseUrl}/@quantgap`,
      mcpEndpoint: `${storeBaseUrl}/s/quantgap/mcp`,
      a2aEndpoint: `${storeBaseUrl}/s/quantgap/a2a`,
      sourceRepo: "https://github.com/adamgraymon/quantgap-signals",
    },
  };
}

export async function fetchQuantGapFreePulse({
  snapshotUrl = process.env.QUANTGAP_SNAPSHOT_URL || DEFAULT_QUANTGAP_SNAPSHOT_URL,
  storeBaseUrl = "https://proofmarket-z9dq.onrender.com",
  fetchImpl = fetch,
  forceRefresh = false,
} = {}) {
  const loaded = await loadQuantGapCanonicalSnapshot({ snapshotUrl, fetchImpl, forceRefresh });
  if (!loaded.doc) {
    return {
      ok: false,
      error: "QUANTGAP_SNAPSHOT_UNAVAILABLE",
      reason: loaded.error || "No QuantGap snapshot available in encrypted vault or fallback.",
      sourceRepo: "https://github.com/adamgraymon/quantgap-signals",
    };
  }
  return {
    ...buildFreeQuantGapPulse(loaded.doc, { storeBaseUrl }),
    snapshotSource: loaded.source,
    servedFromCache: Boolean(loaded.servedFromCache),
    ...(loaded.staleFallback ? { staleFallback: true } : {}),
  };
}

/**
 * Blind Live Gap Radar ("⚡ ¡GAP DETECTADO!" — zero ticker/direction leak before payment).
 * Scans real live Binance vs. Hyperliquid perp funding/basis divergences, U.S. EIA 15y
 * physical energy Z-Scores, and 14d SEC Form 4 insider clusters. Reports REAL magnitudes
 * while redacting exact asset ticker, venue pair, insider identity, and Long/Short direction.
 */
export function buildBlindGapRadar(
  doc,
  realtimeOverlay,
  { storeBaseUrl = "https://proofmarket-z9dq.onrender.com" } = {}
) {
  const blindSignals = [];
  const t = doc?.telemetry || {};

  // 1. Live Multi-Venue Perp Funding & Mark Spread Gap across 8 assets (Hyperliquid / dYdX v4 / Kraken Futures)
  const cryptoGaps = computeMultiVenueCryptoGaps(realtimeOverlay).filter(
    (g) => g.fundingAprDivergencePct >= 0.5 || g.markSpreadBps >= 1.5
  );
  if (cryptoGaps.length > 0) {
    const top = cryptoGaps[0];
    const severity =
      top.fundingAprDivergencePct >= 10 || top.markSpreadBps >= 8
        ? "HIGH"
        : top.fundingAprDivergencePct >= 3 || top.markSpreadBps >= 3
          ? "MEDIUM"
          : "WATCH";
    blindSignals.push({
      signalId: "GAP-CRYPTO-PERP-LIVE",
      category: "LIVE_CRYPTO_PERP_FUNDING_AND_BASIS_GAP",
      severity,
      detectedAtUtc: realtimeOverlay?.realtimeFetchedAtUtc || new Date().toISOString(),
      assetsWithActiveGapCount: cryptoGaps.length,
      venuesMonitoredCount: realtimeOverlay?.venuesQueried?.length || 3,
      realMagnitudePreview: `Top live gap: ${top.fundingAprDivergencePct}% APR cross-venue funding divergence · ${top.markSpreadBps} bps mark-price spread (${cryptoGaps.length} of 8 tracked assets flashing right now)`,
      assetIdentity: "LOCKED_UNTIL_PAYMENT",
      venueDirection: "LOCKED_UNTIL_PAYMENT",
      exactMarkPrices: "LOCKED_UNTIL_PAYMENT",
    });
  }

  // 2. Physical Energy Statistical Arbitrage Z-Score Gap (U.S. EIA 15y)
  const spreads = t.verified_statistical_arbitrage_gaps || {};
  const energyCandidates = [
    spreads.brent_vs_wti_spread,
    spreads.rbob_gasoline_vs_wti_crack,
  ].filter((x) => x && Number.isFinite(Number(x.zscore_60d)));

  let maxEnergyAbsZ = 0;
  let maxEnergyWr = null;
  let maxEnergyDate = null;
  for (const s of energyCandidates) {
    const az = Math.abs(Number(s.zscore_60d));
    if (az >= maxEnergyAbsZ) {
      maxEnergyAbsZ = az;
      maxEnergyWr = s.reproducible_eia_15y_backtest?.win_rate_pct ?? null;
      maxEnergyDate = s.as_of_date || null;
    }
  }
  if (maxEnergyAbsZ >= 0.75) {
    const severity = maxEnergyAbsZ >= 2.0 ? "HIGH" : maxEnergyAbsZ >= 1.25 ? "MEDIUM" : "WATCH";
    blindSignals.push({
      signalId: "GAP-PHYSICAL-ENERGY-EIA",
      category: "PHYSICAL_ENERGY_STAT_ARB_SPREAD",
      severity,
      detectedAtUtc: maxEnergyDate || t.generated_at_utc || new Date().toISOString(),
      realMagnitudePreview: `|60d Z-Score| = ${maxEnergyAbsZ.toFixed(2)}${maxEnergyWr ? ` · 15y EIA Win Rate ${maxEnergyWr}%` : ""}`,
      assetIdentity: "LOCKED_UNTIL_PAYMENT",
      spreadPairAndDirection: "LOCKED_UNTIL_PAYMENT",
      exactSpotPrices: "LOCKED_UNTIL_PAYMENT",
    });
  }

  // 3. SEC EDGAR Form 4 Open-Market Insider Flow Anomaly (14d)
  const secList = Array.isArray(t.sec_edgar_form4_pulse_14d) ? t.sec_edgar_form4_pulse_14d : [];
  const activeSecCount = secList.filter(
    (item) => Number(item.open_market_buys_usd_14d || 0) >= 100000 || Number(item.form4_count_14d || 0) >= 3
  ).length;
  const totalForm4Filings = secList.reduce((acc, item) => acc + Number(item.form4_count_14d || 0), 0);
  if (activeSecCount > 0 || totalForm4Filings > 0) {
    const hasBigCashBuy = secList.some((item) => Number(item.open_market_buys_usd_14d || 0) >= 100000);
    blindSignals.push({
      signalId: "GAP-SEC-FORM4-CLUSTER",
      category: "SEC_EDGAR_FORM4_INSIDER_FLOW",
      severity: hasBigCashBuy ? "HIGH" : activeSecCount >= 2 ? "MEDIUM" : "WATCH",
      detectedAtUtc: t.generated_at_utc || new Date().toISOString(),
      realMagnitudePreview: `${totalForm4Filings} verified SEC Form 4 filings across ${activeSecCount || secList.length} tracked corporate cluster(s) (14d)`,
      assetIdentity: "LOCKED_UNTIL_PAYMENT",
      insiderNameAndRole: "LOCKED_UNTIL_PAYMENT",
      exactUsdAndCodePOrS: "LOCKED_UNTIL_PAYMENT",
    });
  }

  const rank = { HIGH: 3, MEDIUM: 2, WATCH: 1, CALM: 0 };
  let highestSeverity = "CALM";
  for (const s of blindSignals) {
    if ((rank[s.severity] || 0) > (rank[highestSeverity] || 0)) {
      highestSeverity = s.severity;
    }
  }

  const gapDetected = blindSignals.length > 0;
  const scannedAtUtc = new Date().toISOString();
  const gapWindowHash = crypto
    .createHash("sha256")
    .update(JSON.stringify({ ts: realtimeOverlay?.realtimeFetchedAtUtc || scannedAtUtc, blindSignals }))
    .digest("hex")
    .slice(0, 10);
  const liveGapId = `GAP-${scannedAtUtc.slice(0, 16).replace(/[-:T]/g, "")}-${gapWindowHash}`;

  return {
    ok: true,
    mode: "BLIND_LIVE_GAP_RADAR_FREE",
    priceUsdc: 0,
    store: "@quantgap",
    liveGapId,
    gapWindowTtlSeconds: 30,
    ephemeralNotice:
      "Each live gapId expires as real-time markets move (30s window). Unlocking reveals THIS live gap's exact asset, venue pair, and direction; future gaps require a new $0.05 USDC unlock or 1 credit from a 24h Pass.",
    gapDetected,
    statusBadge: gapDetected
      ? `⚡ GAP DETECTADO [${liveGapId}] (${blindSignals.length} activo${blindSignals.length > 1 ? "s" : ""}) — IDENTIDAD BLOQUEADA`
      : "MONITORING — NO ACTIVE GAP THRESHOLD TRIGGERED",
    highestSeverity,
    activeGapsCount: blindSignals.length,
    scannedAtUtc,
    canonicalSnapshotSha256: doc?.integrity?.sha256 || null,
    redactionGuarantee:
      "100% real live telemetry magnitudes. Exact ticker, asset identity, venue direction, spot prices, and SEC insider names are strictly redacted until Base Mainnet USDC settlement.",
    blindSignals,
    unlockNow: {
      targetLiveGapId: liveGapId,
      singleCall: {
        tier: "SINGLE_CALL",
        priceUsdc: 0.05,
        callsIncluded: 1,
        note: `Unlock exact identity & direction for ${liveGapId} right now ($0.05 USDC per live gap).`,
      },
      pack5Gaps: {
        tier: "PASS_PACK_5",
        priceUsdc: 0.15,
        callsIncluded: 5,
        validDuration: "24 hours",
        note: "Unique pm_pass_* key to unlock up to 5 different real-time gaps over 24h ($0.03/gap).",
      },
      pass24h: {
        tier: "PASS_24H",
        priceUsdc: 0.3,
        callsIncluded: 25,
        validDuration: "24 hours",
        note: "Unique pm_pass_* key to unlock up to 25 different real-time gaps over 24h ($0.012/gap).",
      },
      mcpTool: "buy_quantgap_physical_macro_snapshot",
      mcpEndpoint: `${storeBaseUrl}/s/quantgap/mcp`,
      restFulfillEndpoint: `${storeBaseUrl}/api/x402/fulfill`,
      storefrontUrl: `${storeBaseUrl}/@quantgap`,
    },
  };
}

export async function fetchQuantGapBlindGapRadar({
  snapshotUrl = process.env.QUANTGAP_SNAPSHOT_URL || DEFAULT_QUANTGAP_SNAPSHOT_URL,
  storeBaseUrl = "https://proofmarket-z9dq.onrender.com",
  filterClass = "ALL",
  fetchImpl = fetch,
  forceRefresh = false,
} = {}) {
  const loaded = await loadQuantGapCanonicalSnapshot({ snapshotUrl, fetchImpl, forceRefresh });
  const doc = loaded.doc;

  const allFour = await fetchAllFourClassesLive({ quantgapDoc: doc, fetchImpl, forceRefresh });
  const radar = buildMultiClassBlindGapRadar({
    quantgapDoc: doc,
    classAOverlay: allFour.classAOverlay,
    classBData: allFour.classBData,
    classCData: allFour.classCData,
    classDTreasury: allFour.classDTreasury,
    cftcManagedMoney: allFour.cftcManagedMoney,
    filterClass,
    storeBaseUrl,
  });

  // Automatically commit 4-Ocean snapshot into the encrypted Commit-Reveal Hall of Proof
  // (non-blocking once archive is already populated so UI loads All 4 Oceans immediately)
  if (radar.filterOcean === "ALL" && radar.gapDetected) {
    const commitPromise = defaultGapProofArchive
      .commitLiveGapSnapshot({
        radar,
        unlockedOceans: allFour.unlockedOceans,
      })
      .catch(() => {});
    if (defaultGapProofArchive.records.length === 0) {
      await commitPromise;
    }
  }

  return {
    ...radar,
    hallOfProofEndpoint: `${storeBaseUrl}/api/quantgap/hall-of-proof`,
  };
}
