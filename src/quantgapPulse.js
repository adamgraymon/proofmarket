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

export const DEFAULT_QUANTGAP_SNAPSHOT_URL =
  "https://raw.githubusercontent.com/adamgraymon/quantgap-signals/main/signals_latest.json";

const CACHE_TTL_MS = 5 * 60_000;
let cachedSnapshot = null;
let cachedAtMs = 0;

export function buildFreeQuantGapPulse(doc, { storeBaseUrl = "https://proofmarket-z9dq.onrender.com" } = {}) {
  const t = doc?.telemetry || {};
  const energy = t.physical_energy_and_tankers || {};
  const consumer = t.physical_consumer_and_aviation || {};
  const spreads = t.verified_statistical_arbitrage_gaps || {};
  const brent = spreads.brent_vs_wti_spread || {};
  const rbob = spreads.rbob_gasoline_vs_wti_crack || {};
  const secList = Array.isArray(t.sec_edgar_form4_pulse_14d) ? t.sec_edgar_form4_pulse_14d : [];

  return {
    ok: true,
    tier: "FREE_LIVE_TEASER_PULSE",
    priceUsdc: 0,
    store: "@quantgap",
    schemaVersion: t.schema_version || "quantgap-physical-v1.0",
    generatedAtUtc: t.generated_at_utc || null,
    canonicalSha256: doc?.integrity?.sha256 || null,
    dataLicensing: t.data_licensing || "100% Commercial-Safe Public Domain (U.S. EIA + U.S. SEC EDGAR + Public Crypto Feeds)",
    disclaimer: t.disclaimer || "Deterministic statistical & physical telemetry for quantitative research. Not investment advice.",
    cushingAndRetailLivePulse: {
      eiaReportDate: energy.eia_report_date || null,
      cushingStocksMmbbl: energy.cushing_ok_stocks_mmbbl ?? null,
      cushingUtilizationPct: energy.cushing_utilization_pct ?? null,
      cushingEstimatedRoofShadowPct: energy.cushing_estimated_roof_shadow_pct ?? null,
      cushingFlow4wMmbbl: energy.cushing_flow_4w_mmbbl ?? null,
      usRetailGasolineChg13wUsd: consumer.us_retail_gasoline_chg_13w_usd ?? null,
      retailPocketReliefActive: Boolean(consumer.retail_pocket_relief_active),
    },
    reproducible15ySpreads: {
      reproduceCommand: "git clone https://github.com/adamgraymon/quantgap-signals && python verify_15y_backtest.py",
      brentVsWti: {
        asOfDate: brent.as_of_date || null,
        zscore60d: brent.zscore_60d ?? null,
        regime: brent.regime || "UNKNOWN",
        eia15yBacktest: brent.reproducible_eia_15y_backtest || null,
      },
      rbobGasolineVsWtiCrack: {
        asOfDate: rbob.as_of_date || null,
        zscore60d: rbob.zscore_60d ?? null,
        regime: rbob.regime || "UNKNOWN",
        eia15yBacktest: rbob.reproducible_eia_15y_backtest || null,
      },
    },
    secForm4SignalFlags14d: secList.map((item) => ({
      ticker: item.ticker,
      form4Count14d: item.form4_count_14d ?? 0,
      signal: item.signal || "UNKNOWN",
      openMarketCashBuyDetected: Number(item.open_market_buys_usd_14d || 0) >= 100000,
      insiderNamesAndExactUsdAmounts: "LOCKED_IN_FULL_SNAPSHOT_0.05_USDC",
    })),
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
  const now = Date.now();
  if (!forceRefresh && cachedSnapshot && now - cachedAtMs < CACHE_TTL_MS) {
    return { ...buildFreeQuantGapPulse(cachedSnapshot, { storeBaseUrl }), servedFromCache: true };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const resp = await fetchImpl(snapshotUrl, {
      headers: { "User-Agent": "ProofMarket-QuantGap-Pulse/0.3" },
      signal: controller.signal,
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const doc = await resp.json();
    cachedSnapshot = doc;
    cachedAtMs = now;
    return { ...buildFreeQuantGapPulse(doc, { storeBaseUrl }), servedFromCache: false };
  } catch (err) {
    if (cachedSnapshot) {
      return { ...buildFreeQuantGapPulse(cachedSnapshot, { storeBaseUrl }), servedFromCache: true, staleFallback: true };
    }
    return {
      ok: false,
      error: "QUANTGAP_SNAPSHOT_UNAVAILABLE",
      reason: err?.message || String(err),
      sourceRepo: "https://github.com/adamgraymon/quantgap-signals",
    };
  } finally {
    clearTimeout(timer);
  }
}
