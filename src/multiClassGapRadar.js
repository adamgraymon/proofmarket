/**
 * QuantGap 4 Great Oceans Live Market Gap Radar Engine (v0.6.0)
 *
 * 100% commercial-safe, zero-API-key, US-accessible public feeds with 30s-60s micro-caches,
 * cleanly divided into the 4 Great Market Oceans:
 *   - OCEAN_CRYPTO   : Perp Funding & Basis (Hyperliquid / dYdX v4 / Kraken Futures, 8 assets)
 *                      + Options 30d DVOL & Futures Term Structure (Deribit)
 *                      + On-Chain DEX vs. Regulated CEX Spot Arbitrage (DeFiLlama / Kraken / Coinbase)
 *   - OCEAN_ENERGY   : U.S. EIA 15y Physical Energy Spreads (Brent/WTI, RBOB/WTI), Cushing OK roof shadow,
 *                      VLCC tankers, Gulf Coast PADD 3, Jet Fuel & underground Natural Gas
 *   - OCEAN_INSIDERS : U.S. SEC EDGAR Form 4 (14d Open-Market Cash Buys Code P vs. Code S in AI/Defense/Energy)
 *   - OCEAN_MACRO    : U.S. Treasury FiscalData Official Yield Curve (Bills/Notes/Bonds/TIPS/FRN)
 *                      + U.S. Retail Gasoline 13w Pocket Relief
 *
 * Blind mode strictly redacts tickers, contracts, venue pairs, Long/Short directions, exact prices,
 * and SEC insider names until Base Mainnet USDC settlement or unique pm_pass_* redemption.
 */

import crypto from "node:crypto";
import {
  computeHyperliquidSmartFlowOi,
  computeMultiVenueCryptoGaps,
  computePermissionlessOnChainPerpGaps,
  fetchRealtimeCryptoOverlay,
} from "./x402Fulfillment.js";

export const OCEAN_CATALOG = Object.freeze({
  OCEAN_CRYPTO: {
    code: "OCEAN_CRYPTO",
    alias: "CRYPTO",
    shortLabel: "🌊 Ocean 1 · Crypto & Derivatives",
    title: "Crypto Perp Funding, Options 30d IV/Term Structure & DEX vs. CEX Arbitrage",
    accentColor: "#a855f7",
    refreshCadenceSeconds: 30,
    productId: "quantgap-ocean-crypto",
    mcpUnlockTool: "buy_quantgap_ocean_crypto",
    sources: ["Hyperliquid", "dYdX v4", "Kraken Futures", "Deribit DVOL/Futures", "DeFiLlama", "Kraken Spot", "Coinbase"],
  },
  OCEAN_ENERGY: {
    code: "OCEAN_ENERGY",
    alias: "ENERGY",
    shortLabel: "🛢️ Ocean 2 · Physical Energy & Commodities",
    title: "Cushing OK Storage/Shadow, VLCC Tankers, PADD 3, NatGas & 15y U.S. EIA Spreads",
    accentColor: "#10b981",
    refreshCadenceSeconds: 60,
    productId: "quantgap-ocean-energy",
    mcpUnlockTool: "buy_quantgap_ocean_energy",
    sources: ["U.S. EIA Weekly Petroleum", "U.S. EIA 15y Daily Spot", "U.S. EIA Natural Gas"],
  },
  OCEAN_INSIDERS: {
    code: "OCEAN_INSIDERS",
    alias: "INSIDERS",
    shortLabel: "🏛️ Ocean 3 · Equities & SEC Insiders",
    title: "SEC EDGAR Form 4 Open-Market Cash Buys (Code P) vs. Sales (Code S) Clusters",
    accentColor: "#38bdf8",
    refreshCadenceSeconds: 60,
    productId: "quantgap-ocean-insiders",
    mcpUnlockTool: "buy_quantgap_ocean_insiders",
    sources: ["U.S. SEC EDGAR Official Form 4 XML"],
  },
  OCEAN_MACRO: {
    code: "OCEAN_MACRO",
    alias: "MACRO",
    shortLabel: "💵 Ocean 4 · Macro, Treasuries & Retail",
    title: "U.S. Treasury Yield Curve Inversion, TIPS Inflation Proxy, FRN & Retail Pocket Relief",
    accentColor: "#f59e0b",
    refreshCadenceSeconds: 60,
    productId: "quantgap-ocean-macro",
    mcpUnlockTool: "buy_quantgap_ocean_macro",
    sources: ["U.S. Treasury FiscalData API", "U.S. EIA Retail Gasoline"],
  },
});

// Backwards-compatible aliases
export const GAP_CLASS_CATALOG = OCEAN_CATALOG;
export const VALID_OCEANS = Object.freeze(Object.keys(OCEAN_CATALOG));

export function normalizeOceanFilter(raw = "ALL") {
  const v = String(raw || "ALL").trim().toUpperCase();
  if (!v || v === "ALL") return "ALL";
  if (v === "CRYPTO" || v === "OCEAN_CRYPTO" || v.startsWith("CLASS_A") || v.startsWith("CLASS_B") || v.startsWith("CLASS_C")) {
    return "OCEAN_CRYPTO";
  }
  if (v === "ENERGY" || v === "OCEAN_ENERGY" || v === "COMMODITIES") return "OCEAN_ENERGY";
  if (v === "INSIDERS" || v === "OCEAN_INSIDERS" || v === "SEC" || v === "EQUITIES") return "OCEAN_INSIDERS";
  if (v === "MACRO" || v === "OCEAN_MACRO" || v === "TREASURY" || v.startsWith("CLASS_D")) return "OCEAN_MACRO";
  return "ALL";
}

const DEX_CEX_ASSETS = Object.freeze([
  { asset: "BTC", llamaKey: "ethereum:0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599", krakenPair: "XXBTZUSD", coinbasePair: "BTC-USD" },
  { asset: "ETH", llamaKey: "ethereum:0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", krakenPair: "XETHZUSD", coinbasePair: "ETH-USD" },
  { asset: "SOL", llamaKey: "solana:So11111111111111111111111111111111111111112", krakenPair: "SOLUSD", coinbasePair: "SOL-USD" },
  { asset: "LINK", llamaKey: "ethereum:0x514910771AF9Ca656af840dff83E8264EcF986CA", krakenPair: "LINKUSD", coinbasePair: null },
  { asset: "UNI", llamaKey: "ethereum:0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984", krakenPair: "UNIUSD", coinbasePair: null },
  { asset: "AAVE", llamaKey: "ethereum:0x7Fc66500c84A76Ad7e9c93437bFc5Ac33E2DDaE9", krakenPair: "AAVEUSD", coinbasePair: null },
]);

let cacheOptions = null;
let cacheOptionsAt = 0;
let cacheDexCex = null;
let cacheDexCexAt = 0;
let cacheTreasury = null;
let cacheTreasuryAt = 0;

/**
 * Deribit 30d DVOL Implied Volatility + Futures Term-Structure Basis (BTC & ETH)
 */
export async function fetchClassBOptionsVolData({ fetchImpl = fetch, forceRefresh = false } = {}) {
  const now = Date.now();
  if (!forceRefresh && cacheOptions && now - cacheOptionsAt < 30_000) {
    return { ...cacheOptions, servedFromCache: true };
  }

  const startTs = now - 24 * 3600 * 1000;
  const result = {
    fetchedAtUtc: new Date(now).toISOString(),
    dvol: {},
    futuresTermStructure: [],
  };

  await Promise.all([
    ...["BTC", "ETH"].map(async (cur) => {
      try {
        const url = `https://www.deribit.com/api/v2/public/get_volatility_index_data?currency=${cur}&resolution=3600&start_timestamp=${startTs}&end_timestamp=${now}`;
        const r = await fetchImpl(url, { signal: AbortSignal.timeout(4500) });
        if (!r.ok) return;
        const j = await r.json();
        const rows = j?.result?.data || [];
        if (rows.length >= 2) {
          const firstClose = Number(rows[0][4]);
          const lastClose = Number(rows[rows.length - 1][4]);
          if (Number.isFinite(firstClose) && Number.isFinite(lastClose)) {
            result.dvol[cur] = {
              currentIvPct: Number(lastClose.toFixed(2)),
              change24hIvPts: Number((lastClose - firstClose).toFixed(2)),
              samples24h: rows.length,
            };
          }
        }
      } catch {
        /* non-fatal */
      }
    }),
    ...["BTC", "ETH"].map(async (cur) => {
      try {
        const url = `https://www.deribit.com/api/v2/public/get_book_summary_by_currency?currency=${cur}&kind=future`;
        const r = await fetchImpl(url, { signal: AbortSignal.timeout(4500) });
        if (!r.ok) return;
        const j = await r.json();
        const list = Array.isArray(j?.result) ? j.result : [];
        const perp = list.find((x) => x.instrument_name === `${cur}-PERPETUAL`);
        const perpPx = Number(perp?.mark_price || 0);
        if (!perpPx) return;

        for (const item of list) {
          if (item.instrument_name === `${cur}-PERPETUAL`) continue;
          const m = String(item.instrument_name || "").match(/^[A-Z]+-(\d{1,2})([A-Z]{3})(\d{2})$/);
          if (!m) continue;
          const expMs = Date.parse(`${m[1]} ${m[2]} 20${m[3]} 08:00:00 UTC`);
          const daysToExp = (expMs - now) / (86400 * 1000);
          const futPx = Number(item.mark_price || 0);
          if (!Number.isFinite(daysToExp) || daysToExp < 3 || !futPx) continue;
          const rawBasisPct = ((futPx - perpPx) / perpPx) * 100;
          const annualizedBasisAprPct = (rawBasisPct / daysToExp) * 365;
          result.futuresTermStructure.push({
            asset: cur,
            instrument: item.instrument_name,
            daysToExpiry: Math.round(daysToExp),
            perpMarkPrice: Number(perpPx.toFixed(2)),
            futureMarkPrice: Number(futPx.toFixed(2)),
            rawBasisPct: Number(rawBasisPct.toFixed(3)),
            annualizedBasisAprPct: Number(annualizedBasisAprPct.toFixed(2)),
            regime: annualizedBasisAprPct >= 0 ? "CONTANGO_CASH_AND_CARRY" : "BACKWARDATION_DISCOUNT",
            openInterestUsd: Math.round(Number(item.open_interest || 0)),
          });
        }
      } catch {
        /* non-fatal */
      }
    }),
  ]);

  result.futuresTermStructure.sort((a, b) => Math.abs(b.annualizedBasisAprPct) - Math.abs(a.annualizedBasisAprPct));
  cacheOptions = result;
  cacheOptionsAt = now;
  return { ...result, servedFromCache: false };
}

/**
 * DeFiLlama On-Chain DEX Prices vs. Kraken Spot & Coinbase Exchange (6 assets)
 */
export async function fetchClassCDexCexData({ fetchImpl = fetch, forceRefresh = false } = {}) {
  const now = Date.now();
  if (!forceRefresh && cacheDexCex && now - cacheDexCexAt < 30_000) {
    return { ...cacheDexCex, servedFromCache: true };
  }

  const llamaKeys = DEX_CEX_ASSETS.map((a) => a.llamaKey).join(",");
  const krakenPairs = DEX_CEX_ASSETS.map((a) => a.krakenPair).join(",");
  const dexPrices = {};
  const cexPrices = {};

  await Promise.all([
    (async () => {
      try {
        const r = await fetchImpl(`https://coins.llama.fi/prices/current/${llamaKeys}`, {
          signal: AbortSignal.timeout(4500),
        });
        if (!r.ok) return;
        const j = await r.json();
        const coins = j?.coins || {};
        for (const a of DEX_CEX_ASSETS) {
          const px = Number(coins[a.llamaKey]?.price || 0);
          if (px > 0) dexPrices[a.asset] = px;
        }
      } catch {
        /* non-fatal */
      }
    })(),
    (async () => {
      try {
        const r = await fetchImpl(`https://api.kraken.com/0/public/Ticker?pair=${krakenPairs}`, {
          signal: AbortSignal.timeout(4500),
        });
        if (!r.ok) return;
        const j = await r.json();
        const res = j?.result || {};
        for (const a of DEX_CEX_ASSETS) {
          const row = res[a.krakenPair];
          const px = Number(row?.c?.[0] || 0);
          if (px > 0) cexPrices[a.asset] = { venue: "KRAKEN_SPOT", price: px };
        }
      } catch {
        /* non-fatal */
      }
    })(),
    ...DEX_CEX_ASSETS.filter((a) => a.coinbasePair).map(async (a) => {
      try {
        const r = await fetchImpl(`https://api.exchange.coinbase.com/products/${a.coinbasePair}/ticker`, {
          headers: { "User-Agent": "ProofMarket-Oceans/0.6" },
          signal: AbortSignal.timeout(4000),
        });
        if (!r.ok) return;
        const j = await r.json();
        const px = Number(j?.price || 0);
        if (px > 0 && !cexPrices[a.asset]) {
          cexPrices[a.asset] = { venue: "COINBASE_SPOT", price: px };
        } else if (px > 0 && cexPrices[a.asset]) {
          cexPrices[a.asset].coinbasePrice = px;
        }
      } catch {
        /* non-fatal */
      }
    }),
  ]);

  const spreads = [];
  for (const a of DEX_CEX_ASSETS) {
    const dexPx = dexPrices[a.asset];
    const cexObj = cexPrices[a.asset];
    if (!dexPx || !cexObj?.price) continue;
    const cexPx = cexObj.price;
    const avg = (dexPx + cexPx) / 2;
    const spreadBps = avg > 0 ? Number((((dexPx - cexPx) / avg) * 10000).toFixed(2)) : 0;
    const absSpreadBps = Number(Math.abs(spreadBps).toFixed(2));
    spreads.push({
      asset: a.asset,
      dexOnChainPrice: Number(dexPx.toFixed(dexPx >= 100 ? 2 : 4)),
      cexSpotVenue: cexObj.venue,
      cexSpotPrice: Number(cexPx.toFixed(cexPx >= 100 ? 2 : 4)),
      ...(cexObj.coinbasePrice ? { coinbaseSpotPrice: Number(cexObj.coinbasePrice.toFixed(2)) } : {}),
      dexMinusCexBps: spreadBps,
      absSpreadBps,
      arbDirection:
        spreadBps >= 0
          ? `BUY_${a.asset}_${cexObj.venue} / SELL_${a.asset}_ONCHAIN_DEX`
          : `BUY_${a.asset}_ONCHAIN_DEX / SELL_${a.asset}_${cexObj.venue}`,
    });
  }

  spreads.sort((a, b) => b.absSpreadBps - a.absSpreadBps);
  const out = {
    fetchedAtUtc: new Date(now).toISOString(),
    assetsComparedCount: spreads.length,
    spreads,
  };
  cacheDexCex = out;
  cacheDexCexAt = now;
  return { ...out, servedFromCache: false };
}

/**
 * U.S. Treasury FiscalData Official Average Interest Rates
 */
export async function fetchClassDTreasuryData({ fetchImpl = fetch, forceRefresh = false } = {}) {
  const now = Date.now();
  if (!forceRefresh && cacheTreasury && now - cacheTreasuryAt < 10 * 60_000) {
    return { ...cacheTreasury, servedFromCache: true };
  }

  const out = {
    fetchedAtUtc: new Date(now).toISOString(),
    recordDate: null,
    ratesPct: {},
    yieldCurveSpreadBps: null,
    tipsBreakevenProxyPct: null,
    frnVsNotesSpreadBps: null,
  };

  try {
    const r = await fetchImpl(
      "https://api.fiscaldata.treasury.gov/services/api/fiscal_service/v2/accounting/od/avg_interest_rates?sort=-record_date&page[size]=18",
      { headers: { "User-Agent": "ProofMarket-Oceans/0.6" }, signal: AbortSignal.timeout(5000) }
    );
    if (r.ok) {
      const j = await r.json();
      const rows = Array.isArray(j?.data) ? j.data : [];
      const latestDate = rows[0]?.record_date || null;
      out.recordDate = latestDate;
      for (const row of rows.filter((x) => x.record_date === latestDate)) {
        const val = Number(row.avg_interest_rate_amt);
        if (!Number.isFinite(val)) continue;
        const desc = String(row.security_desc || "");
        if (desc === "Treasury Bills") out.ratesPct.treasuryBills = val;
        else if (desc === "Treasury Notes") out.ratesPct.treasuryNotes = val;
        else if (desc === "Treasury Bonds") out.ratesPct.treasuryBonds = val;
        else if (desc.includes("TIPS")) out.ratesPct.tips = val;
        else if (desc.includes("Floating Rate")) out.ratesPct.floatingRateNotes = val;
      }
      if (out.ratesPct.treasuryNotes != null && out.ratesPct.treasuryBills != null) {
        out.yieldCurveSpreadBps = Number(((out.ratesPct.treasuryNotes - out.ratesPct.treasuryBills) * 100).toFixed(1));
      }
      if (out.ratesPct.treasuryNotes != null && out.ratesPct.tips != null) {
        out.tipsBreakevenProxyPct = Number((out.ratesPct.treasuryNotes - out.ratesPct.tips).toFixed(3));
      }
      if (out.ratesPct.floatingRateNotes != null && out.ratesPct.treasuryNotes != null) {
        out.frnVsNotesSpreadBps = Number(((out.ratesPct.floatingRateNotes - out.ratesPct.treasuryNotes) * 100).toFixed(1));
      }
    }
  } catch {
    /* non-fatal */
  }

  cacheTreasury = out;
  cacheTreasuryAt = now;
  return { ...out, servedFromCache: false };
}

let cacheCftc = null;
let cacheCftcAt = 0;

/**
 * U.S. CFTC Disaggregated COT — Managed Money (Quant Funds & CTAs) in WTI, RBOB, NatGas & Gold (100% Public Domain).
 */
export async function fetchOcean2CftcManagedMoneyData({ fetchImpl = fetch, forceRefresh = false } = {}) {
  const now = Date.now();
  if (!forceRefresh && cacheCftc && now - cacheCftcAt < 6 * 3600 * 1000) {
    return { ...cacheCftc, servedFromCache: true };
  }

  const out = {
    fetchedAtUtc: new Date(now).toISOString(),
    reportDate: null,
    markets: [],
  };

  try {
    const url =
      "https://publicreporting.cftc.gov/resource/72hh-3qpy.json?$limit=220&$order=report_date_as_yyyy_mm_dd%20DESC";
    const r = await fetchImpl(url, {
      headers: { "User-Agent": "ProofMarket-Oceans/0.8" },
      signal: AbortSignal.timeout(6000),
    });
    if (r.ok) {
      const rows = await r.json();
      if (Array.isArray(rows) && rows.length > 0) {
        const latestDate = String(rows[0].report_date_as_yyyy_mm_dd || "").slice(0, 10);
        out.reportDate = latestDate || null;
        const latestRows = rows.filter((x) => String(x.report_date_as_yyyy_mm_dd || "").slice(0, 10) === latestDate);
        const matchers = [
          { code: "WTI_CRUDE", rx: /^CRUDE OIL, LIGHT SWEET - NEW YORK MERCANTILE EXCHANGE/i },
          { code: "RBOB_GASOLINE", rx: /^GASOLINE RBOB - NEW YORK MERCANTILE EXCHANGE/i },
          { code: "NATURAL_GAS", rx: /^NAT GAS NYME - NEW YORK MERCANTILE EXCHANGE/i },
          { code: "GOLD_COMEX", rx: /^GOLD - COMMODITY EXCHANGE INC\./i },
        ];
        for (const m of matchers) {
          const row = latestRows.find((x) => m.rx.test(String(x.market_and_exchange_names || "")));
          if (!row) continue;
          const mmLong = Number(row.m_money_positions_long_all || 0);
          const mmShort = Number(row.m_money_positions_short_all || 0);
          const netMM = mmLong - mmShort;
          const chgNet = Number(row.change_in_m_money_long_all || 0) - Number(row.change_in_m_money_short_all || 0);
          const longShortRatio = mmShort > 0 ? Number((mmLong / mmShort).toFixed(2)) : mmLong > 0 ? 99 : 1;
          out.markets.push({
            commodity: m.code,
            exchangeMarket: String(row.market_and_exchange_names || "").trim(),
            reportDate: latestDate,
            managedMoneyLong: mmLong,
            managedMoneyShort: mmShort,
            netManagedMoney: netMM,
            weeklyNetChange: chgNet,
            longShortRatio,
            openInterestAll: Number(row.open_interest_all || 0),
            crowdingRegime:
              longShortRatio >= 4 ? "EXTREME_QUANT_LONG_CROWDING" : longShortRatio <= 0.4 ? "EXTREME_QUANT_SHORT_CROWDING" : "BALANCED",
          });
        }
      }
    }
  } catch {
    /* non-fatal */
  }

  out.markets.sort((a, b) => Math.max(b.longShortRatio, 1 / Math.max(0.01, b.longShortRatio)) - Math.max(a.longShortRatio, 1 / Math.max(0.01, a.longShortRatio)));
  cacheCftc = out;
  cacheCftcAt = now;
  return { ...out, servedFromCache: false };
}

/**
 * Builds the 4 Great Oceans Blind Gap Radar payload (strictly zero identity/ticker/contract/direction leaks).
 */
export function buildMultiClassBlindGapRadar(
  {
    quantgapDoc = null,
    classAOverlay = null,
    classBData = null,
    classCData = null,
    classDTreasury = null,
    cftcManagedMoney = null,
    filterOcean = null,
    filterClass = "ALL",
    storeBaseUrl = "https://proofmarket-z9dq.onrender.com",
  } = {}
) {
  const normalizedFilter = normalizeOceanFilter(filterOcean || filterClass || "ALL");
  const includeOcean = (code) => normalizedFilter === "ALL" || normalizedFilter === code;
  const blindSignals = [];
  const oceanSummary = {};
  const t = quantgapDoc?.telemetry || {};

  // =========================================================================
  // OCEAN 1 — CRYPTO & DERIVATIVES (Perp Funding + Options IV/Term + DEX/CEX)
  // =========================================================================
  if (includeOcean("OCEAN_CRYPTO")) {
    const cryptoGaps = computeMultiVenueCryptoGaps(classAOverlay).filter(
      (g) => g.fundingAprDivergencePct >= 0.5 || g.markSpreadBps >= 1.5
    );
    const noKycOnChainGaps = computePermissionlessOnChainPerpGaps(classAOverlay).filter(
      (g) => g.fundingAprDivergencePct >= 0.5 || g.markSpreadBps >= 1.5
    );
    const smartFlowOi = computeHyperliquidSmartFlowOi(classAOverlay);
    const dvolVals = Object.values(classBData?.dvol || {});
    const termList = Array.isArray(classBData?.futuresTermStructure) ? classBData.futuresTermStructure : [];
    const dexSpreads = (classCData?.spreads || []).filter((s) => s.absSpreadBps >= 1.0);

    const subGaps = [];
    let sev = "WATCH";
    const bump = (level) => {
      const r = { HIGH: 3, MEDIUM: 2, WATCH: 1 };
      if ((r[level] || 0) > (r[sev] || 0)) sev = level;
    };

    if (cryptoGaps.length > 0) {
      const top = cryptoGaps[0];
      subGaps.push(`Perp Funding: ${top.fundingAprDivergencePct}% APR divergence & ${top.markSpreadBps} bps mark spread (${cryptoGaps.length}/8 active)`);
      bump(top.fundingAprDivergencePct >= 10 || top.markSpreadBps >= 8 ? "HIGH" : top.fundingAprDivergencePct >= 3 ? "MEDIUM" : "WATCH");
    }
    if (noKycOnChainGaps.length > 0) {
      const topOnChain = noKycOnChainGaps[0];
      subGaps.push(`100% On-Chain Agent-Executable (No-KYC): ${topOnChain.fundingAprDivergencePct}% APR funding & ${topOnChain.markSpreadBps} bps spread (${noKycOnChainGaps.length}/8 active)`);
      bump(topOnChain.fundingAprDivergencePct >= 10 || topOnChain.markSpreadBps >= 8 ? "HIGH" : "MEDIUM");
    }
    const ivSpreadPts = dvolVals.length >= 2 ? Number(Math.abs(dvolVals[0].currentIvPct - dvolVals[1].currentIvPct).toFixed(2)) : 0;
    const maxBasisApr = termList[0] ? Math.abs(Number(termList[0].annualizedBasisAprPct || 0)) : 0;
    if (ivSpreadPts >= 2 || maxBasisApr >= 1.5) {
      subGaps.push(`Options IV & Term: ${ivSpreadPts} IV pts 30d DVOL spread & ${maxBasisApr.toFixed(2)}% APR futures basis`);
      bump(ivSpreadPts >= 10 || maxBasisApr >= 8 ? "HIGH" : "MEDIUM");
    }
    if (dexSpreads.length > 0) {
      subGaps.push(`DEX vs. CEX Spot: ${dexSpreads[0].absSpreadBps} bps executable spread (${dexSpreads.length}/${classCData?.assetsComparedCount || 6} active)`);
      bump(dexSpreads[0].absSpreadBps >= 20 ? "HIGH" : dexSpreads[0].absSpreadBps >= 7 ? "MEDIUM" : "WATCH");
    }
    if (smartFlowOi.length > 0 && (Math.abs(smartFlowOi[0].oraclePremiumBps) >= 1.5 || smartFlowOi[0].oiToVolumeRatio >= 1.2)) {
      const topFlow = smartFlowOi[0];
      subGaps.push(`Smart Flow OI Congestion: ${topFlow.oiToVolumeRatio}x OI/Vol · ${topFlow.oraclePremiumBps} bps oracle skew (${topFlow.flowRegime})`);
      bump(Math.abs(topFlow.oraclePremiumBps) >= 3.5 || topFlow.oiToVolumeRatio >= 1.8 ? "HIGH" : "MEDIUM");
    }

    if (subGaps.length > 0) {
      const meta = OCEAN_CATALOG.OCEAN_CRYPTO;
      blindSignals.push({
        signalId: "GAP-OCEAN-1-CRYPTO",
        ocean: meta.code,
        gapClass: meta.code,
        oceanLabel: meta.shortLabel,
        classLabel: meta.shortLabel,
        accentColor: meta.accentColor,
        severity: sev,
        detectedAtUtc: classAOverlay?.realtimeFetchedAtUtc || classBData?.fetchedAtUtc || new Date().toISOString(),
        activeSubGapsCount: subGaps.length,
        realMagnitudePreview: subGaps.join(" | "),
        subGapPreviews: subGaps,
        unlockProductId: meta.productId,
        unlockMcpTool: meta.mcpUnlockTool,
        assetIdentity: "LOCKED_UNTIL_PAYMENT",
        venueAndContractDirection: "LOCKED_UNTIL_PAYMENT",
        exactPrices: "LOCKED_UNTIL_PAYMENT",
      });
      oceanSummary.OCEAN_CRYPTO = { status: "GAP_DETECTED", severity: sev, activeSubGaps: subGaps.length, productId: meta.productId };
    } else {
      oceanSummary.OCEAN_CRYPTO = { status: "MONITORING", severity: "CALM", activeSubGaps: 0, productId: OCEAN_CATALOG.OCEAN_CRYPTO.productId };
    }
  }

  // =========================================================================
  // OCEAN 2 — PHYSICAL ENERGY & COMMODITIES (U.S. EIA 15y + Cushing + VLCC)
  // =========================================================================
  if (includeOcean("OCEAN_ENERGY")) {
    const energy = t.physical_energy_and_tankers || {};
    const spreads = t.verified_statistical_arbitrage_gaps || {};
    const energyCandidates = [spreads.brent_vs_wti_spread, spreads.rbob_gasoline_vs_wti_crack].filter(
      (x) => x && Number.isFinite(Number(x.zscore_60d))
    );
    const maxEnergyZ = energyCandidates.reduce((m, s) => Math.max(m, Math.abs(Number(s.zscore_60d))), 0);
    const maxWr = energyCandidates.reduce((m, s) => Math.max(m, Number(s.reproducible_eia_15y_backtest?.win_rate_pct || 0)), 0);

    const subGaps = [];
    let sev = "WATCH";
    if (maxEnergyZ >= 0.75) {
      subGaps.push(`15y Physical Spread: |60d Z-Score| = ${maxEnergyZ.toFixed(2)}${maxWr ? ` (15y EIA Win Rate ${maxWr}%)` : ""}`);
      if (maxEnergyZ >= 2.0) sev = "HIGH";
      else if (maxEnergyZ >= 1.25) sev = "MEDIUM";
    }
    if (Number.isFinite(Number(energy.cushing_utilization_pct))) {
      subGaps.push(`Physical Storage & Tankers: ${energy.cushing_utilization_pct}% hub utilization · 4w flow ${energy.cushing_flow_4w_mmbbl ?? "N/A"} MMbbl`);
      if (Number(energy.cushing_utilization_pct) < 35 || Number(energy.cushing_utilization_pct) > 80) sev = "HIGH";
      else if (sev === "WATCH") sev = "MEDIUM";
    }
    const cftcMkts = Array.isArray(cftcManagedMoney?.markets) ? cftcManagedMoney.markets : [];
    if (cftcMkts.length > 0) {
      const topCftc = cftcMkts[0];
      subGaps.push(
        `CFTC Quant Funds (Managed Money): ${topCftc.longShortRatio}x Long/Short skew · weekly shift ${topCftc.weeklyNetChange >= 0 ? "+" : ""}${topCftc.weeklyNetChange} contracts (${cftcMkts.length} commodities tracked)`
      );
      if (topCftc.longShortRatio >= 4 || topCftc.longShortRatio <= 0.4) sev = "HIGH";
      else if (sev === "WATCH") sev = "MEDIUM";
    }

    if (subGaps.length > 0) {
      const meta = OCEAN_CATALOG.OCEAN_ENERGY;
      blindSignals.push({
        signalId: "GAP-OCEAN-2-ENERGY",
        ocean: meta.code,
        gapClass: meta.code,
        oceanLabel: meta.shortLabel,
        classLabel: meta.shortLabel,
        accentColor: meta.accentColor,
        severity: sev,
        detectedAtUtc: energy.eia_report_date || t.generated_at_utc || new Date().toISOString(),
        activeSubGapsCount: subGaps.length,
        realMagnitudePreview: subGaps.join(" | "),
        subGapPreviews: subGaps,
        unlockProductId: meta.productId,
        unlockMcpTool: meta.mcpUnlockTool,
        assetIdentity: "LOCKED_UNTIL_PAYMENT",
        spreadPairAndDirection: "LOCKED_UNTIL_PAYMENT",
        exactSpotAndVlccFlows: "LOCKED_UNTIL_PAYMENT",
      });
      oceanSummary.OCEAN_ENERGY = { status: "GAP_DETECTED", severity: sev, activeSubGaps: subGaps.length, productId: meta.productId };
    } else {
      oceanSummary.OCEAN_ENERGY = { status: "MONITORING", severity: "CALM", activeSubGaps: 0, productId: OCEAN_CATALOG.OCEAN_ENERGY.productId };
    }
  }

  // =========================================================================
  // OCEAN 3 — EQUITIES & SEC EDGAR INSIDERS (Form 4 Code P vs. Code S)
  // =========================================================================
  if (includeOcean("OCEAN_INSIDERS")) {
    const secList = Array.isArray(t.sec_edgar_form4_pulse_14d) ? t.sec_edgar_form4_pulse_14d : [];
    const totalFilings = secList.reduce((acc, x) => acc + Number(x.form4_count_14d || 0), 0);
    const cashBuyClusters = secList.filter((x) => Number(x.open_market_buys_usd_14d || 0) >= 100000).length;
    const activeCompanies = secList.filter((x) => Number(x.form4_count_14d || 0) > 0).length;

    if (totalFilings > 0) {
      const sev = cashBuyClusters > 0 ? "HIGH" : activeCompanies >= 2 ? "MEDIUM" : "WATCH";
      const subGaps = [
        `${totalFilings} official SEC Form 4 filings across ${activeCompanies} tracked corporate sector(s) (14d)`,
        cashBuyClusters > 0
          ? `${cashBuyClusters} open-market cash insider purchase cluster(s) >= $100k detected (Code P)`
          : "Executive transaction cluster active (Code P / Code S breakdown locked)",
      ];
      const meta = OCEAN_CATALOG.OCEAN_INSIDERS;
      blindSignals.push({
        signalId: "GAP-OCEAN-3-INSIDERS",
        ocean: meta.code,
        gapClass: meta.code,
        oceanLabel: meta.shortLabel,
        classLabel: meta.shortLabel,
        accentColor: meta.accentColor,
        severity: sev,
        detectedAtUtc: t.generated_at_utc || new Date().toISOString(),
        activeSubGapsCount: subGaps.length,
        realMagnitudePreview: subGaps.join(" | "),
        subGapPreviews: subGaps,
        unlockProductId: meta.productId,
        unlockMcpTool: meta.mcpUnlockTool,
        assetIdentity: "LOCKED_UNTIL_PAYMENT",
        insiderNameAndRole: "LOCKED_UNTIL_PAYMENT",
        exactUsdAndShareCount: "LOCKED_UNTIL_PAYMENT",
      });
      oceanSummary.OCEAN_INSIDERS = { status: "GAP_DETECTED", severity: sev, activeSubGaps: subGaps.length, productId: meta.productId };
    } else {
      oceanSummary.OCEAN_INSIDERS = { status: "MONITORING", severity: "CALM", activeSubGaps: 0, productId: OCEAN_CATALOG.OCEAN_INSIDERS.productId };
    }
  }

  // =========================================================================
  // OCEAN 4 — MACRO, U.S. TREASURIES & RETAIL CONSUMER
  // =========================================================================
  if (includeOcean("OCEAN_MACRO")) {
    const consumer = t.physical_consumer_and_aviation || {};
    const subGaps = [];
    let sev = "WATCH";

    const ycBps = classDTreasury?.yieldCurveSpreadBps;
    if (ycBps != null && Math.abs(ycBps) >= 10) {
      const regime = ycBps < 0 ? "INVERTED" : "STEEPENING";
      subGaps.push(`U.S. Treasury Yield Curve ${regime}: ${ycBps} bps spread`);
      if (Math.abs(ycBps) >= 50) sev = "HIGH";
      else sev = "MEDIUM";
    }
    if (classDTreasury?.tipsBreakevenProxyPct != null) {
      subGaps.push(`TIPS Implied Inflation Proxy: ${classDTreasury.tipsBreakevenProxyPct}%`);
    }
    if (classDTreasury?.frnVsNotesSpreadBps != null) {
      subGaps.push(`Floating vs. Fixed Treasury Spread: ${classDTreasury.frnVsNotesSpreadBps} bps`);
    }
    if (consumer.us_retail_gasoline_chg_13w_usd != null) {
      subGaps.push(`Retail Consumer Pocket Pulse: 13w fuel delta $${consumer.us_retail_gasoline_chg_13w_usd}/gal`);
    }

    if (subGaps.length > 0) {
      const meta = OCEAN_CATALOG.OCEAN_MACRO;
      blindSignals.push({
        signalId: "GAP-OCEAN-4-MACRO",
        ocean: meta.code,
        gapClass: meta.code,
        oceanLabel: meta.shortLabel,
        classLabel: meta.shortLabel,
        accentColor: meta.accentColor,
        severity: sev,
        detectedAtUtc: classDTreasury?.recordDate || t.generated_at_utc || new Date().toISOString(),
        activeSubGapsCount: subGaps.length,
        realMagnitudePreview: subGaps.join(" | "),
        subGapPreviews: subGaps,
        unlockProductId: meta.productId,
        unlockMcpTool: meta.mcpUnlockTool,
        assetIdentity: "LOCKED_UNTIL_PAYMENT",
        exactRatesAndCurvePlaybook: "LOCKED_UNTIL_PAYMENT",
        consumerAviationBreakdown: "LOCKED_UNTIL_PAYMENT",
      });
      oceanSummary.OCEAN_MACRO = { status: "GAP_DETECTED", severity: sev, activeSubGaps: subGaps.length, productId: meta.productId };
    } else {
      oceanSummary.OCEAN_MACRO = { status: "MONITORING", severity: "CALM", activeSubGaps: 0, productId: OCEAN_CATALOG.OCEAN_MACRO.productId };
    }
  }

  const rank = { HIGH: 3, MEDIUM: 2, WATCH: 1, CALM: 0 };
  let highestSeverity = "CALM";
  for (const s of blindSignals) {
    if ((rank[s.severity] || 0) > (rank[highestSeverity] || 0)) highestSeverity = s.severity;
  }

  const scannedAtUtc = new Date().toISOString();
  const gapWindowHash = crypto
    .createHash("sha256")
    .update(JSON.stringify({ filter: normalizedFilter, ts: classAOverlay?.realtimeFetchedAtUtc || scannedAtUtc, blindSignals }))
    .digest("hex")
    .slice(0, 10);
  const liveGapId = `GAP-${scannedAtUtc.slice(0, 16).replace(/[-:T]/g, "")}-${gapWindowHash}`;
  const gapDetected = blindSignals.length > 0;

  return {
    ok: true,
    mode: "FOUR_GREAT_OCEANS_BLIND_LIVE_GAP_RADAR_FREE",
    version: "0.6.0",
    priceUsdc: 0,
    store: "@quantgap",
    filterOcean: normalizedFilter,
    filterClass: normalizedFilter,
    greatOceansCatalog: Object.values(OCEAN_CATALOG),
    liveGapId,
    gapWindowTtlSeconds: 30,
    ephemeralNotice:
      "Divided into the 4 Great Market Oceans (Crypto & Derivatives, Physical Energy, SEC Insiders, Macro & Treasuries). Unlock a single Ocean or ALL 4 Oceans via Base Mainnet USDC ($0.05 1-Gap · $0.15 5-Gap Key · $0.30 25-Gap 24h Key).",
    gapDetected,
    statusBadge: gapDetected
      ? `⚡ GAP DETECTADO [${liveGapId}] (${blindSignals.length} océano${blindSignals.length > 1 ? "s" : ""} activo${blindSignals.length > 1 ? "s" : ""}) — IDENTIDAD BLOQUEADA`
      : "MONITORING — NO ACTIVE OCEAN GAP THRESHOLD TRIGGERED",
    highestSeverity,
    activeGapsCount: blindSignals.length,
    oceanSummary,
    classSummary: oceanSummary,
    scannedAtUtc,
    canonicalSnapshotSha256: quantgapDoc?.integrity?.sha256 || null,
    redactionGuarantee:
      "100% real live magnitudes across the 4 Great Oceans. Zero tickers, contracts, venue routes, Long/Short directions, spot prices, or SEC insider names leaked before payment.",
    blindSignals,
    unlockNow: {
      targetLiveGapId: liveGapId,
      singleOceanOrAllMaster: {
        allOceansMasterProductId: "quantgap-physical-macro-snapshot",
        oceanProductIds: {
          OCEAN_CRYPTO: "quantgap-ocean-crypto",
          OCEAN_ENERGY: "quantgap-ocean-energy",
          OCEAN_INSIDERS: "quantgap-ocean-insiders",
          OCEAN_MACRO: "quantgap-ocean-macro",
        },
      },
      singleCall: {
        tier: "SINGLE_CALL",
        priceUsdc: 0.05,
        callsIncluded: 1,
        note: `Unlock exact identity & direction for ${liveGapId} right now ($0.05 USDC).`,
      },
      pack5Gaps: {
        tier: "PASS_PACK_5",
        priceUsdc: 0.15,
        callsIncluded: 5,
        validDuration: "24 hours",
        note: "Unique pm_pass_* key valid across ANY Ocean in @quantgap for up to 5 live unlocks over 24h ($0.03/gap).",
      },
      pass24h: {
        tier: "PASS_24H",
        priceUsdc: 0.3,
        callsIncluded: 25,
        validDuration: "24 hours",
        note: "Unique pm_pass_* key valid across ANY Ocean in @quantgap for up to 25 live unlocks over 24h ($0.012/gap).",
      },
      mcpEndpoint: `${storeBaseUrl}/s/quantgap/mcp`,
      restFulfillEndpoint: `${storeBaseUrl}/api/x402/fulfill`,
      storefrontUrl: `${storeBaseUrl}/@quantgap`,
    },
  };
}

/**
 * Fetches all 4 Great Oceans in parallel and returns cleanly separated unlocked Ocean payloads.
 */
export async function fetchAllFourClassesLive({
  quantgapDoc = null,
  fetchImpl = fetch,
  forceRefresh = false,
} = {}) {
  const [classAOverlay, classBData, classCData, classDTreasury, cftcManagedMoney] = await Promise.all([
    fetchRealtimeCryptoOverlay({ fetchImpl }),
    fetchClassBOptionsVolData({ fetchImpl, forceRefresh }),
    fetchClassCDexCexData({ fetchImpl, forceRefresh }),
    fetchClassDTreasuryData({ fetchImpl, forceRefresh }),
    fetchOcean2CftcManagedMoneyData({ fetchImpl, forceRefresh }),
  ]);

  const t = quantgapDoc?.telemetry || {};
  const unlockedOceans = {
    unlockedAtUtc: new Date().toISOString(),
    OCEAN_CRYPTO: {
      ocean: OCEAN_CATALOG.OCEAN_CRYPTO,
      agentExecutableOnChainGaps: computePermissionlessOnChainPerpGaps(classAOverlay),
      hyperliquidSmartFlowOi: computeHyperliquidSmartFlowOi(classAOverlay),
      perpFundingAndBasisGaps: computeMultiVenueCryptoGaps(classAOverlay),
      options30dDvolAndTermStructure: {
        dvol: classBData.dvol,
        futuresTermStructure: classBData.futuresTermStructure.slice(0, 10),
      },
      dexVsCexSpotArbitrage: classCData.spreads,
    },
    OCEAN_ENERGY: {
      ocean: OCEAN_CATALOG.OCEAN_ENERGY,
      physicalEnergyAndTankers: t.physical_energy_and_tankers || null,
      verified15yEiaSpreads: t.verified_statistical_arbitrage_gaps || null,
      cftcManagedMoneyQuantFunds: cftcManagedMoney,
    },
    OCEAN_INSIDERS: {
      ocean: OCEAN_CATALOG.OCEAN_INSIDERS,
      secEdgarForm4Pulse14d: t.sec_edgar_form4_pulse_14d || null,
    },
    OCEAN_MACRO: {
      ocean: OCEAN_CATALOG.OCEAN_MACRO,
      usTreasuryYieldCurve: classDTreasury,
      physicalConsumerAndAviation: t.physical_consumer_and_aviation || null,
    },
  };

  return {
    quantgapDoc,
    classAOverlay,
    classBData,
    classCData,
    classDTreasury,
    cftcManagedMoney,
    unlockedOceans,
    unlockedClassifiedMatrix: unlockedOceans,
  };
}
