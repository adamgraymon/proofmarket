/**
 * QuantGap 4-Class Live Market Gap Radar Engine (v0.5.0)
 *
 * 100% commercial-safe, zero-API-key, US-accessible public feeds with 30s-60s micro-caches:
 *   - CLASS_A_PERP_FUNDING    : Hyperliquid + dYdX v4 + Kraken Futures (8 perp assets)
 *   - CLASS_B_OPTIONS_VOL     : Deribit 30d DVOL Implied Volatility + Futures Term Structure (BTC & ETH)
 *   - CLASS_C_DEX_CEX_ARB     : DeFiLlama On-Chain DEX Prices vs. Kraken Spot & Coinbase Spot (6 assets)
 *   - CLASS_D_MACRO_PHYSICAL  : U.S. Treasury FiscalData Yield Curve + U.S. EIA 15y Spreads + SEC Form 4 Insiders
 *
 * Blind mode strictly redacts asset tickers, contract names, venue pairs, Long/Short directions,
 * exact prices, and SEC insider names until Base Mainnet USDC settlement or unique pm_pass_* redemption.
 */

import crypto from "node:crypto";
import { computeMultiVenueCryptoGaps, fetchRealtimeCryptoOverlay } from "./x402Fulfillment.js";

export const GAP_CLASS_CATALOG = Object.freeze({
  CLASS_A_PERP_FUNDING: {
    code: "CLASS_A_PERP_FUNDING",
    shortLabel: "Class A · Perp Funding",
    title: "Cross-Venue Perpetual Funding & Basis Arbitrage",
    accentColor: "#a855f7",
    refreshCadenceSeconds: 30,
    sources: ["Hyperliquid", "dYdX v4", "Kraken Futures"],
  },
  CLASS_B_OPTIONS_VOL: {
    code: "CLASS_B_OPTIONS_VOL",
    shortLabel: "Class B · Options IV & Term",
    title: "30d Implied Volatility (DVOL) & Futures Term-Structure Basis",
    accentColor: "#38bdf8",
    refreshCadenceSeconds: 30,
    sources: ["Deribit DVOL", "Deribit Futures Term Structure"],
  },
  CLASS_C_DEX_CEX_ARB: {
    code: "CLASS_C_DEX_CEX_ARB",
    shortLabel: "Class C · DEX vs. CEX",
    title: "On-Chain DEX vs. Regulated CEX Spot Arbitrage",
    accentColor: "#10b981",
    refreshCadenceSeconds: 30,
    sources: ["DeFiLlama On-Chain", "Kraken Spot", "Coinbase Exchange"],
  },
  CLASS_D_MACRO_PHYSICAL: {
    code: "CLASS_D_MACRO_PHYSICAL",
    shortLabel: "Class D · Macro & Physical",
    title: "U.S. Treasury Yield Curve, 15y EIA Energy & SEC Form 4 Insiders",
    accentColor: "#f59e0b",
    refreshCadenceSeconds: 60,
    sources: ["U.S. Treasury FiscalData", "U.S. EIA 15y", "SEC EDGAR Form 4"],
  },
});

export const VALID_GAP_CLASSES = Object.freeze(Object.keys(GAP_CLASS_CATALOG));

const DEX_CEX_ASSETS = Object.freeze([
  { asset: "BTC", llamaKey: "ethereum:0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599", krakenPair: "XXBTZUSD", coinbasePair: "BTC-USD" },
  { asset: "ETH", llamaKey: "ethereum:0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", krakenPair: "XETHZUSD", coinbasePair: "ETH-USD" },
  { asset: "SOL", llamaKey: "solana:So11111111111111111111111111111111111111112", krakenPair: "SOLUSD", coinbasePair: "SOL-USD" },
  { asset: "LINK", llamaKey: "ethereum:0x514910771AF9Ca656af840dff83E8264EcF986CA", krakenPair: "LINKUSD", coinbasePair: null },
  { asset: "UNI", llamaKey: "ethereum:0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984", krakenPair: "UNIUSD", coinbasePair: null },
  { asset: "AAVE", llamaKey: "ethereum:0x7Fc66500c84A76Ad7e9c93437bFc5Ac33E2DDaE9", krakenPair: "AAVEUSD", coinbasePair: null },
]);

let cacheB = null;
let cacheBAt = 0;
let cacheC = null;
let cacheCAt = 0;
let cacheDTreasury = null;
let cacheDTreasuryAt = 0;

/**
 * Class B fetcher: Deribit 30d DVOL Implied Volatility + Futures Term-Structure Basis (BTC & ETH)
 */
export async function fetchClassBOptionsVolData({ fetchImpl = fetch, forceRefresh = false } = {}) {
  const now = Date.now();
  if (!forceRefresh && cacheB && now - cacheBAt < 30_000) {
    return { ...cacheB, servedFromCache: true };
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
  cacheB = result;
  cacheBAt = now;
  return { ...result, servedFromCache: false };
}

/**
 * Class C fetcher: DeFiLlama On-Chain DEX Prices vs. Kraken Spot & Coinbase Exchange (6 assets)
 */
export async function fetchClassCDexCexData({ fetchImpl = fetch, forceRefresh = false } = {}) {
  const now = Date.now();
  if (!forceRefresh && cacheC && now - cacheCAt < 30_000) {
    return { ...cacheC, servedFromCache: true };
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
          headers: { "User-Agent": "ProofMarket-MultiRadar/0.5" },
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
  cacheC = out;
  cacheCAt = now;
  return { ...out, servedFromCache: false };
}

/**
 * Class D Macro fetcher: U.S. Treasury FiscalData Official Average Interest Rates
 */
export async function fetchClassDTreasuryData({ fetchImpl = fetch, forceRefresh = false } = {}) {
  const now = Date.now();
  if (!forceRefresh && cacheDTreasury && now - cacheDTreasuryAt < 10 * 60_000) {
    return { ...cacheDTreasury, servedFromCache: true };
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
      { headers: { "User-Agent": "ProofMarket-MultiRadar/0.5" }, signal: AbortSignal.timeout(5000) }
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

  cacheDTreasury = out;
  cacheDTreasuryAt = now;
  return { ...out, servedFromCache: false };
}

/**
 * Builds the 4-Class Blind Gap Radar payload (strictly zero identity/ticker/contract/direction leaks).
 */
export function buildMultiClassBlindGapRadar(
  {
    quantgapDoc = null,
    classAOverlay = null,
    classBData = null,
    classCData = null,
    classDTreasury = null,
    filterClass = "ALL",
    storeBaseUrl = "https://proofmarket-z9dq.onrender.com",
  } = {}
) {
  const normalizedFilter = String(filterClass || "ALL").trim().toUpperCase();
  const includeClass = (code) => normalizedFilter === "ALL" || normalizedFilter === code;
  const blindSignals = [];
  const classSummary = {};

  // --- CLASS A: Cross-Venue Perp Funding & Basis ---
  if (includeClass("CLASS_A_PERP_FUNDING")) {
    const cryptoGaps = computeMultiVenueCryptoGaps(classAOverlay).filter(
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
        signalId: "GAP-CLASS-A-PERP",
        gapClass: "CLASS_A_PERP_FUNDING",
        classLabel: GAP_CLASS_CATALOG.CLASS_A_PERP_FUNDING.shortLabel,
        accentColor: GAP_CLASS_CATALOG.CLASS_A_PERP_FUNDING.accentColor,
        severity,
        detectedAtUtc: classAOverlay?.realtimeFetchedAtUtc || new Date().toISOString(),
        activeItemsInClass: cryptoGaps.length,
        realMagnitudePreview: `Top perp gap: ${top.fundingAprDivergencePct}% APR cross-venue funding divergence · ${top.markSpreadBps} bps mark spread (${cryptoGaps.length}/8 tracked assets active)`,
        assetIdentity: "LOCKED_UNTIL_PAYMENT",
        venueDirection: "LOCKED_UNTIL_PAYMENT",
        exactPrices: "LOCKED_UNTIL_PAYMENT",
      });
      classSummary.CLASS_A_PERP_FUNDING = { status: "GAP_DETECTED", severity, activeItems: cryptoGaps.length };
    } else {
      classSummary.CLASS_A_PERP_FUNDING = { status: "MONITORING", severity: "CALM", activeItems: 0 };
    }
  }

  // --- CLASS B: Options Implied Volatility (DVOL) & Futures Term-Structure Basis ---
  if (includeClass("CLASS_B_OPTIONS_VOL")) {
    const dvolMap = classBData?.dvol || {};
    const dvolVals = Object.values(dvolMap);
    const termList = Array.isArray(classBData?.futuresTermStructure) ? classBData.futuresTermStructure : [];
    const topTerm = termList[0] || null;
    const ivSpreadPts =
      dvolVals.length >= 2
        ? Number(Math.abs(dvolVals[0].currentIvPct - dvolVals[1].currentIvPct).toFixed(2))
        : 0;
    const maxIvShock = dvolVals.reduce((m, x) => Math.max(m, Math.abs(Number(x.change24hIvPts || 0))), 0);
    const maxBasisApr = topTerm ? Math.abs(Number(topTerm.annualizedBasisAprPct || 0)) : 0;

    if (ivSpreadPts >= 2 || maxIvShock >= 1 || maxBasisApr >= 1.5) {
      const severity =
        ivSpreadPts >= 10 || maxBasisApr >= 8 || maxIvShock >= 4
          ? "HIGH"
          : ivSpreadPts >= 5 || maxBasisApr >= 4
            ? "MEDIUM"
            : "WATCH";
      const parts = [];
      if (ivSpreadPts > 0) parts.push(`${ivSpreadPts} IV pts cross-asset 30d DVOL spread`);
      if (maxBasisApr > 0) parts.push(`${maxBasisApr.toFixed(2)}% APR futures term-structure basis`);
      if (maxIvShock > 0) parts.push(`${maxIvShock.toFixed(2)} pts 24h IV shock`);
      blindSignals.push({
        signalId: "GAP-CLASS-B-OPTIONS-VOL",
        gapClass: "CLASS_B_OPTIONS_VOL",
        classLabel: GAP_CLASS_CATALOG.CLASS_B_OPTIONS_VOL.shortLabel,
        accentColor: GAP_CLASS_CATALOG.CLASS_B_OPTIONS_VOL.accentColor,
        severity,
        detectedAtUtc: classBData?.fetchedAtUtc || new Date().toISOString(),
        activeItemsInClass: termList.length + dvolVals.length,
        realMagnitudePreview: `Vol & term gap: ${parts.join(" · ")}`,
        assetIdentity: "LOCKED_UNTIL_PAYMENT",
        exactContractAndExpiry: "LOCKED_UNTIL_PAYMENT",
        tradeStructureDirection: "LOCKED_UNTIL_PAYMENT",
      });
      classSummary.CLASS_B_OPTIONS_VOL = { status: "GAP_DETECTED", severity, activeItems: termList.length + dvolVals.length };
    } else {
      classSummary.CLASS_B_OPTIONS_VOL = { status: "MONITORING", severity: "CALM", activeItems: 0 };
    }
  }

  // --- CLASS C: On-Chain DEX vs. Regulated CEX Spot Arbitrage ---
  if (includeClass("CLASS_C_DEX_CEX_ARB")) {
    const dexSpreads = (classCData?.spreads || []).filter((s) => s.absSpreadBps >= 1.0);
    if (dexSpreads.length > 0) {
      const top = dexSpreads[0];
      const severity = top.absSpreadBps >= 20 ? "HIGH" : top.absSpreadBps >= 7 ? "MEDIUM" : "WATCH";
      blindSignals.push({
        signalId: "GAP-CLASS-C-DEX-CEX",
        gapClass: "CLASS_C_DEX_CEX_ARB",
        classLabel: GAP_CLASS_CATALOG.CLASS_C_DEX_CEX_ARB.shortLabel,
        accentColor: GAP_CLASS_CATALOG.CLASS_C_DEX_CEX_ARB.accentColor,
        severity,
        detectedAtUtc: classCData?.fetchedAtUtc || new Date().toISOString(),
        activeItemsInClass: dexSpreads.length,
        realMagnitudePreview: `Top DEX vs. CEX spot gap: ${top.absSpreadBps} bps executable spread (${dexSpreads.length}/${classCData?.assetsComparedCount || 6} tracked tokens diverged right now)`,
        assetIdentity: "LOCKED_UNTIL_PAYMENT",
        cexAndDexRoute: "LOCKED_UNTIL_PAYMENT",
        exactSpotPrices: "LOCKED_UNTIL_PAYMENT",
      });
      classSummary.CLASS_C_DEX_CEX_ARB = { status: "GAP_DETECTED", severity, activeItems: dexSpreads.length };
    } else {
      classSummary.CLASS_C_DEX_CEX_ARB = { status: "MONITORING", severity: "CALM", activeItems: 0 };
    }
  }

  // --- CLASS D: Macro U.S. Treasury Yield Curve + 15y EIA Physical Energy + SEC Form 4 Insiders ---
  if (includeClass("CLASS_D_MACRO_PHYSICAL")) {
    const t = quantgapDoc?.telemetry || {};
    const macroFindings = [];
    let severity = "WATCH";

    const ycBps = classDTreasury?.yieldCurveSpreadBps;
    if (ycBps != null && Math.abs(ycBps) >= 15) {
      const regime = ycBps < 0 ? "INVERTED" : "STEEPENING";
      macroFindings.push(`U.S. Treasury curve ${regime} (${ycBps} bps)`);
      if (Math.abs(ycBps) >= 50) severity = "HIGH";
      else if (severity === "WATCH") severity = "MEDIUM";
    }
    if (classDTreasury?.tipsBreakevenProxyPct != null) {
      macroFindings.push(`TIPS implied inflation proxy ${classDTreasury.tipsBreakevenProxyPct}%`);
    }

    const spreads = t.verified_statistical_arbitrage_gaps || {};
    const energyZ = [spreads.brent_vs_wti_spread, spreads.rbob_gasoline_vs_wti_crack]
      .filter((x) => x && Number.isFinite(Number(x.zscore_60d)))
      .reduce((m, s) => Math.max(m, Math.abs(Number(s.zscore_60d))), 0);
    if (energyZ >= 0.75) {
      macroFindings.push(`Physical Energy |60d Z| = ${energyZ.toFixed(2)} (15y EIA WR > 81%)`);
      if (energyZ >= 2.0) severity = "HIGH";
    }

    const secList = Array.isArray(t.sec_edgar_form4_pulse_14d) ? t.sec_edgar_form4_pulse_14d : [];
    const totalForm4 = secList.reduce((acc, x) => acc + Number(x.form4_count_14d || 0), 0);
    if (totalForm4 > 0) {
      macroFindings.push(`${totalForm4} SEC Form 4 insider filings (14d cluster)`);
      if (secList.some((x) => Number(x.open_market_buys_usd_14d || 0) >= 100000)) severity = "HIGH";
    }

    if (macroFindings.length > 0) {
      blindSignals.push({
        signalId: "GAP-CLASS-D-MACRO-PHYSICAL",
        gapClass: "CLASS_D_MACRO_PHYSICAL",
        classLabel: GAP_CLASS_CATALOG.CLASS_D_MACRO_PHYSICAL.shortLabel,
        accentColor: GAP_CLASS_CATALOG.CLASS_D_MACRO_PHYSICAL.accentColor,
        severity,
        detectedAtUtc: classDTreasury?.recordDate || t.generated_at_utc || new Date().toISOString(),
        activeItemsInClass: macroFindings.length,
        realMagnitudePreview: macroFindings.join(" · "),
        assetIdentity: "LOCKED_UNTIL_PAYMENT",
        exactInstrumentsAndInsiders: "LOCKED_UNTIL_PAYMENT",
        directionalPlaybook: "LOCKED_UNTIL_PAYMENT",
      });
      classSummary.CLASS_D_MACRO_PHYSICAL = { status: "GAP_DETECTED", severity, activeItems: macroFindings.length };
    } else {
      classSummary.CLASS_D_MACRO_PHYSICAL = { status: "MONITORING", severity: "CALM", activeItems: 0 };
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
    mode: "MULTI_CLASS_BLIND_LIVE_GAP_RADAR_FREE",
    version: "0.5.0",
    priceUsdc: 0,
    store: "@quantgap",
    filterClass: normalizedFilter,
    availableClasses: Object.values(GAP_CLASS_CATALOG),
    liveGapId,
    gapWindowTtlSeconds: 30,
    ephemeralNotice:
      "Each liveGapId spans 4 classified live trading radars (Class A Perp Funding, Class B Options IV/Term, Class C DEX vs CEX, Class D Macro/Treasury/Physical/SEC). Identities are strictly redacted until Base Mainnet USDC unlock or unique pm_pass_* key redemption.",
    gapDetected,
    statusBadge: gapDetected
      ? `⚡ GAP DETECTADO [${liveGapId}] (${blindSignals.length} clase${blindSignals.length > 1 ? "s" : ""} activa${blindSignals.length > 1 ? "s" : ""}) — IDENTIDAD BLOQUEADA`
      : "MONITORING — NO ACTIVE GAP THRESHOLD TRIGGERED",
    highestSeverity,
    activeGapsCount: blindSignals.length,
    classSummary,
    scannedAtUtc,
    canonicalSnapshotSha256: quantgapDoc?.integrity?.sha256 || null,
    redactionGuarantee:
      "100% real live magnitudes across 4 independent classifications. Zero asset tickers, contract strikes, venue pairs, Long/Short directions, spot prices, or SEC insider names leaked before payment.",
    blindSignals,
    unlockNow: {
      targetLiveGapId: liveGapId,
      singleCall: {
        tier: "SINGLE_CALL",
        priceUsdc: 0.05,
        callsIncluded: 1,
        note: `Unlock ALL 4 classified live gaps for ${liveGapId} right now ($0.05 USDC).`,
      },
      pack5Gaps: {
        tier: "PASS_PACK_5",
        priceUsdc: 0.15,
        callsIncluded: 5,
        validDuration: "24 hours",
        note: "Unique pm_pass_* key to unlock up to 5 different live 4-class snapshots over 24h ($0.03/gap).",
      },
      pass24h: {
        tier: "PASS_24H",
        priceUsdc: 0.3,
        callsIncluded: 25,
        validDuration: "24 hours",
        note: "Unique pm_pass_* key to unlock up to 25 different live 4-class snapshots over 24h ($0.012/gap).",
      },
      mcpTool: "buy_quantgap_physical_macro_snapshot",
      mcpEndpoint: `${storeBaseUrl}/s/quantgap/mcp`,
      restFulfillEndpoint: `${storeBaseUrl}/api/x402/fulfill`,
      storefrontUrl: `${storeBaseUrl}/@quantgap`,
    },
  };
}

/**
 * Fetches all 4 live classifications in parallel and returns either:
 *   - blind radar (for free teaser), or
 *   - full unlocked classified bundle (for paid x402 / pm_pass_* fulfillment).
 */
export async function fetchAllFourClassesLive({
  quantgapDoc = null,
  fetchImpl = fetch,
  forceRefresh = false,
} = {}) {
  const [classAOverlay, classBData, classCData, classDTreasury] = await Promise.all([
    fetchRealtimeCryptoOverlay({ fetchImpl }),
    fetchClassBOptionsVolData({ fetchImpl, forceRefresh }),
    fetchClassCDexCexData({ fetchImpl, forceRefresh }),
    fetchClassDTreasuryData({ fetchImpl, forceRefresh }),
  ]);

  return {
    quantgapDoc,
    classAOverlay,
    classBData,
    classCData,
    classDTreasury,
    unlockedClassifiedMatrix: {
      unlockedAtUtc: new Date().toISOString(),
      CLASS_A_PERP_FUNDING: {
        classification: GAP_CLASS_CATALOG.CLASS_A_PERP_FUNDING,
        topGaps: computeMultiVenueCryptoGaps(classAOverlay),
        rawVenues: {
          hyperliquidPerp: classAOverlay.hyperliquidPerp,
          dydxPerp: classAOverlay.dydxPerp,
          krakenFuturesPerp: classAOverlay.krakenFuturesPerp,
        },
      },
      CLASS_B_OPTIONS_VOL: {
        classification: GAP_CLASS_CATALOG.CLASS_B_OPTIONS_VOL,
        dvol30dImpliedVolatility: classBData.dvol,
        futuresTermStructureBasis: classBData.futuresTermStructure.slice(0, 10),
      },
      CLASS_C_DEX_CEX_ARB: {
        classification: GAP_CLASS_CATALOG.CLASS_C_DEX_CEX_ARB,
        dexVsCexSpotSpreads: classCData.spreads,
      },
      CLASS_D_MACRO_PHYSICAL: {
        classification: GAP_CLASS_CATALOG.CLASS_D_MACRO_PHYSICAL,
        usTreasuryYieldCurve: classDTreasury,
        eia15yPhysicalSpreads: quantgapDoc?.telemetry?.verified_statistical_arbitrage_gaps || null,
        secForm4Insiders14d: quantgapDoc?.telemetry?.sec_edgar_form4_pulse_14d || null,
      },
    },
  };
}
