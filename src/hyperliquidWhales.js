/**
 * QuantGap Hyperliquid Whales & Liquidation Clusters Engine ($0.005 Micro-Endpoint)
 *
 * Queries live on-chain positioning (`clearinghouseState` + `metaAndAssetCtxs`) across
 * verified high-TVL Hyperliquid whale accounts and HLP strategy vaults.
 *
 * Production safety guarantees:
 *   1. 45-second RAM cache (`WHALE_CACHE_TTL_MS = 45_000`) + in-flight request coalescing
 *      to prevent upstream 429 rate-limits while keeping `snapshotAgeSec` fresh.
 *   2. Strict `liquidationPx: null` handling: over-collateralized cross-margin positions
 *      returning `null` are NEVER coerced to `0`; counted explicitly in
 *      `positionsWithNullLiquidationPxCount`.
 *   3. Full sample transparency (`trackedVaultsCount`, `activeVaultsWithPositionsCount`).
 */

export const HYPERLIQUID_INFO_URL = "https://api.hyperliquid.xyz/info";
export const WHALE_CACHE_TTL_MS = 45_000;

// Verified high-TVL Hyperliquid Mainnet whale accounts ($25M-$82M+ each) & HLP active strategy vaults
export const DEFAULT_TRACKED_HYPERLIQUID_VAULTS = Object.freeze([
  { address: "0xecb63caa47c7c4e77f60f1ce858cf28dc2b82b00", kind: "WHALE_TOP_LEADERBOARD" },
  { address: "0xfc667adba8d4837586078f4fdcdc29804337ca06", kind: "WHALE_TOP_LEADERBOARD" },
  { address: "0x856c35038594767646266bc7fd68dc26480e910d", kind: "WHALE_TOP_LEADERBOARD" },
  { address: "0xdf954bbe619273a56e0cfa90dad8382195dc7d72", kind: "WHALE_TOP_LEADERBOARD" },
  { address: "0xf818fa41af44a1b42ba7433f4ec472be40a2c268", kind: "WHALE_TOP_LEADERBOARD" },
  { address: "0x77375a8c9d13bf79afb2a87f1b0ac1dfd5f5bf66", kind: "WHALE_TOP_LEADERBOARD" },
  { address: "0xfe7ce058edc7cfcde9ef8262ba51f8d4796ab7ae", kind: "WHALE_TOP_LEADERBOARD" },
  { address: "0x0b8aa35c28b7c6ab18f11dc168f437a8a69fd4f8", kind: "WHALE_TOP_LEADERBOARD" },
  { address: "0xc926ddba8b7617dbc65712f20cf8e1b58b8598d3", kind: "WHALE_TOP_LEADERBOARD" },
  { address: "0xfc27136e42af1732ddc9ce2605ea9bff1b959d9d", kind: "WHALE_TOP_LEADERBOARD" },
  { address: "0x64b766b07362405a9cc19c2226490f3015929da9", kind: "WHALE_TOP_LEADERBOARD" },
  { address: "0x15a4f009bb324a3fb9e36137136b201e3fe0dfdb", kind: "WHALE_TOP_LEADERBOARD" },
  { address: "0x7fdafde5cfb5465924316eced2d3715494c517d1", kind: "WHALE_TOP_LEADERBOARD" },
  { address: "0xc26cbb6483229e0d0f9a1cab675271eda535b8f4", kind: "WHALE_TOP_LEADERBOARD" },
  { address: "0x010461c14e146ac35fe42271bdc1134ee31c703a", kind: "HLP_STRATEGY_VAULT" },
  { address: "0x31ca8395cf837de08b24da3f660e77761dfb974b", kind: "HLP_STRATEGY_VAULT" },
]);

let cachedSnapshot = null;
let cachedAtMs = 0;
let inFlightPromise = null;

function shortAddr(addr) {
  const s = String(addr || "").toLowerCase();
  return s.length >= 12 ? `${s.slice(0, 6)}...${s.slice(-4)}` : s;
}

function round2(n) {
  return Math.round(Number(n) * 100) / 100;
}

function roundPrice(px) {
  const n = Number(px);
  if (!Number.isFinite(n)) return null;
  if (n >= 100) return Number(n.toFixed(2));
  if (n >= 1) return Number(n.toFixed(4));
  return Number(n.toFixed(6));
}

/**
 * Parses `liquidationPx` strictly: null/empty/non-positive NEVER becomes 0.
 */
export function parseStrictLiquidationPx(rawLiqPx) {
  if (rawLiqPx === null || rawLiqPx === undefined || rawLiqPx === "") return null;
  const num = Number(rawLiqPx);
  if (!Number.isFinite(num) || num <= 0) return null;
  return num;
}

/**
 * Pure deterministic aggregator over fetched Hyperliquid mark prices + clearinghouse states.
 */
export function computeHyperliquidWhalesSnapshot({
  markPricesByCoin = {},
  vaultStates = [],
  trackedVaultsCount = 0,
  fetchedAtMs = Date.now(),
} = {}) {
  const assetMap = new Map();
  const nearTargets = [];
  let activeVaultsWithPositionsCount = 0;
  let totalTrackedAccountValueUsd = 0;
  let positionsAnalyzedCount = 0;
  let positionsWithNullLiquidationPxCount = 0;
  let positionsWithActionableLiqCount = 0;
  let positionsBeyond15PctCount = 0;

  for (const vs of vaultStates) {
    if (!vs || !vs.state) continue;
    const acctVal = Number(vs.state?.marginSummary?.accountValue || 0);
    if (Number.isFinite(acctVal) && acctVal > 0) {
      totalTrackedAccountValueUsd += acctVal;
    }

    const assetPositions = Array.isArray(vs.state.assetPositions) ? vs.state.assetPositions : [];
    let vaultHasQualifyingPos = false;

    for (const entry of assetPositions) {
      const p = entry?.position;
      if (!p || !p.coin) continue;
      const szi = Number(p.szi);
      const notional = Math.abs(Number(p.positionValue || 0));
      if (!Number.isFinite(szi) || szi === 0 || !Number.isFinite(notional) || notional < 10_000) continue;

      vaultHasQualifyingPos = true;
      positionsAnalyzedCount += 1;

      const coin = String(p.coin).toUpperCase();
      const side = szi > 0 ? "LONG" : "SHORT";
      const entryPx = Number(p.entryPx || 0);
      const markPx = Number(markPricesByCoin[coin] || entryPx || 0);
      const liqPx = parseStrictLiquidationPx(p.liquidationPx);
      const leverageVal = Number(p.leverage?.value || 0) || null;

      if (!assetMap.has(coin)) {
        assetMap.set(coin, {
          coin,
          markPrice: markPx > 0 ? roundPrice(markPx) : null,
          longNotionalUsd: 0,
          shortNotionalUsd: 0,
          whalesLongCount: 0,
          whalesShortCount: 0,
          nullLiquidationPxCount: 0,
          within2PctUsd: 0,
          within5PctUsd: 0,
          within10PctUsd: 0,
          within15PctUsd: 0,
          nearestLongLiqPx: null,
          nearestLongLiqDistPct: null,
          nearestShortLiqPx: null,
          nearestShortLiqDistPct: null,
        });
      }
      const agg = assetMap.get(coin);
      if (side === "LONG") {
        agg.longNotionalUsd += notional;
        agg.whalesLongCount += 1;
      } else {
        agg.shortNotionalUsd += notional;
        agg.whalesShortCount += 1;
      }

      if (liqPx === null) {
        positionsWithNullLiquidationPxCount += 1;
        agg.nullLiquidationPxCount += 1;
      } else if (markPx > 0) {
        const distPct = (Math.abs(liqPx - markPx) / markPx) * 100.0;
        // Directional sanity: LONG liquidates below mark, SHORT liquidates above mark
        const directionallyValid = (side === "LONG" && liqPx < markPx) || (side === "SHORT" && liqPx > markPx);
        if (directionallyValid && distPct <= 50.0) {
          if (side === "LONG" && (agg.nearestLongLiqDistPct === null || distPct < agg.nearestLongLiqDistPct)) {
            agg.nearestLongLiqDistPct = round2(distPct);
            agg.nearestLongLiqPx = roundPrice(liqPx);
          }
          if (side === "SHORT" && (agg.nearestShortLiqDistPct === null || distPct < agg.nearestShortLiqDistPct)) {
            agg.nearestShortLiqDistPct = round2(distPct);
            agg.nearestShortLiqPx = roundPrice(liqPx);
          }

          if (distPct <= 15.0) {
            positionsWithActionableLiqCount += 1;
            if (distPct <= 2.0) agg.within2PctUsd += notional;
            if (distPct <= 5.0) agg.within5PctUsd += notional;
            if (distPct <= 10.0) agg.within10PctUsd += notional;
            agg.within15PctUsd += notional;
          } else {
            positionsBeyond15PctCount += 1;
          }

          nearTargets.push({
            coin,
            side,
            notionalUsd: Math.round(notional),
            markPrice: roundPrice(markPx),
            entryPx: entryPx > 0 ? roundPrice(entryPx) : null,
            liquidationPx: roundPrice(liqPx),
            distanceToLiquidationPct: round2(distPct),
            leverageValue: leverageVal,
            vaultKind: vs.kind || "WHALE_TOP_LEADERBOARD",
            accountLabel: shortAddr(vs.address),
          });
        } else {
          positionsBeyond15PctCount += 1;
        }
      }
    }

    if (vaultHasQualifyingPos) activeVaultsWithPositionsCount += 1;
  }

  let totalLongUsd = 0;
  let totalShortUsd = 0;
  const byAsset = [];

  for (const agg of assetMap.values()) {
    const gross = agg.longNotionalUsd + agg.shortNotionalUsd;
    const net = agg.longNotionalUsd - agg.shortNotionalUsd;
    totalLongUsd += agg.longNotionalUsd;
    totalShortUsd += agg.shortNotionalUsd;
    const longBiasPct = gross > 0 ? round2((agg.longNotionalUsd / gross) * 100.0) : 50.0;
    const regime =
      longBiasPct >= 65
        ? "HEAVY_LONG_BIAS"
        : longBiasPct >= 55
          ? "MODERATE_LONG_BIAS"
          : longBiasPct <= 35
            ? "HEAVY_SHORT_BIAS"
            : longBiasPct <= 45
              ? "MODERATE_SHORT_BIAS"
              : "BALANCED";

    byAsset.push({
      coin: agg.coin,
      markPrice: agg.markPrice,
      longNotionalUsd: Math.round(agg.longNotionalUsd),
      shortNotionalUsd: Math.round(agg.shortNotionalUsd),
      grossNotionalUsd: Math.round(gross),
      netExposureUsd: Math.round(net),
      longBiasPct,
      positioningRegime: regime,
      whalesLongCount: agg.whalesLongCount,
      whalesShortCount: agg.whalesShortCount,
      nullLiquidationPxCount: agg.nullLiquidationPxCount,
      liquidationClusters: {
        within2PctUsd: Math.round(agg.within2PctUsd),
        within5PctUsd: Math.round(agg.within5PctUsd),
        within10PctUsd: Math.round(agg.within10PctUsd),
        within15PctUsd: Math.round(agg.within15PctUsd),
        nearestLongLiqPx: agg.nearestLongLiqPx,
        nearestLongLiqDistPct: agg.nearestLongLiqDistPct,
        nearestShortLiqPx: agg.nearestShortLiqPx,
        nearestShortLiqDistPct: agg.nearestShortLiqDistPct,
      },
    });
  }

  byAsset.sort((a, b) => b.grossNotionalUsd - a.grossNotionalUsd);
  nearTargets.sort((a, b) => a.distanceToLiquidationPct - b.distanceToLiquidationPct);

  const totalGrossUsd = totalLongUsd + totalShortUsd;
  const overallLongBiasPct = totalGrossUsd > 0 ? round2((totalLongUsd / totalGrossUsd) * 100.0) : 50.0;

  return {
    productId: "quantgap-hyperliquid-whales-micro",
    priceUsdc: 0.005,
    source: "Hyperliquid Official Mainnet Info API (clearinghouseState + metaAndAssetCtxs)",
    fetchedAtUtc: new Date(fetchedAtMs).toISOString(),
    cacheTtlSeconds: Math.round(WHALE_CACHE_TTL_MS / 1000),
    sampleTransparency: {
      trackedVaultsCount: trackedVaultsCount || vaultStates.length,
      queriedSucceededCount: vaultStates.filter((v) => Boolean(v?.state)).length,
      activeVaultsWithPositionsCount,
      minPositionNotionalFilterUsd: 10_000,
      positionsAnalyzedCount,
      positionsWithNullLiquidationPxCount,
      positionsWithActionableLiqWithin15PctCount: positionsWithActionableLiqCount,
      positionsBeyond15PctOrUnleveredCount: positionsBeyond15PctCount,
      nullLiquidationPolicy:
        "Over-collateralized cross-margin positions returning liquidationPx: null are strictly preserved as null (never coerced to 0).",
    },
    marketSummary: {
      totalTrackedAccountValueUsdM: round2(totalTrackedAccountValueUsd / 1e6),
      totalGrossNotionalUsdM: round2(totalGrossUsd / 1e6),
      totalNetExposureUsdM: round2((totalLongUsd - totalShortUsd) / 1e6),
      overallLongBiasPct,
      overallRegime:
        overallLongBiasPct >= 60
          ? "WHALES_NET_LONG"
          : overallLongBiasPct <= 40
            ? "WHALES_NET_SHORT"
            : "WHALES_BALANCED",
      totalActionableLiquidationWithin5PctUsd: Math.round(
        byAsset.reduce((acc, a) => acc + a.liquidationClusters.within5PctUsd, 0)
      ),
    },
    byAsset: byAsset.slice(0, 20),
    nearestLiquidationTargets: nearTargets.slice(0, 15),
  };
}

/**
 * Fetches live Hyperliquid whale positions & liquidation clusters with a 45-second RAM cache
 * and in-flight coalescing (prevents upstream 429 rate-limits under burst traffic).
 */
export async function fetchHyperliquidWhalesLive({
  roster = DEFAULT_TRACKED_HYPERLIQUID_VAULTS,
  fetchImpl = fetch,
  forceRefresh = false,
  bypassCache = false,
} = {}) {
  const now = Date.now();
  if (!bypassCache && !forceRefresh && cachedSnapshot && now - cachedAtMs < WHALE_CACHE_TTL_MS) {
    return {
      ...cachedSnapshot,
      snapshotAgeSec: Math.max(0, Math.round((now - cachedAtMs) / 1000)),
      servedFromCache: true,
    };
  }

  if (!bypassCache && inFlightPromise) {
    const shared = await inFlightPromise;
    return {
      ...shared,
      snapshotAgeSec: Math.max(0, Math.round((Date.now() - cachedAtMs) / 1000)),
      servedFromCache: true,
    };
  }

  const runFetch = async () => {
    // 1. Fetch live mark prices for all Hyperliquid perp assets
    const markPricesByCoin = {};
    try {
      const mResp = await fetchImpl(HYPERLIQUID_INFO_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ type: "metaAndAssetCtxs" }),
        signal: AbortSignal.timeout(6000),
      });
      if (mResp.ok) {
        const hl = await mResp.json();
        const universe = hl?.[0]?.universe || [];
        const ctxs = hl?.[1] || [];
        for (let i = 0; i < universe.length; i += 1) {
          const name = universe[i]?.name;
          const px = Number(ctxs[i]?.markPx);
          if (name && Number.isFinite(px) && px > 0) {
            markPricesByCoin[String(name).toUpperCase()] = px;
          }
        }
      }
    } catch {
      /* fallback to position entryPx inside aggregator */
    }

    // 2. Fetch clearinghouseState in bounded parallel batches of 6 (polite to Hyperliquid API)
    const vaultStates = [];
    const batchSize = 6;
    for (let i = 0; i < roster.length; i += batchSize) {
      const chunk = roster.slice(i, i + batchSize);
      const settled = await Promise.allSettled(
        chunk.map(async (item) => {
          const resp = await fetchImpl(HYPERLIQUID_INFO_URL, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ type: "clearinghouseState", user: item.address }),
            signal: AbortSignal.timeout(6000),
          });
          if (!resp.ok) return { ...item, state: null };
          const state = await resp.json();
          return { ...item, state };
        })
      );
      for (const s of settled) {
        if (s.status === "fulfilled") vaultStates.push(s.value);
      }
    }

    const fetchedAtMs = Date.now();
    const snap = computeHyperliquidWhalesSnapshot({
      markPricesByCoin,
      vaultStates,
      trackedVaultsCount: roster.length,
      fetchedAtMs,
    });
    if (!bypassCache) {
      cachedSnapshot = snap;
      cachedAtMs = fetchedAtMs;
    }
    return {
      ...snap,
      snapshotAgeSec: 0,
      servedFromCache: false,
    };
  };

  if (bypassCache) return runFetch();

  inFlightPromise = runFetch().finally(() => {
    inFlightPromise = null;
  });
  return inFlightPromise;
}
