/**
 * ProofMarket x402 Automatic Base Mainnet USDC Vending Machine & Prepaid Agent Passes
 *
 * Zero third-party npm dependencies (Node 20+ built-in crypto/fetch only).
 * Supports 2 clean anti-abuse payment tiers from a single Base Mainnet USDC transfer:
 *   - 1x (>= priceUsdc)      -> SINGLE_CALL (1 full real-time delivery, txHash burned against replay)
 *   - 6x (>= priceUsdc * 6)  -> PASS_24H    (24h prepaid pm_pass_* key capped at 25 calls to prevent key-sharing)
 *
 * All verification is fail-closed against Base Mainnet ERC-20 USDC Transfer logs
 * (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`), anti-replay persisted in Upstash Redis,
 * and access passes stored strictly as SHA-256 hashes inside AES-256-GCM envelopes.
 */

import crypto from "node:crypto";
import { activePersistenceBackend, runUpstashCommand } from "./redisStore.js";
import {
  decryptVaultPayload,
  encryptVaultPayload,
  hashSecretSha256,
  isEncryptedVaultEnvelope,
} from "./securityVault.js";

export const BASE_MAINNET_RPC_DEFAULT = "https://mainnet.base.org";
export const BASE_MAINNET_USDC_ADDRESS = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
export const ERC20_TRANSFER_TOPIC =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

const REDIS_USED_TX_KEY = "proofmarket:x402:used-txs:v1";
const REDIS_PASSES_KEY = "proofmarket:x402:passes:v1";

const PASS_TIERS = Object.freeze({
  PASS_24H: { multiplier: 6, maxCalls: 25, ttlMs: 24 * 60 * 60 * 1000, label: "24h Daily Agent Pass (max 25 calls)" },
});

function round6(n) {
  return Math.round(Number(n) * 1e6) / 1e6;
}

export function buildHybridPricingTiers(unitPriceUsdc) {
  const unit = round6(unitPriceUsdc);
  return {
    singleCall: {
      tier: "SINGLE_CALL",
      priceUsdc: unit,
      callsIncluded: 1,
      validDuration: "single-delivery",
      description: "Pay once via Base Mainnet USDC for 1 immediate unlocked real-time delivery (anti-replay txHash).",
    },
    pass24h: {
      tier: "PASS_24H",
      priceUsdc: round6(unit * PASS_TIERS.PASS_24H.multiplier),
      callsIncluded: PASS_TIERS.PASS_24H.maxCalls,
      validDuration: "24 hours",
      description: "Send 6x in one USDC tx to receive an automatic pm_pass_* key for up to 25 real-time calls over 24h (anti-sharing cap).",
    },
  };
}

function decodeTopicAddress(topic) {
  const clean = String(topic || "").toLowerCase().replace(/^0x/, "");
  if (clean.length < 40) return "";
  return `0x${clean.slice(-40)}`;
}

/**
 * Verifies a real Base Mainnet ERC-20 USDC Transfer receipt on-chain (fail-closed).
 */
export async function verifyBaseMainnetUsdcPayment({
  txHash,
  expectedRecipient,
  unitPriceUsdc,
  rpcUrl = process.env.BASE_MAINNET_RPC_URL || BASE_MAINNET_RPC_DEFAULT,
  fetchImpl = fetch,
  timeoutMs = 10000,
} = {}) {
  const cleanHash = String(txHash || "").trim().toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(cleanHash)) {
    return { ok: false, error: "INVALID_TX_HASH_FORMAT", reason: "paymentTxHash must be a 0x-prefixed 64-hex Base Mainnet transaction hash." };
  }
  const recipient = String(expectedRecipient || "").trim().toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(recipient)) {
    return { ok: false, error: "INVALID_RECIPIENT_WALLET", reason: "Store payout wallet is not a valid EVM address." };
  }
  const requiredUnits = BigInt(Math.max(1, Math.round(Number(unitPriceUsdc) * 1e6)));

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let receipt = null;
  try {
    const resp = await fetchImpl(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "eth_getTransactionReceipt",
        params: [cleanHash],
      }),
      signal: controller.signal,
    });
    if (!resp.ok) {
      return { ok: false, error: "BASE_RPC_ERROR", reason: `Base Mainnet RPC returned HTTP ${resp.status}.` };
    }
    const json = await resp.json();
    receipt = json?.result || null;
  } catch (err) {
    return { ok: false, error: "BASE_RPC_UNREACHABLE", reason: err?.message || String(err) };
  } finally {
    clearTimeout(timer);
  }

  if (!receipt) {
    return { ok: false, error: "TX_NOT_FOUND_OR_PENDING", reason: "Transaction receipt not found yet on Base Mainnet (wait 2-4s for confirmation)." };
  }
  if (String(receipt.status || "").toLowerCase() !== "0x1") {
    return { ok: false, error: "TX_REVERTED_ONCHAIN", reason: "Transaction did not succeed on Base Mainnet (status != 0x1)." };
  }

  let matchedUnits = 0n;
  let payerAddress = null;
  for (const log of receipt.logs || []) {
    const addr = String(log.address || "").toLowerCase();
    const topics = Array.isArray(log.topics) ? log.topics : [];
    if (addr !== BASE_MAINNET_USDC_ADDRESS) continue;
    if (String(topics[0] || "").toLowerCase() !== ERC20_TRANSFER_TOPIC) continue;
    if (decodeTopicAddress(topics[2]) !== recipient) continue;
    try {
      const val = BigInt(log.data || "0x0");
      if (val > 0n) {
        matchedUnits += val;
        if (!payerAddress) payerAddress = decodeTopicAddress(topics[1]);
      }
    } catch {
      /* ignore malformed log data */
    }
  }

  if (matchedUnits < requiredUnits) {
    return {
      ok: false,
      error: "INSUFFICIENT_OR_MISSING_USDC_TRANSFER",
      reason: `Expected >= ${Number(requiredUnits) / 1e6} USDC transfer to ${recipient} on Base Mainnet; observed ${Number(matchedUnits) / 1e6} USDC.`,
      observedUsdc: round6(Number(matchedUnits) / 1e6),
      requiredUsdc: round6(Number(requiredUnits) / 1e6),
    };
  }

  const paidUsdc = round6(Number(matchedUnits) / 1e6);
  const tier24hUnits = requiredUnits * BigInt(PASS_TIERS.PASS_24H.multiplier);
  const grantedTier = matchedUnits >= tier24hUnits ? "PASS_24H" : "SINGLE_CALL";

  return {
    ok: true,
    txHash: cleanHash,
    blockNumber: receipt.blockNumber || null,
    payerAddress,
    recipientAddress: recipient,
    paidUsdc,
    paidMicroUnits: Number(matchedUnits),
    grantedTier,
  };
}

export class X402FulfillmentLedger {
  constructor({ fetchImpl = fetch, ephemeralMemoryOnly = false } = {}) {
    this.fetchImpl = fetchImpl;
    this.ephemeralMemoryOnly = Boolean(ephemeralMemoryOnly);
    this.usedTxs = new Map();
    this.passes = new Map();
  }

  async isTxConsumed(txHash) {
    const clean = String(txHash || "").trim().toLowerCase();
    if (this.usedTxs.has(clean)) return true;
    if (!this.ephemeralMemoryOnly && activePersistenceBackend() === "upstash-redis") {
      const exists = await runUpstashCommand(["HEXISTS", REDIS_USED_TX_KEY, clean], { fetchImpl: this.fetchImpl });
      if (Number(exists) === 1) {
        this.usedTxs.set(clean, { persisted: true });
        return true;
      }
    }
    return false;
  }

  async markTxConsumed(txHash, meta = {}) {
    const clean = String(txHash || "").trim().toLowerCase();
    const record = { ...meta, consumedAt: new Date().toISOString() };
    this.usedTxs.set(clean, record);
    if (!this.ephemeralMemoryOnly && activePersistenceBackend() === "upstash-redis") {
      await runUpstashCommand(["HSET", REDIS_USED_TX_KEY, clean, JSON.stringify(record)], {
        fetchImpl: this.fetchImpl,
      });
    }
  }

  async issueAccessPass({ storeHandle, tier, txHash, paidUsdc, nowMs = Date.now() }) {
    const spec = PASS_TIERS[tier];
    if (!spec) return null;
    const rawPassKey = `pm_pass_${crypto.randomBytes(24).toString("hex")}`;
    const keyHash = hashSecretSha256(rawPassKey);
    const passRecord = {
      keyHash,
      storeHandle: String(storeHandle).toLowerCase(),
      tier,
      maxCalls: spec.maxCalls,
      remainingCalls: Math.max(0, spec.maxCalls - 1), // current fulfillment consumes call #1
      issuedAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + spec.ttlMs).toISOString(),
      sourceTxHash: txHash,
      paidUsdc,
    };
    this.passes.set(keyHash, passRecord);
    if (!this.ephemeralMemoryOnly && activePersistenceBackend() === "upstash-redis") {
      const encrypted = encryptVaultPayload(passRecord);
      await runUpstashCommand(["HSET", REDIS_PASSES_KEY, keyHash, JSON.stringify(encrypted)], {
        fetchImpl: this.fetchImpl,
      });
    }
    return {
      accessPassKey: rawPassKey,
      tier,
      storeHandle: passRecord.storeHandle,
      remainingCalls: passRecord.remainingCalls,
      maxCalls: passRecord.maxCalls,
      expiresAt: passRecord.expiresAt,
      usageHint: "Pass this pm_pass_* key via x-access-pass-key header or accessPassKey argument to call any product in this store without new on-chain txs.",
    };
  }

  async _loadPassRecord(keyHash) {
    if (this.passes.has(keyHash)) return this.passes.get(keyHash);
    if (!this.ephemeralMemoryOnly && activePersistenceBackend() === "upstash-redis") {
      const raw = await runUpstashCommand(["HGET", REDIS_PASSES_KEY, keyHash], { fetchImpl: this.fetchImpl });
      if (raw) {
        try {
          const parsed = JSON.parse(raw);
          const rec = isEncryptedVaultEnvelope(parsed) ? decryptVaultPayload(parsed) : parsed;
          if (rec?.keyHash === keyHash) {
            this.passes.set(keyHash, rec);
            return rec;
          }
        } catch {
          return null;
        }
      }
    }
    return null;
  }

  async consumeAccessPass(rawPassKey, storeHandle, { nowMs = Date.now() } = {}) {
    const clean = String(rawPassKey || "").trim();
    if (!clean.startsWith("pm_pass_")) {
      return { ok: false, status: 401, error: "INVALID_ACCESS_PASS_FORMAT", reason: "Access pass must start with pm_pass_." };
    }
    const keyHash = hashSecretSha256(clean);
    const rec = await this._loadPassRecord(keyHash);
    if (!rec) {
      return { ok: false, status: 403, error: "ACCESS_PASS_NOT_FOUND", reason: "Access pass key is invalid or unknown." };
    }
    if (rec.storeHandle !== String(storeHandle || "").toLowerCase()) {
      return {
        ok: false,
        status: 403,
        error: "ACCESS_PASS_WRONG_STORE",
        reason: `This pass is scoped strictly to '@${rec.storeHandle}', not '@${storeHandle}'.`,
      };
    }
    if (Date.parse(rec.expiresAt) <= nowMs) {
      return { ok: false, status: 402, error: "ACCESS_PASS_EXPIRED", reason: `Access pass expired at ${rec.expiresAt}. Send a new USDC payment to renew.` };
    }
    if (rec.remainingCalls <= 0) {
      return { ok: false, status: 402, error: "ACCESS_PASS_DEPLETED", reason: "Access pass call quota reached 0. Send a new USDC payment to renew." };
    }

    rec.remainingCalls -= 1;
    rec.lastUsedAt = new Date(nowMs).toISOString();
    this.passes.set(keyHash, rec);
    if (!this.ephemeralMemoryOnly && activePersistenceBackend() === "upstash-redis") {
      const encrypted = encryptVaultPayload(rec);
      await runUpstashCommand(["HSET", REDIS_PASSES_KEY, keyHash, JSON.stringify(encrypted)], {
        fetchImpl: this.fetchImpl,
      });
    }
    return {
      ok: true,
      tier: rec.tier,
      remainingCalls: rec.remainingCalls,
      maxCalls: rec.maxCalls,
      expiresAt: rec.expiresAt,
    };
  }
}

// 30-second micro-cache for real-time crypto funding & mark prices overlay
let cachedRealtime = null;
let cachedRealtimeAtMs = 0;

export async function fetchRealtimeCryptoOverlay({ fetchImpl = fetch } = {}) {
  const now = Date.now();
  if (cachedRealtime && now - cachedRealtimeAtMs < 30_000) {
    return { ...cachedRealtime, servedFrom30sCache: true };
  }

  const overlay = {
    realtimeFetchedAtUtc: new Date(now).toISOString(),
    refreshCadenceSeconds: 30,
    binancePerp: {},
    hyperliquidPerp: {},
  };

  await Promise.all([
    (async () => {
      try {
        const resp = await fetchImpl("https://fapi.binance.com/fapi/v1/premiumIndex", {
          signal: AbortSignal.timeout(4000),
        });
        if (!resp.ok) return;
        const rows = await resp.json();
        for (const sym of ["BTCUSDT", "ETHUSDT", "SOLUSDT"]) {
          const r = Array.isArray(rows) ? rows.find((x) => x.symbol === sym) : null;
          if (r) {
            const fr8h = Number(r.lastFundingRate);
            overlay.binancePerp[sym] = {
              markPrice: Number(Number(r.markPrice).toFixed(2)),
              funding8hPct: Number((fr8h * 100).toFixed(4)),
              annualizedAprPct: Number((fr8h * 3 * 365 * 100).toFixed(2)),
            };
          }
        }
      } catch {
        /* non-fatal */
      }
    })(),
    (async () => {
      try {
        const resp = await fetchImpl("https://api.hyperliquid.xyz/info", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ type: "metaAndAssetCtxs" }),
          signal: AbortSignal.timeout(4000),
        });
        if (!resp.ok) return;
        const hl = await resp.json();
        const universe = hl?.[0]?.universe || [];
        const ctxs = hl?.[1] || [];
        for (const coin of ["BTC", "ETH", "SOL"]) {
          const idx = universe.findIndex((u) => u.name === coin);
          if (idx >= 0 && ctxs[idx]) {
            const fr1h = Number(ctxs[idx].funding);
            overlay.hyperliquidPerp[coin] = {
              markPrice: Number(Number(ctxs[idx].markPx).toFixed(2)),
              funding1hPct: Number((fr1h * 100).toFixed(5)),
              annualizedAprPct: Number((fr1h * 24 * 365 * 100).toFixed(2)),
            };
          }
        }
      } catch {
        /* non-fatal */
      }
    })(),
  ]);

  cachedRealtime = overlay;
  cachedRealtimeAtMs = now;
  return { ...overlay, servedFrom30sCache: false };
}

/**
 * Fetches the full unlocked deliverable for a paid product (with real-time overlay for QuantGap).
 */
export async function buildUnlockedProductDeliverable(product, { fetchImpl = fetch } = {}) {
  let upstreamPayload = null;
  if (product.endpointUrl && /^https:\/\//i.test(product.endpointUrl) && /\.json(\?.*)?$/i.test(product.endpointUrl)) {
    try {
      const resp = await fetchImpl(product.endpointUrl, {
        headers: { "User-Agent": "ProofMarket-x402-Fulfillment/0.4" },
        signal: AbortSignal.timeout(8000),
      });
      if (resp.ok) upstreamPayload = await resp.json();
    } catch {
      /* non-fatal */
    }
  }

  const realtimeOverlay =
    product.id === "quantgap-physical-macro-snapshot"
      ? await fetchRealtimeCryptoOverlay({ fetchImpl })
      : null;

  // Compute unlocked live gap breakdown (exact tickers, venues & statistical direction) for paid delivery
  let unlockedLiveGaps = null;
  if (realtimeOverlay) {
    const cryptoGaps = [];
    for (const [bSym, hlSym] of [
      ["BTCUSDT", "BTC"],
      ["ETHUSDT", "ETH"],
      ["SOLUSDT", "SOL"],
    ]) {
      const b = realtimeOverlay.binancePerp?.[bSym];
      const h = realtimeOverlay.hyperliquidPerp?.[hlSym];
      if (!b || !h) continue;
      const aprDiff = Number((b.annualizedAprPct - h.annualizedAprPct).toFixed(2));
      const avgPx = (b.markPrice + h.markPrice) / 2;
      const basisBps = avgPx > 0 ? Number((((b.markPrice - h.markPrice) / avgPx) * 10000).toFixed(2)) : 0;
      cryptoGaps.push({
        asset: hlSym,
        binanceMarkPrice: b.markPrice,
        hyperliquidMarkPrice: h.markPrice,
        markSpreadBpsBinanceMinusHl: basisBps,
        binanceFundingAprPct: b.annualizedAprPct,
        hyperliquidFundingAprPct: h.annualizedAprPct,
        fundingAprDivergencePct: Number(Math.abs(aprDiff).toFixed(2)),
        fundingCarryDirection:
          aprDiff >= 0
            ? `SHORT_${bSym}_BINANCE_PERP / LONG_${hlSym}_HYPERLIQUID_PERP`
            : `SHORT_${hlSym}_HYPERLIQUID_PERP / LONG_${bSym}_BINANCE_PERP`,
      });
    }
    cryptoGaps.sort((a, b) => b.fundingAprDivergencePct - a.fundingAprDivergencePct);
    unlockedLiveGaps = {
      unlockedAtUtc: realtimeOverlay.realtimeFetchedAtUtc,
      topCryptoPerpGaps: cryptoGaps,
      note: "Exact live asset identities, venue prices & carry directions unlocked exclusively after verified USDC payment or active 24h Pass.",
    };
  }

  const deliverable = {
    productId: product.id,
    title: product.title,
    deliveryType: product.deliveryType,
    unlockedAtUtc: new Date().toISOString(),
    endpointUrl: product.endpointUrl || null,
    skillMarkdown: product.skillMarkdown || null,
    fullDataPayload: upstreamPayload,
    ...(realtimeOverlay ? { liveRealtimeOverlay: realtimeOverlay } : {}),
    ...(unlockedLiveGaps ? { unlockedLiveGaps } : {}),
  };

  const deliverableSha256 = crypto
    .createHash("sha256")
    .update(JSON.stringify(deliverable), "utf8")
    .digest("hex");

  return { deliverable, deliverableSha256 };
}
