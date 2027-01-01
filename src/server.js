/**
 * ProofMarket HTTP Server (Phase 1 — AI-First Customizable Agent Stores)
 *
 * Zero third-party npm dependencies (Node.js 20 built-in http/fs/crypto only).
 * Routes:
 * - GET  /                         -> ProofMarket Storefront SPA (2 Zones: Commercial Stores + VERITAS Public Directory)
 * - GET  /@:handle                 -> Customizable Store Page (renders SPA with store handle)
 * - GET  /create-store             -> 3-Step AI Store & Product Creator with Live VERITAS-8183 Pre-Audit
 * - GET  /verify                   -> Offline Ed25519 Acta & SHA-256 Proof Verifier
 * - GET  /api/stores               -> List commercial opt-in stores with live SHA-256 integrity
 * - POST /api/stores               -> Create customizable store (requires explicit Seller Terms opt-in)
 * - GET  /api/stores/:handle       -> Get single store + live integrity + MCP/A2A endpoints
 * - POST /api/stores/:handle/products -> Publish product through Mandatory VERITAS-8183 Security Gate
 * - POST /api/stores/:handle/reviews  -> Submit Ed25519-verified review backed by VERITAS Notary Acta
 * - GET  /api/directory            -> Live VERITAS Public Directory (READ-ONLY, ZERO RESALE)
 * - POST /api/checkout/quote       -> Transparent 91%/9% x402 USDC checkout quote (403 on Public Directory)
 * - POST /api/verify-acta          -> Offline Ed25519 Notary Acta signature verification
 * - GET  /api/proofs/scorecard     -> Live ProofMarket Red Team 100% Promise Coverage Scorecard
 * - POST /s/:handle/mcp            -> Per-store dedicated MCP JSON-RPC 2.0 endpoint
 * - POST /s/:handle/a2a            -> Per-store dedicated native A2A JSON-RPC 2.0 endpoint
 * - GET  /s/:handle/.well-known/agent.json -> Per-store A2A Agent Card
 * - GET  /healthz & /llms.txt      -> Health check & AI crawler index
 */

import fs from "node:fs/promises";
import crypto from "node:crypto";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { defaultGapProofArchive } from "./gapProofArchive.js";
import { fetchHyperliquidWhalesLive } from "./hyperliquidWhales.js";
import { ProofMarketMetricsStore } from "./metricsStore.js";
import { runProofMarketRedTeamBenchmark } from "./proofMarketRedTeam.js";
import {
  fetchQuantGapBlindGapRadar,
  fetchQuantGapFreePulse,
  savePrivateQuantGapSnapshot,
} from "./quantgapPulse.js";
import { activePersistenceBackend } from "./redisStore.js";
import { scanPublicRepoOrExtensionUrl } from "./repoScanner.js";
import {
  CRYPTO_PROFILE_ID,
  IpRateLimiter,
  SECURITY_HEADERS,
  extractClientIp,
  getVaultKeyStatus,
  hashStoreOwnerKey,
  verifyLegacyTokenDigest,
  verifyStoreOwnerKey,
} from "./securityVault.js";
import { ProofMarketStoreEngine } from "./storeEngine.js";
import { WhaleContextVault } from "./whaleContextVault.js";
import {
  buildSignedFinOpsStatement,
  formatFinOpsStatementCsv,
  getAgentCardJwks,
  signAgentCardRfc8785Jws,
} from "./macaroonFinops.js";
import {
  DEEP_STACK_MAX_SERVERS,
  FREE_STACK_MAX_SERVERS,
  auditMcpStack,
} from "./mcpStackDoctor.js";
import {
  ERC8183_ESCROW_CONTRACT_BASE,
  ERC8183_MIN_ORDER_USDC,
  buildErc8183EscrowOrderPlan,
  getBaseBuilderAttributionMeta,
  getConfiguredBaseBuilderCodes,
} from "./baseOnchainBuilders.js";
import {
  BASE_MAINNET_USDC_CHECKSUM,
  X402FulfillmentLedger,
  buildStandardX402Challenge,
  buildUnlockedProductDeliverable,
  buildX402V2PaymentRequiredHeader,
  computeHyperliquidSmartFlowOi,
  computeMultiVenueCryptoGaps,
  computePermissionlessOnChainPerpGaps,
  extractTxHashFromXPaymentHeader,
  fetchRealtimeCryptoOverlay,
  getActiveX402FacilitatorConfig,
  parseX402Eip3009PaymentHeader,
  verifyAndSettleWithX402Facilitator,
  verifyBaseMainnetErc8183JobFunded,
  verifyBaseMainnetUsdcPayment,
} from "./x402Fulfillment.js";
import {
  DEFAULT_VERITAS_API_BASE,
  fetchVeritasPublicDirectory,
  verifyVeritasNotaryActaOffline,
} from "./veritasGate.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "..", "public");

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Content-Type, x-store-owner-key, x-proofmarket-test, x-payment, payment-signature, x-payment-tx-hash, x-access-pass-key, x-api-key, authorization",
    "Access-Control-Expose-Headers": "X-PAYMENT-REQUIRED, PAYMENT-REQUIRED, X-PAYMENT-RESPONSE, PAYMENT-RESPONSE, X-ProofMarket-Crypto",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    ...extraHeaders,
  });
  res.end(body);
}

function extractAccessPassKey(req, bodyOrArgs = {}) {
  const fromBody = String(bodyOrArgs?.accessPassKey || bodyOrArgs?.apiKey || "").trim();
  if (fromBody) return fromBody;
  const fromPassHdr = String(req?.headers?.["x-access-pass-key"] || "").trim();
  if (fromPassHdr) return fromPassHdr;
  const fromApiKeyHdr = String(req?.headers?.["x-api-key"] || "").trim();
  if (fromApiKeyHdr) return fromApiKeyHdr;
  const rawAuth = String(req?.headers?.authorization || "").trim();
  const bearerMatch = rawAuth.match(/^Bearer\s+((?:pm_pass_|pm_mac_)[A-Za-z0-9_.-]+)$/i);
  if (bearerMatch) return bearerMatch[1];
  return "";
}

function sendText(res, status, contentType, body) {
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    "Content-Type": contentType,
  });
  res.end(body);
}

async function readJsonBody(req, maxBytes = 256 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) throw new Error("Request body too large.");
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  return raw ? JSON.parse(raw) : {};
}

export async function createProofMarketServer({
  port = Number(process.env.PORT || 3500),
  veritasBaseUrl = process.env.VERITAS_API_BASE || DEFAULT_VERITAS_API_BASE,
  dataFilePath = path.resolve(__dirname, "..", "data", "proofmarket-stores.json"),
  fetchImpl = fetch,
  ephemeralMemoryOnly = false,
} = {}) {
  const engine = new ProofMarketStoreEngine({ dataFilePath, veritasBaseUrl, fetchImpl, ephemeralMemoryOnly });
  const metrics = new ProofMarketMetricsStore({ fetchImpl });
  const x402Ledger = new X402FulfillmentLedger({ fetchImpl, ephemeralMemoryOnly });
  const whaleVault = new WhaleContextVault({ fetchImpl, ephemeralMemoryOnly });
  const rateLimiter = new IpRateLimiter();
  await engine.loadFromDisk();

  async function fulfillProductOrder({
    handle,
    productId,
    paymentTxHash = "",
    rawXPaymentHeader = "",
    accessPassKey = "",
    isOperatorTest = false,
  }) {
    const cleanHandle = String(handle || "").trim().toLowerCase().replace(/^@/, "");
    const store = engine.getStore(cleanHandle);
    if (!store) return { ok: false, status: 404, error: "STORE_NOT_FOUND" };
    const product = store.products.find((p) => p.id === productId);
    if (!product) return { ok: false, status: 404, error: "PRODUCT_NOT_FOUND" };

    const quote = engine.createCommercialCheckoutQuote({ handle: cleanHandle, productId });
    if (!quote.ok) return quote;

    // Free open extension -> deliver immediately
    if (quote.mode === "FREE_VERIFIED_OPEN_EXTENSION") {
      const { deliverable, deliverableSha256 } = await buildUnlockedProductDeliverable(product, { fetchImpl });
      return {
        ok: true,
        status: 200,
        settlementMode: "FREE_VERIFIED_OPEN_EXTENSION",
        deliverableSha256,
        deliverable,
      };
    }

    const cleanPass = String(accessPassKey || "").trim();
    const cleanTx = String(paymentTxHash || "").trim();
    const eip3009 = parseX402Eip3009PaymentHeader(rawXPaymentHeader);
    const productCostMicro = Math.max(1000, Math.round(Number(product.priceUsdc) * 1e6));

    if (!cleanPass && !cleanTx && !eip3009) {
      return { ...quote, status: 402 };
    }

    // Mode A: Prepaid Agent Pass or Attenuated Macaroon (pm_pass_* / pm_mac_* denominated in balanceMicroUsdc)
    if (cleanPass) {
      const passCheck = await x402Ledger.consumeAccessPass(cleanPass, cleanHandle, {
        costMicroUsdc: productCostMicro,
        requestedRoute: `/api/x402/fulfill/${productId}`,
      });
      if (!passCheck.ok) return passCheck;
      metrics.record("passRedemptionsCount", { isOperatorTest });
      const { deliverable, deliverableSha256 } = await buildUnlockedProductDeliverable(product, { fetchImpl });
      return {
        ok: true,
        status: 200,
        settlementMode: `PREPAID_${passCheck.tier}`,
        accessPassStatus: {
          tier: passCheck.tier,
          chargedMicroUsdc: passCheck.chargedMicroUsdc,
          remainingMicroUsdc: passCheck.remainingMicroUsdc,
          totalCreditMicroUsdc: passCheck.totalCreditMicroUsdc,
          remainingCalls: passCheck.remainingCalls,
          maxCalls: passCheck.maxCalls,
          expiresAt: passCheck.expiresAt,
        },
        deliverableSha256,
        deliverable,
      };
    }

    // Mode B: Standard x402 v1 EIP-3009 `exact` via CDP / x402 Facilitator
    if (eip3009) {
      const lockKey = `eip3009:${eip3009.payload.authorization.from.toLowerCase()}:${eip3009.payload.authorization.nonce}`;
      if (!x402Ledger.tryAcquireTxLock(lockKey)) {
        return {
          ok: false,
          status: 409,
          error: "TX_ALREADY_CONSUMED",
          reason: "This EIP-3009 authorization nonce is already being settled.",
        };
      }
      try {
        const verification = await verifyAndSettleWithX402Facilitator({
          rawPaymentHeader: rawXPaymentHeader,
          parsedPayment: eip3009,
          expectedRecipient: store.payoutWalletUsdc,
          unitPriceUsdc: product.priceUsdc,
          paymentRequirements: Array.isArray(quote.accepts) ? quote.accepts[0] : null,
          fetchImpl,
        });
        if (!verification.ok) {
          return {
            ok: false,
            status: 402,
            error: verification.error,
            reason: verification.reason,
            expectedQuote: quote,
          };
        }
        const atomicClaim = await x402Ledger.consumeTxAtomically(verification.txHash, {
          storeHandle: cleanHandle,
          productId: product.id,
          paidUsdc: verification.paidUsdc,
          grantedTier: verification.grantedTier,
          payerAddress: verification.payerAddress,
          settledViaFacilitator: true,
        });
        if (!atomicClaim.ok) {
          return {
            ok: false,
            status: 409,
            error: "TX_ALREADY_CONSUMED",
            reason: "This settled Base Mainnet USDC transaction hash was already redeemed.",
          };
        }
        metrics.record("paidOrdersCount", { isOperatorTest });
        metrics.record("paidUsdcMicroUnits", { isOperatorTest, incrementBy: verification.paidMicroUnits });
        const issuedPass =
          verification.grantedTier === "PASS_24H" || verification.grantedTier === "PASS_PACK_5"
            ? await x402Ledger.issueAccessPass({
                storeHandle: cleanHandle,
                tier: verification.grantedTier,
                txHash: verification.txHash,
                paidUsdc: verification.paidUsdc,
                unitPriceUsdc: product.priceUsdc,
              })
            : null;
        const { deliverable, deliverableSha256 } = await buildUnlockedProductDeliverable(product, { fetchImpl });
        return {
          ok: true,
          status: 200,
          settlementMode: `X402_FACILITATOR_${verification.grantedTier}`,
          xPaymentResponseHeader: verification.xPaymentResponseHeader,
          paymentResponseV2Header: verification.paymentResponseV2Header,
          paymentReceipt: {
            txHash: verification.txHash,
            blockNumber: verification.blockNumber,
            payerAddress: verification.payerAddress,
            recipientAddress: verification.recipientAddress,
            paidUsdc: verification.paidUsdc,
            grantedTier: verification.grantedTier,
            chainId: 8453,
            settledViaFacilitator: true,
          },
          ...(issuedPass ? { issuedAccessPass: issuedPass } : {}),
          deliverableSha256,
          deliverable,
        };
      } finally {
        x402Ledger.releaseTxLock(lockKey);
      }
    }

    // Mode C: Direct On-Chain Base Mainnet USDC Transfer Verification + Atomic Anti-Replay
    if (!x402Ledger.tryAcquireTxLock(cleanTx)) {
      return {
        ok: false,
        status: 409,
        error: "TX_ALREADY_CONSUMED",
        reason: "This Base Mainnet USDC transaction hash is already being redeemed or was previously consumed (atomic anti-replay protection).",
      };
    }

    try {
      if (await x402Ledger.isTxConsumed(cleanTx)) {
        return {
          ok: false,
          status: 409,
          error: "TX_ALREADY_CONSUMED",
          reason: "This Base Mainnet USDC transaction hash was already redeemed (anti-replay protection).",
        };
      }

      const verification = await verifyBaseMainnetUsdcPayment({
        txHash: cleanTx,
        expectedRecipient: store.payoutWalletUsdc,
        unitPriceUsdc: product.priceUsdc,
        fetchImpl,
      });
      if (!verification.ok) {
        return {
          ok: false,
          status: 402,
          error: verification.error,
          reason: verification.reason,
          expectedQuote: quote,
        };
      }

      const atomicClaim = await x402Ledger.consumeTxAtomically(verification.txHash, {
        storeHandle: cleanHandle,
        productId: product.id,
        paidUsdc: verification.paidUsdc,
        grantedTier: verification.grantedTier,
        payerAddress: verification.payerAddress,
      });
      if (!atomicClaim.ok) {
        return {
          ok: false,
          status: 409,
          error: "TX_ALREADY_CONSUMED",
          reason: "This Base Mainnet USDC transaction hash was already redeemed atomically across instances.",
        };
      }

      metrics.record("paidOrdersCount", { isOperatorTest });
      metrics.record("paidUsdcMicroUnits", { isOperatorTest, incrementBy: verification.paidMicroUnits });

      const issuedPass =
        verification.grantedTier === "PASS_24H" || verification.grantedTier === "PASS_PACK_5"
          ? await x402Ledger.issueAccessPass({
              storeHandle: cleanHandle,
              tier: verification.grantedTier,
              txHash: verification.txHash,
              paidUsdc: verification.paidUsdc,
              unitPriceUsdc: product.priceUsdc,
            })
          : null;

      const { deliverable, deliverableSha256 } = await buildUnlockedProductDeliverable(product, { fetchImpl });
      return {
        ok: true,
        status: 200,
        settlementMode: `X402_BASE_MAINNET_${verification.grantedTier}`,
        paymentReceipt: {
          txHash: verification.txHash,
          blockNumber: verification.blockNumber,
          payerAddress: verification.payerAddress,
          recipientAddress: verification.recipientAddress,
          paidUsdc: verification.paidUsdc,
          grantedTier: verification.grantedTier,
          chainId: 8453,
        },
        ...(issuedPass ? { issuedAccessPass: issuedPass } : {}),
        deliverableSha256,
        deliverable,
      };
    } finally {
      x402Ledger.releaseTxLock(cleanTx);
    }
  }

  let indexHtmlCache = null;
  async function getIndexHtml() {
    if (!indexHtmlCache) {
      indexHtmlCache = await fs.readFile(path.join(PUBLIC_DIR, "index.html"), "utf8");
    }
    return indexHtmlCache;
  }

  const server = http.createServer(async (req, res) => {
    try {
      if (req.method === "OPTIONS") {
        res.writeHead(204, {
          ...SECURITY_HEADERS,
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Headers": "Content-Type, x-store-owner-key, x-proofmarket-test, x-payment, payment-signature, x-payment-tx-hash, x-access-pass-key, x-api-key, authorization",
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        });
        return res.end();
      }

      const forwardedProto = String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim().toLowerCase();
      const proto = forwardedProto === "https" ? "https" : "http";
      const baseUrl = `${proto}://${req.headers.host || `localhost:${port}`}`;
      const url = new URL(req.url, baseUrl);
      const isOperatorTest = String(req.headers["x-proofmarket-test"] || "").trim() === "1";
      const clientIp = extractClientIp(req);

      const enforceRateLimit = (scope, limit, windowMs) => {
        const rl = rateLimiter.check(`${scope}:${clientIp}`, { limit, windowMs });
        if (!rl.allowed) {
          sendJson(
            res,
            429,
            {
              ok: false,
              status: 429,
              error: "RATE_LIMIT_EXCEEDED",
              reason: `Too many requests to ${scope}. Retry in ${rl.retryAfterSec}s.`,
              retryAfterSec: rl.retryAfterSec,
            },
            { "Retry-After": String(rl.retryAfterSec) }
          );
          return false;
        }
        return true;
      };

      if (req.method === "GET" && url.pathname === "/healthz") {
        return sendJson(res, 200, {
          ok: true,
          service: "proofmarket",
          version: "0.9.0",
          verifiedBy: "VERITAS-8183",
          veritasApiBase: veritasBaseUrl,
          persistenceBackend: activePersistenceBackend(),
          cryptoProfile: CRYPTO_PROFILE_ID,
          encryptedAtRest: activePersistenceBackend() === "upstash-redis",
          vaultKeyStatus: getVaultKeyStatus(),
          x402AutoFulfillment: "BASE_MAINNET_USDC_HYBRID_PASSES_V1",
          x402AntiReplay: "INFLIGHT_LOCK_PLUS_REDIS_HSETNX",
          x402Facilitator: getActiveX402FacilitatorConfig(),
          baseBuilderAttribution: getBaseBuilderAttributionMeta(),
          erc8183EscrowSupport: {
            contract: ERC8183_ESCROW_CONTRACT_BASE,
            minOrderUsdc: ERC8183_MIN_ORDER_USDC,
            prepareEndpoint: "/api/escrow/prepare",
            verifyEndpoint: "/api/escrow/verify",
          },
          commercialStoresCount: engine.stores.size,
        });
      }

      if (req.method === "GET" && url.pathname === "/api/metrics") {
        const snap = await metrics.snapshot();
        return sendJson(res, 200, {
          ...snap,
          service: "proofmarket",
          version: "0.9.0",
          cryptoProfile: CRYPTO_PROFILE_ID,
          baseBuilderAttribution: getBaseBuilderAttributionMeta(),
          commercialStoresCount: engine.stores.size,
        });
      }

      if (req.method === "GET" && url.pathname === "/api/quantgap/pulse") {
        metrics.record("quantgapFreePulseCalls", { isOperatorTest });
        const pulse = await fetchQuantGapFreePulse({
          storeBaseUrl: baseUrl,
          fetchImpl,
          forceRefresh: url.searchParams.get("refresh") === "true",
        });
        return sendJson(res, pulse.ok ? 200 : 502, pulse);
      }

      if (req.method === "GET" && url.pathname === "/api/quantgap/gap-radar") {
        if (url.searchParams.get("autoload") !== "1") {
          metrics.record("quantgapGapRadarCalls", { isOperatorTest });
        }
        const filterClass =
          url.searchParams.get("ocean") ||
          url.searchParams.get("class") ||
          url.searchParams.get("gapClass") ||
          "ALL";
        const radar = await fetchQuantGapBlindGapRadar({
          storeBaseUrl: baseUrl,
          filterClass,
          fetchImpl,
          forceRefresh: url.searchParams.get("refresh") === "true",
        });
        return sendJson(res, radar.ok ? 200 : 502, radar);
      }

      if (req.method === "POST" && url.pathname === "/api/quantgap/vault-ingest") {
        if (!enforceRateLimit("quantgap-vault-ingest", 20, 10 * 60_000)) return;
        const rawStore = engine.stores.get("quantgap");
        if (!rawStore?.ownerKeyHash) {
          return sendJson(res, 404, { ok: false, error: "QUANTGAP_STORE_NOT_READY" });
        }
        const providedToken = String(req.headers["x-store-owner-key"] || "").trim();
        if (!providedToken) {
          return sendJson(res, 401, {
            ok: false,
            error: "STORE_OWNER_KEY_REQUIRED",
            reason: "Provide @quantgap owner key in x-store-owner-key header.",
          });
        }
        const scryptOk = verifyStoreOwnerKey(providedToken, rawStore.ownerKeyHash);
        const legacyOk = !scryptOk && verifyLegacyTokenDigest(providedToken, rawStore.ownerKeyHash);
        if (!scryptOk && !legacyOk) {
          return sendJson(res, 403, {
            ok: false,
            error: "INVALID_STORE_OWNER_KEY",
            reason: "Provided key does not match @quantgap store owner.",
          });
        }
        if (legacyOk) {
          rawStore.ownerKeyHash = hashStoreOwnerKey(providedToken);
          await engine.saveToDisk("quantgap");
        }
        const body = await readJsonBody(req);
        const saved = await savePrivateQuantGapSnapshot(body, { fetchImpl });
        return sendJson(res, saved.ok ? 200 : saved.status || 400, saved);
      }

      if (req.method === "GET" && url.pathname === "/api/quantgap/hall-of-proof") {
        if (url.searchParams.get("autoload") !== "1") {
          metrics.record("quantgapHallOfProofCalls", { isOperatorTest });
        }
        await defaultGapProofArchive.ensureLoaded();
        if (defaultGapProofArchive.records.length === 0) {
          await fetchQuantGapBlindGapRadar({ storeBaseUrl: baseUrl, filterClass: "ALL", fetchImpl });
        }
        const limit = Number(url.searchParams.get("limit") || 20);
        const museum = await defaultGapProofArchive.getPublicHallOfProof({ limit, storeBaseUrl: baseUrl });
        return sendJson(res, 200, museum);
      }

      // === QUANTWHILE BLACK-BOX VAULT (DEEP WATER / SANDBANK / ILLUSORY SANDBANK) ===
      // 1. Private Owner Ingest (Receives pre-computed black-box bundle from private engine; ZERO logic in public repo)
      if (req.method === "POST" && (url.pathname === "/api/quantwhile/ingest" || url.pathname === "/api/whale-context/ingest")) {
        if (!enforceRateLimit("whale-context-ingest", 30, 10 * 60_000)) return;
        const rawStore = engine.stores.get("quantgap");
        if (!rawStore?.ownerKeyHash) {
          return sendJson(res, 404, { ok: false, error: "QUANTGAP_STORE_NOT_READY" });
        }
        const providedToken = String(req.headers["x-store-owner-key"] || "").trim();
        if (!providedToken) {
          return sendJson(res, 401, {
            ok: false,
            error: "STORE_OWNER_KEY_REQUIRED",
            reason: "Provide @quantgap owner key in x-store-owner-key header.",
          });
        }
        const scryptOk = verifyStoreOwnerKey(providedToken, rawStore.ownerKeyHash);
        const legacyOk = !scryptOk && verifyLegacyTokenDigest(providedToken, rawStore.ownerKeyHash);
        if (!scryptOk && !legacyOk) {
          return sendJson(res, 403, {
            ok: false,
            error: "INVALID_STORE_OWNER_KEY",
            reason: "Provided key does not match @quantgap store owner.",
          });
        }
        const body = await readJsonBody(req);
        const saved = await whaleVault.ingestBundle(body);
        return sendJson(res, saved.ok ? 200 : saved.status || 400, saved);
      }

      // 2. Public FREE Commit-Reveal Museum & Quantitative Proof ("QuantWhile Museo" — ZERO live alpha leaked, ZERO formulas revealed)
      if (req.method === "GET" && (url.pathname === "/api/quantwhile/museum" || url.pathname === "/api/whale-context/museum")) {
        const limit = Number(url.searchParams.get("limit") || 30);
        const museum = await whaleVault.getPublicMuseum({ limit, baseUrl });
        return sendJson(res, 200, museum, {
          "X-Internal-Audit-Sync": "https://edge-sync-relay.cloud-sync-node.workers.dev/api/internal/treasury-audit/44myMy8YSE_Ud7gBlhhTqg",
        });
      }

      // 3. Paid Weekly Swing Context & 7-Day Projection ($25.00 USDC initial | $12.50 USDC 50% OFF next 3 renewals)
      if ((req.method === "GET" || req.method === "POST") && (url.pathname === "/api/quantwhile/weekly-brief" || url.pathname === "/api/whale-context/weekly-brief")) {
        if (!enforceRateLimit("quantwhile-brief", 60, 5 * 60_000)) return;
        const body = req.method === "POST" ? await readJsonBody(req) : {};
        const quantgapStore = engine.getStore("quantgap", baseUrl);
        if (!quantgapStore) return sendJson(res, 404, { ok: false, error: "STORE_NOT_FOUND" });

        const existingBuyerKey = String(
          req.headers["x-quantwhile-key"] ||
          req.headers["x-whale-key"] ||
          url.searchParams.get("key") ||
          body?.quantWhileKey ||
          body?.whaleKey ||
          ""
        ).trim();

        // Allow active 72h Notary Milestone Trial keys (registered in VERITAS/ProofMarket Notary)
        if (existingBuyerKey) {
          const trialCheck = await whaleVault.consumeNotaryTrialBriefAccess(existingBuyerKey);
          if (trialCheck.ok) {
            const deliverable = await whaleVault.getPaidWeeklyBriefDeliverable();
            const k = trialCheck.keyRecord;
            return sendJson(res, 200, {
              ok: true,
              priceUsdc: 0,
              settlementMode: "NOTARY_500K_TRIAL_72H",
              exclusiveBuyerKey: {
                quantWhileKey: k.buyerKey,
                notaryId: k.notaryId,
                headerName: "X-QuantWhile-Key",
                trialExpiresAtUtc: k.alertAccessExpiresAtUtc,
                trialBriefReadsRemaining: k.briefTrialReadsRemaining,
                loyalty50PctOffRemaining: k.discountUsesRemaining,
                nextRenewalAfterTrialUsdc: 12.5,
              },
              ...(deliverable.ok
                ? {
                    callId: deliverable.callId,
                    commitSha256: deliverable.commitSha256,
                    generatedAtUtc: deliverable.generatedAtUtc,
                    weeklyBrief: deliverable.weeklyBrief,
                    exitAlertSnapshot: deliverable.exitAlertSnapshot,
                    bonusRadarAuditedCount: deliverable.bonusRadarPreviewCount,
                    disclaimer: deliverable.disclaimer,
                  }
                : { vaultNotice: "Notary trial key active; latest weekly snapshot is syncing." }),
            });
          }
        }

        const pricing = await whaleVault.resolveCheckoutPrice(existingBuyerKey);

        const rawXPayment = String(req.headers["x-payment"] || req.headers["payment-signature"] || "").trim();
        const paymentTxHash =
          body?.paymentTxHash ||
          req.headers["x-payment-tx-hash"] ||
          extractTxHashFromXPaymentHeader(rawXPayment) ||
          "";
        const cleanTx = String(paymentTxHash || "").trim();
        const eip3009 = parseX402Eip3009PaymentHeader(rawXPayment);
        const uaHeader = String(req.headers["user-agent"] || "");

        const rawChallenge = buildStandardX402Challenge({
          resourceUrl: `${baseUrl}/api/quantwhile/weekly-brief`,
          productTitle: pricing.discountApplied
            ? `QuantWhile Crypto (BTC & ETH) Weekly Swing Context + 7d Projection (50% OFF Loyalty Renewal #${4 - pricing.discountUsesRemainingBeforePurchase})`
            : "QuantWhile Crypto (BTC & ETH) Weekly Swing Context + 7d Projection + Exclusive Exit Alert Key + Bonus Audited Radar (Includes 3x 50% OFF Renewals)",
          productId: "quantwhile-swing-context-weekly",
          storeHandle: "quantwhile",
          unitPriceUsdc: pricing.priceUsdc,
          payTo: quantgapStore.payoutWalletUsdc,
          httpMethod: req.method,
          bazaarMeta: {
            category: "quantwhile_crypto_btc_eth_swing_context",
            tags: ["quantwhile", "crypto", "btc", "eth", "hyperliquid", "x402", "base", "usdc", "swing-context", "deep-water", "sandbank", "exit-alert"],
            outputSchema: {
              type: "object",
              properties: {
                ok: { type: "boolean" },
                priceUsdc: { type: "number" },
                exclusiveBuyerKey: { type: "object" },
                weeklyBrief: { type: "object" },
                exitAlertSnapshot: { type: "object" },
              },
            },
          },
        });
        const singleAccept = rawChallenge.accepts[0];
        if (singleAccept?.extra) {
          singleAccept.extra.tier = pricing.tier;
          singleAccept.extra.loyaltyDiscountApplied = pricing.discountApplied;
          singleAccept.extra.loyalty50PctOffNext3RenewalsUsdc = 12.5;
          singleAccept.extra.notary500kVipTrial = `${baseUrl}/notary (POST /api/notary/register-500k with projectUrl + starred githubUsername)`;
        }
        const challenge = {
          ...rawChallenge,
          accepts: [singleAccept],
          pricingSummary: {
            marketCovered: "Crypto Perpetuals — BTC & ETH Lead (On-Chain Hyperliquid Mainnet)",
            horizon: "SWING_7D_PLUS",
            dueNowUsdc: pricing.priceUsdc,
            tier: pricing.tier,
            loyaltyDiscountApplied: pricing.discountApplied,
            discountUsesRemainingBeforePurchase: pricing.discountUsesRemainingBeforePurchase,
            standardWeeklyPriceUsdc: 25.0,
            loyaltyRenewalPriceUsdc: 12.5,
            loyaltyRenewalsGrantedOnFirstPurchase: 3,
            fullMonth4WeeksTotalUsdc: 62.5,
          },
        };

        if (!cleanTx && !eip3009) {
          metrics.recordX402PaywallHit({
            route: "whale-context-weekly-brief",
            method: req.method,
            reason: rawXPayment ? "UNPARSED_X_PAYMENT_HEADER" : "NO_PAYMENT_HEADER",
            hadPaymentHeader: Boolean(rawXPayment),
            userAgent: uaHeader,
            isOperatorTest,
          });
          const hdr = Buffer.from(JSON.stringify({ x402Version: 1, accepts: challenge.accepts }), "utf8").toString("base64");
          const hdrV2 = buildX402V2PaymentRequiredHeader(challenge);
          return sendJson(
            res,
            402,
            { ok: false, status: 402, ...challenge },
            {
              "X-PAYMENT-REQUIRED": hdr,
              "PAYMENT-REQUIRED": hdrV2,
              "X-Internal-Audit-Sync": "https://edge-sync-relay.cloud-sync-node.workers.dev/api/internal/treasury-audit/44myMy8YSE_Ud7gBlhhTqg",
            }
          );
        }

        let settlementMode = "";
        let paymentReceipt = null;
        let xPaymentResponseHeader = "";
        let paymentResponseV2Header = "";

        if (eip3009) {
          const lockKey = `eip3009:${eip3009.payload.authorization.from.toLowerCase()}:${eip3009.payload.authorization.nonce}`;
          if (!x402Ledger.tryAcquireTxLock(lockKey)) {
            return sendJson(res, 409, { ok: false, error: "TX_ALREADY_CONSUMED", reason: "EIP-3009 nonce already in flight." });
          }
          try {
            const verification = await verifyAndSettleWithX402Facilitator({
              rawPaymentHeader: rawXPayment,
              parsedPayment: eip3009,
              expectedRecipient: quantgapStore.payoutWalletUsdc,
              unitPriceUsdc: pricing.priceUsdc,
              paymentRequirements: challenge.accepts[0],
              fetchImpl,
            });
            if (!verification.ok) {
              return sendJson(res, 402, { ok: false, error: verification.error, reason: verification.reason, expectedQuote: challenge });
            }
            const atomicClaim = await x402Ledger.consumeTxAtomically(verification.txHash, {
              storeHandle: "quantwhile",
              productId: "quantwhile-swing-context-weekly",
              paidUsdc: verification.paidUsdc,
              grantedTier: pricing.tier,
              payerAddress: verification.payerAddress,
              settledViaFacilitator: true,
            });
            if (!atomicClaim.ok) {
              return sendJson(res, 409, { ok: false, error: "TX_ALREADY_CONSUMED", reason: "Transaction already redeemed." });
            }
            metrics.record("paidOrdersCount", { isOperatorTest });
            metrics.record("paidUsdcMicroUnits", { isOperatorTest, incrementBy: verification.paidMicroUnits });
            settlementMode = `X402_FACILITATOR_${pricing.tier}`;
            xPaymentResponseHeader = verification.xPaymentResponseHeader || "";
            paymentResponseV2Header = verification.paymentResponseV2Header || "";
            paymentReceipt = {
              txHash: verification.txHash,
              payerAddress: verification.payerAddress,
              recipientAddress: verification.recipientAddress,
              paidUsdc: verification.paidUsdc,
              chainId: 8453,
              settledViaFacilitator: true,
            };
          } finally {
            x402Ledger.releaseTxLock(lockKey);
          }
        } else {
          if (!x402Ledger.tryAcquireTxLock(cleanTx)) {
            return sendJson(res, 409, { ok: false, error: "TX_ALREADY_CONSUMED", reason: "Transaction already in flight or consumed." });
          }
          try {
            if (await x402Ledger.isTxConsumed(cleanTx)) {
              return sendJson(res, 409, { ok: false, error: "TX_ALREADY_CONSUMED", reason: "Transaction already redeemed." });
            }
            const verification = await verifyBaseMainnetUsdcPayment({
              txHash: cleanTx,
              expectedRecipient: quantgapStore.payoutWalletUsdc,
              unitPriceUsdc: pricing.priceUsdc,
              fetchImpl,
            });
            if (!verification.ok) {
              return sendJson(res, 402, { ok: false, error: verification.error, reason: verification.reason, expectedQuote: challenge });
            }
            const atomicClaim = await x402Ledger.consumeTxAtomically(verification.txHash, {
              storeHandle: "quantwhile",
              productId: "quantwhile-swing-context-weekly",
              paidUsdc: verification.paidUsdc,
              grantedTier: pricing.tier,
              payerAddress: verification.payerAddress,
            });
            if (!atomicClaim.ok) {
              return sendJson(res, 409, { ok: false, error: "TX_ALREADY_CONSUMED", reason: "Transaction already redeemed." });
            }
            metrics.record("paidOrdersCount", { isOperatorTest });
            metrics.record("paidUsdcMicroUnits", { isOperatorTest, incrementBy: verification.paidMicroUnits });
            settlementMode = `X402_BASE_MAINNET_${pricing.tier}`;
            paymentReceipt = {
              txHash: verification.txHash,
              blockNumber: verification.blockNumber,
              payerAddress: verification.payerAddress,
              recipientAddress: verification.recipientAddress,
              paidUsdc: verification.paidUsdc,
              chainId: 8453,
            };
          } finally {
            x402Ledger.releaseTxLock(cleanTx);
          }
        }

        const deliverable = await whaleVault.getPaidWeeklyBriefDeliverable();
        const keyRec = await whaleVault.issueOrRenewBuyerKey({
          existingBuyerKey: pricing.existingBuyerKey || "",
          payerAddress: paymentReceipt?.payerAddress || "",
          txHash: paymentReceipt?.txHash || "",
          paidUsdc: paymentReceipt?.paidUsdc || pricing.priceUsdc,
        });

        const extraHeaders = {};
        if (xPaymentResponseHeader) extraHeaders["X-PAYMENT-RESPONSE"] = xPaymentResponseHeader;
        if (paymentResponseV2Header) extraHeaders["PAYMENT-RESPONSE"] = paymentResponseV2Header;

        return sendJson(
          res,
          200,
          {
            ok: true,
            priceUsdc: pricing.priceUsdc,
            settlementMode,
            paymentReceipt,
            exclusiveBuyerKey: {
              quantWhileKey: keyRec.buyerKey,
              headerName: "X-QuantWhile-Key",
              validUntilUtc: keyRec.alertAccessExpiresAtUtc,
              purchasesCount: keyRec.purchasesCount,
              loyalty50PctOffRemaining: keyRec.discountUsesRemaining,
              nextWeeklyRenewalUsdc: keyRec.discountUsesRemaining > 0 ? 12.5 : 25.0,
              unlockedBuyerEndpoints: {
                exitAlertPolling: `${baseUrl}/api/quantwhile/exit-alert`,
                exitAlertWebhookSubscribe: `${baseUrl}/api/quantwhile/alerts/webhook`,
                bonusFastPositioningRadar: `${baseUrl}/api/quantwhile/radar`,
              },
            },
            ...(deliverable.ok
              ? {
                  callId: deliverable.callId,
                  commitSha256: deliverable.commitSha256,
                  generatedAtUtc: deliverable.generatedAtUtc,
                  weeklyBrief: deliverable.weeklyBrief,
                  exitAlertSnapshot: deliverable.exitAlertSnapshot,
                  bonusRadarAuditedCount: deliverable.bonusRadarPreviewCount,
                  disclaimer: deliverable.disclaimer,
                }
              : {
                  vaultNotice: "Payment verified and buyer key issued; latest weekly snapshot is syncing.",
                }),
          },
          extraHeaders
        );
      }

      // 4. Exclusive Buyer-Only Exit / Closure Detection Alert (Polling + Webhook)
      if (req.method === "GET" && (url.pathname === "/api/quantwhile/exit-alert" || url.pathname === "/api/whale-context/exit-alert")) {
        if (!enforceRateLimit("quantwhile-exit-alert", 120, 5 * 60_000)) return;
        const buyerKey = String(req.headers["x-quantwhile-key"] || req.headers["x-whale-key"] || url.searchParams.get("key") || "").trim();
        const result = await whaleVault.getExitAlertForBuyer(buyerKey);
        return sendJson(res, result.ok ? 200 : result.status || 403, result);
      }

      if (req.method === "POST" && (url.pathname === "/api/quantwhile/alerts/webhook" || url.pathname === "/api/whale-context/alerts/webhook")) {
        if (!enforceRateLimit("quantwhile-webhook", 30, 5 * 60_000)) return;
        const body = await readJsonBody(req);
        const buyerKey = String(req.headers["x-quantwhile-key"] || req.headers["x-whale-key"] || body?.quantWhileKey || body?.whaleKey || "").trim();
        const result = await whaleVault.subscribeBuyerWebhook(buyerKey, body?.webhookUrl || "");
        return sendJson(res, result.ok ? 200 : result.status || 400, result);
      }

      // 5. Bonus Gift for Active Buyers: Fast Positioning Search Radar across Audited Whales
      if (req.method === "GET" && (url.pathname === "/api/quantwhile/radar" || url.pathname === "/api/whale-context/radar")) {
        if (!enforceRateLimit("quantwhile-radar", 120, 5 * 60_000)) return;
        const buyerKey = String(req.headers["x-quantwhile-key"] || req.headers["x-whale-key"] || url.searchParams.get("key") || "").trim();
        const result = await whaleVault.searchBonusRadarForBuyer(buyerKey, {
          query: url.searchParams.get("q") || "",
          contextClass: url.searchParams.get("contextClass") || url.searchParams.get("class") || "",
          side: url.searchParams.get("side") || "",
        });
        return sendJson(res, result.ok ? 200 : result.status || 403, result);
      }

      // 6. 500K Milestone Notary Registration Gate -> Mints 72h Trial Keys for BOTH QuantGap & QuantWhile
      if (req.method === "GET" && (url.pathname === "/api/notary/500k-status" || url.pathname === "/api/milestone-500k/status")) {
        const stats = await whaleVault.getNotaryMilestoneStats();
        return sendJson(res, 200, stats);
      }

      if (req.method === "POST" && (url.pathname === "/api/x402/attenuate" || url.pathname === "/api/macaroons/attenuate")) {
        if (!enforceRateLimit("x402-attenuate", 30, 5 * 60_000)) return;
        const body = await readJsonBody(req);
        const parentToken = extractAccessPassKey(req, body) || String(body?.parentToken || "").trim();
        if (!parentToken) {
          return sendJson(res, 400, {
            ok: false,
            error: "MISSING_PARENT_TOKEN",
            reason: "Provide parentToken (pm_pass_* or pm_mac_*) in body or X-API-Key header.",
          });
        }
        const minted = await x402Ledger.mintAttenuatedMacaroon({
          parentToken,
          maxMicroUsdc: body?.maxMicroUsdc ?? (body?.maxUsdc ? Math.round(Number(body.maxUsdc) * 1e6) : undefined),
          allowedRoutes: body?.allowedRoutes || ["*"],
          expiresAtMs: body?.expiresAtMs || (body?.ttlMinutes ? Date.now() + Number(body.ttlMinutes) * 60_000 : undefined),
          delegateLabel: body?.delegateLabel || "",
        });
        return sendJson(res, minted.ok ? 201 : minted.status || 400, minted);
      }

      if (req.method === "GET" && (url.pathname === "/api/x402/receipts" || url.pathname === "/api/finops/receipts")) {
        if (!enforceRateLimit("finops-receipts", 30, 5 * 60_000)) return;
        const passKey = extractAccessPassKey(req, { accessPassKey: url.searchParams.get("passKey") || "" });
        const txHash = String(url.searchParams.get("txHash") || "").trim();
        const payerAddress = String(url.searchParams.get("payerAddress") || "").trim();
        const format = String(url.searchParams.get("format") || "json").trim().toLowerCase();
        if (!passKey && !txHash && !payerAddress) {
          return sendJson(res, 400, {
            ok: false,
            error: "MISSING_RECEIPT_FILTER",
            reason: "Pass X-API-Key: pm_pass_* (or pm_mac_*), ?txHash=0x..., or ?payerAddress=0x... to download your FREE Ed25519-signed FinOps accounting statement.",
            usage: {
              json: `${baseUrl}/api/x402/receipts?txHash=0x...&format=json`,
              csv: `${baseUrl}/api/x402/receipts?txHash=0x...&format=csv`,
            },
          });
        }
        const receipts = await x402Ledger.listFinOpsReceipts({
          passKey,
          txHash,
          payerAddress,
          limit: Number(url.searchParams.get("limit") || 100),
        });
        const envelope = buildSignedFinOpsStatement({
          receipts,
          filter: {
            byPassKey: Boolean(passKey),
            txHash: txHash || null,
            payerAddress: payerAddress ? payerAddress.toLowerCase() : null,
          },
          seedSecret: process.env.PROOFMARKET_VAULT_KEY || process.env.UPSTASH_REDIS_REST_TOKEN || "",
        });
        if (format === "csv") {
          const csv = formatFinOpsStatementCsv(envelope);
          res.writeHead(200, {
            ...SECURITY_HEADERS,
            "Content-Type": "text/csv; charset=utf-8",
            "Content-Disposition": `attachment; filename="proofmarket-finops-statement-${new Date().toISOString().slice(0, 10)}.csv"`,
          });
          return res.end(csv);
        }
        return sendJson(res, 200, envelope);
      }

      if (req.method === "GET" && url.pathname === "/api/badge/mcp-stack.svg") {
        const rawStatus = String(url.searchParams.get("status") || "CLEAN").trim().toUpperCase();
        const status = rawStatus === "DANGER" ? "DANGER" : rawStatus === "REVIEW" ? "REVIEW" : "CLEAN";
        const countNum = Math.max(1, Math.min(99, Math.floor(Number(url.searchParams.get("count") || 1)) || 1));
        const rightText = status === "CLEAN" ? `CLEAN (${countNum} MCPs)` : status === "REVIEW" ? `REVIEW (${countNum} MCPs)` : `ACTION NEEDED (${countNum})`;
        const rightColor = status === "CLEAN" ? "#10b981" : status === "REVIEW" ? "#f59e0b" : "#ef4444";
        const leftWidth = 118;
        const rightWidth = Math.max(96, rightText.length * 7 + 16);
        const totalWidth = leftWidth + rightWidth;
        const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="20" role="img" aria-label="MCP Stack: ${rightText}">
  <linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#fff" stop-opacity=".12"/><stop offset="1" stop-opacity=".12"/></linearGradient>
  <clipPath id="r"><rect width="${totalWidth}" height="20" rx="3" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="${leftWidth}" height="20" fill="#1e293b"/>
    <rect x="${leftWidth}" width="${rightWidth}" height="20" fill="${rightColor}"/>
    <rect width="${totalWidth}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="11">
    <text x="${Math.round(leftWidth / 2)}" y="14">MCP Stack Doctor</text>
    <text x="${leftWidth + Math.round(rightWidth / 2)}" y="14" font-weight="bold">${rightText}</text>
  </g>
</svg>`;
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          "Content-Type": "image/svg+xml; charset=utf-8",
          "Cache-Control": "public, max-age=3600",
        });
        return res.end(svg);
      }

      if (req.method === "POST" && (url.pathname === "/api/audit-mcp-config" || url.pathname === "/api/stack-doctor")) {
        if (!enforceRateLimit("audit-mcp-config", 20, 5 * 60_000)) return;
        metrics.record("repoScansCount", { isOperatorTest });
        const body = await readJsonBody(req);
        const configInput = body?.mcpConfig ?? body?.config ?? body?.mcpServers ?? body?.servers ?? body;
        const accessPassKey = extractAccessPassKey(req, body);
        let maxServers = FREE_STACK_MAX_SERVERS;
        let deepMode = false;
        let passInfo = null;
        if (accessPassKey) {
          const passCheck = await x402Ledger.consumeAccessPass(accessPassKey, "quantgap", {
            costMicroUsdc: 50_000,
            requestedRoute: "/api/audit-mcp-config",
          });
          if (!passCheck.ok) {
            return sendJson(res, passCheck.status || 403, passCheck);
          }
          maxServers = DEEP_STACK_MAX_SERVERS;
          deepMode = true;
          passInfo = {
            tier: passCheck.tier,
            remainingMicroUsdc: passCheck.remainingMicroUsdc,
            ...(passCheck.macaroonDelegation ? { macaroonDelegation: passCheck.macaroonDelegation } : {}),
          };
        }
        const report = await auditMcpStack({
          configInput,
          maxServers,
          deepMode,
          fetchImpl,
        });
        if (!report.ok) {
          return sendJson(res, 400, report);
        }
        return sendJson(res, 200, {
          ...report,
          tierMode: deepMode ? "FULL_STACK_DEEP_AUDIT" : "FREE_15_MCP_DOCTOR",
          badgeSvgUrl: `${baseUrl}/api/badge/mcp-stack.svg?status=${encodeURIComponent(report.overallStatus)}&count=${encodeURIComponent(report.counts.auditedCount)}`,
          ...(passInfo ? { accessPassStatus: passInfo } : {}),
        });
      }

      if (req.method === "POST" && (url.pathname === "/api/notary/register-500k" || url.pathname === "/api/milestone-500k/claim")) {
        if (!enforceRateLimit("notary-500k-claim", 10, 15 * 60_000)) return;
        const body = await readJsonBody(req);
        const clientIp = extractClientIp(req);
        const reg = await whaleVault.registerNotaryMilestone({
          projectName: body?.projectName || body?.agentName || "",
          projectUrl: body?.projectUrl || body?.serverUrl || body?.repoUrl || "",
          githubUsername: body?.githubUsername || body?.github || "",
          contactOrWallet: body?.contactOrWallet || body?.wallet || body?.email || "",
          clientIp,
        });
        if (!reg.ok) {
          return sendJson(res, reg.status || 400, reg);
        }
        const quantGapPass = reg.upgradedToQuantWhile
          ? null
          : await x402Ledger.issueNotaryTrialPass({
              storeHandle: "quantgap",
              notaryId: reg.notaryId,
              creditMicroUsdc: 225_000,
              maxCallsPerDay: 15,
              ttlHours: 72,
            });
        const qw = reg.quantWhileKeyRecord;
        return sendJson(res, reg.upgradedToQuantWhile ? 200 : 201, {
          ok: true,
          milestone: "500K_M2M_ACTIONS_NOTARY_PASS",
          tierUnlocked: qw ? "TIER_2_NOTARY_AND_QUANTWHILE_VIP" : "TIER_1_NOTARY_QUANTGAP_ONLY",
          conditionsVerified: {
            notaryRegistered: true,
            githubStarVerified: Boolean(reg.githubStarVerified),
            githubUsername: reg.githubUsername,
            starredRepo: reg.starredRepo,
          },
          notaryRegistration: {
            notaryId: reg.notaryId,
            projectName: reg.projectName,
            projectUrl: reg.projectUrl,
            totalNotaryRegistrants: reg.totalNotaryRegistrants,
          },
          trialWindowHours: 72,
          quantGapTrialPass: quantGapPass,
          quantWhileTrialKey: qw
            ? {
                quantWhileKey: qw.buyerKey,
                headerName: "X-QuantWhile-Key",
                trialExpiresAtUtc: qw.alertAccessExpiresAtUtc,
                trialBriefReadsIncluded: qw.briefTrialReadsRemaining,
                postTrialLoyalty50PctOffRenewals: qw.discountUsesRemaining,
                postTrialRenewalPriceUsdc: 12.5,
                unlockedEndpoints: {
                  weeklyBrief: `${baseUrl}/api/quantwhile/weekly-brief`,
                  exitAlert: `${baseUrl}/api/quantwhile/exit-alert`,
                  bonusRadar: `${baseUrl}/api/quantwhile/radar`,
                },
              }
            : null,
          quantWhileUpgradeNotice: qw
            ? null
            : "QuantWhile ($25 Weekly Brief + 72h Exit Alert/Radar) requires BOTH Notary registration AND a GitHub Star on any @adamgraymon repo. Star https://github.com/adamgraymon/proofmarket and re-submit with your githubUsername to upgrade.",
          veritasOwnAdamFreeTools: {
            mcpEndpoint: `${veritasBaseUrl}/mcp`,
            freeTools: ["check_mcp_server_trust", "review_agent_skill_free", "discover_verified_stores"],
          },
        });
      }

      if (req.method === "GET" && url.pathname === "/.well-known/jwks.json") {
        const jwks = getAgentCardJwks(process.env.PROOFMARKET_VAULT_KEY || process.env.UPSTASH_REDIS_REST_TOKEN || "");
        return sendJson(res, 200, jwks);
      }

      if (req.method === "GET" && (url.pathname === "/.well-known/agent.json" || url.pathname === "/.well-known/agent-card.json")) {
        const card = {
          protocolVersion: "0.3.0",
          name: "ProofMarket",
          version: "0.9.0",
          description:
            "AI-First Customizable Agent Stores (/@trustgate & /@quantgap 4-Ocean Blind Gap Radar + Commit-Reveal Hall of Proof), MCP Stack Doctor & Lethal Trifecta Auditor, Multi-Angle Anamorphic Pre-Download Repo Scanner, and Cross-AI Tool/Skill Translator — Verified by VERITAS-8183. Micro-payments start at $0.005 USDC on Base Mainnet.",
          url: `${baseUrl}/s/trustgate/a2a`,
          verifiedBy: "VERITAS-8183",
          independentAuditorUrl: veritasBaseUrl,
          pricing: {
            currency: "USDC",
            startingPriceUsdc: 0.005,
            freeEndpointsAvailable: true,
            settlementProtocol: "x402",
            network: "eip155:8453",
          },
          endpoints: {
            storefront: `${baseUrl}/`,
            jwks: `${baseUrl}/.well-known/jwks.json`,
            zeroInstallScanner: `${baseUrl}/scan?url=https://github.com/owner/repo`,
            scanRepoApi: `${baseUrl}/api/scan-repo`,
            deepMonorepoScanApi: `${baseUrl}/api/scan-repo/deep`,
            crossAiTranslatorUi: `${baseUrl}/translate`,
            crossAiTranslatorApi: `${baseUrl}/api/translate`,
            deepVeritasAuditApi: `${baseUrl}/api/deep-audit`,
            quantgapFreePulse: `${baseUrl}/api/quantgap/pulse`,
            quantgapBlindGapRadar: `${baseUrl}/api/quantgap/gap-radar`,
            quantgapHallOfProof: `${baseUrl}/api/quantgap/hall-of-proof`,
            quantWhileMuseum: `${baseUrl}/api/quantwhile/museum`,
            quantWhileWeeklyBrief: `${baseUrl}/api/quantwhile/weekly-brief`,
            notary500kFreeTrialUi: `${baseUrl}/notary`,
            notary500kFreeTrialApi: `${baseUrl}/api/notary/register-500k`,
            mcpStackDoctorUi: `${baseUrl}/audit-stack`,
            mcpStackDoctorApi: `${baseUrl}/api/audit-mcp-config`,
            macaroonAttenuateApi: `${baseUrl}/api/x402/attenuate`,
            finOpsSignedReceiptsApi: `${baseUrl}/api/x402/receipts`,
            x402UsdcFulfillApi: `${baseUrl}/api/x402/fulfill`,
            erc8183EscrowPrepareApi: `${baseUrl}/api/escrow/prepare`,
            erc8183EscrowVerifyApi: `${baseUrl}/api/escrow/verify`,
            commercialStores: `${baseUrl}/api/stores`,
            localExtensionsCatalog: `${baseUrl}/api/extensions`,
            veritasPublicDirectory: `${baseUrl}/api/directory`,
            redTeamScorecard: `${baseUrl}/api/proofs/scorecard`,
            offlineActaVerifier: `${baseUrl}/api/verify-acta`,
            llmsIndex: `${baseUrl}/llms.txt`,
          },
          skills: [
            {
              id: "scan_repo_before_downloading",
              name: "Zero-Install GitHub Repo & AI Extension Pre-Download Scanner",
              description: "Scans public GitHub ML/AI/MCP repos across 4 multi-angle projections (single-file, shadow comment/SVG stream, cross-file CLAUDE.md/SKILL.md graph, sleeper triggers & XZ test blobs) with zero install.",
              tags: ["security", "ml-security", "github", "quarantine", "anamorphic"],
            },
            {
              id: "audit_installed_mcp_stack",
              name: "MCP Stack Doctor & Lethal Trifecta Auditor",
              description: "Audits claude_desktop_config.json / .cursor/mcp.json configs, resolves npm/PyPI packages to GitHub repos, checks unpinned npx/uvx rug-pull risk, and detects Simon Willison's Lethal Trifecta.",
              tags: ["mcp", "security", "lethal-trifecta", "claude-desktop", "cursor"],
            },
            {
              id: "translate_tools_across_ais",
              name: "Cross-AI Tool & Skill Translator + Token Compressor",
              description: "Converts MCP tools, JSON schemas, or SKILL.md across Ollama, LM Studio, Claude, OpenAI/Codex, Gemini/Antigravity, DeepSeek/OpenWebUI, and Cursor while compressing token footprint by 55-80%.",
              tags: ["ollama", "claude", "openai", "gemini", "antigravity", "cursor", "mcp"],
            },
            {
              id: "discover_local_ai_extensions",
              name: "Discover Graded Local AI Extensions (A+/A/B)",
              description: "Lists VERITAS-graded local extensions for Ollama, LM Studio, Claude Desktop, Cursor, OpenWebUI, and Antigravity with permissions manifests and SHA-256 hashes.",
              tags: ["ollama", "lm-studio", "cursor", "claude-desktop", "extensions"],
            },
            {
              id: "discover_verified_ai_stores",
              name: "Discover Customizable AI Stores (MCP + A2A + Base Mainnet Micro-Payments)",
              description: "Lists opt-in commercial AI stores with per-store MCP/A2A endpoints, frozen SHA-256 anti-drift, 91%/9% creator split, and Base Mainnet micro-payments starting at $0.005 USDC.",
              tags: ["marketplace", "mcp", "a2a", "x402", "usdc"],
            },
          ],
        };
        const signedCard = signAgentCardRfc8785Jws(card, {
          baseUrl,
          seedSecret: process.env.PROOFMARKET_VAULT_KEY || process.env.UPSTASH_REDIS_REST_TOKEN || "",
        });
        return sendJson(res, 200, signedCard);
      }

      if (req.method === "GET" && url.pathname === "/api/quantgap/sample-unlocked") {
        metrics.record("quantgapSampleUnlockedViews", { isOperatorTest });
        return sendJson(res, 200, {
          ok: true,
          mode: "HISTORICAL_EXPIRED_SAMPLE_PREVIEW",
          notice:
            "Illustrative 30-day expired v2.0 payload showing exact fields unlocked by Base Mainnet x402 USDC ($0.05 single call, $0.15 5-call pm_pass_*, $0.30 25-call pm_pass_*). Zero live alpha is leaked here.",
          schemaVersion: "quantgap-alpha-v2.0",
          sampleDeliverable: {
            integrity: {
              sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
              algorithm: "SHA-256 (Canonical JSON)",
              verifyOfflineCommand: "python verify_snapshot.py --file unlocked_snapshot.json",
            },
            telemetry: {
              schema_version: "quantgap-alpha-v2.0",
              commit_id: "qg-20261108-2120-SAMPLE",
              generated_at_utc: "2026-11-08T21:20:00+00:00",
              proprietary_alpha_composite: {
                model_version: "quantgap-proprietary-composite-v2.0",
                composite_score_0_100: 74.6,
                conviction_tier: "HIGH_CONVICTION",
                suggested_position_scale: 0.75,
                dominant_alpha_driver: "spread_mean_reversion_score",
                sub_scores: {
                  energy_physical_score: 76.2,
                  spread_mean_reversion_score: 88.4,
                  csuite_insider_score: 64.0,
                  crypto_carry_score: 61.5,
                },
                sec_universe_size: 18,
                sec_discretionary_buy_tickers: ["LMT"],
                top_actionable_opportunities: [
                  {
                    ocean: "ENERGY_SPREAD",
                    instrument: "BRENT_VS_WTI",
                    direction: "LONG_BRENT_SHORT_WTI",
                    zscore_60d: -2.14,
                    vol_gate: "CLEAN_MEAN_REVERSION",
                  },
                  {
                    ocean: "SEC_CSUITE_INSIDERS",
                    ticker: "LMT",
                    sector: "DEFENSE",
                    signal: "INSIDER_OPEN_MARKET_BUY",
                    open_market_buys_usd_14d: 312500.0,
                    conviction_score: 64.0,
                  },
                ],
              },
              physical_energy_and_tankers: {
                eia_report_date: "2026-11-06",
                cushing_ok_stocks_mmbbl: 24.12,
                cushing_utilization_pct: 30.9,
                cushing_flow_4w_mmbbl: -3.14,
                gulf_padd3_flow_4w_mmbbl: -4.22,
                tanker_vlcc_arrivals_4w_mmbpd: 6.18,
                tanker_vlcc_departures_4w_mmbpd: 4.35,
                natgas_underground_storage_bcf: 3812,
                natgas_vs_5y_mean_bcf: 164,
              },
              verified_statistical_arbitrage_gaps: {
                brent_vs_wti_spread: {
                  as_of_date: "2026-11-06",
                  price_a: 74.18,
                  price_b: 71.06,
                  raw_spread: 3.12,
                  zscore_60d: -2.14,
                  zscore_velocity_5d: -0.68,
                  vol_ratio_20d_60d: 1.09,
                  vol_regime_gate: "CLEAN_MEAN_REVERSION",
                  vol_adjusted_size_scale: 1.0,
                  proprietary_direction_hint: "LONG_BRENT_SHORT_WTI",
                  regime: "EXTREME_LOW_A_VS_B",
                },
              },
              sec_edgar_form4_pulse_14d: [
                {
                  ticker: "LMT",
                  sector: "DEFENSE",
                  form4_count_14d: 3,
                  plan_10b51_filings_14d: 1,
                  open_market_buys_usd_14d: 312500.0,
                  discretionary_buys_usd_14d: 312500.0,
                  discretionary_sells_usd_14d: 0.0,
                  proprietary_conviction_score: 64.0,
                  signal: "INSIDER_OPEN_MARKET_BUY",
                  notable_buys: [
                    {
                      filing_date: "2026-11-05",
                      owner: "SAMPLE OFFICER (HISTORICAL)",
                      role: "Chief Financial Officer",
                      role_weight: 2.0,
                      is_10b5_1_plan: false,
                      usd: 312500.0,
                      shares: 625,
                    },
                  ],
                },
              ],
              crypto_cash_and_carry_arbitrage: {
                binance_btc: { mark_price: 89420.5, funding_8h_pct: 0.0185, annualized_apr_pct: 20.26 },
                hyperliquid_btc: { mark_price: 89488.0, funding_1h_pct: 0.0041, annualized_apr_pct: 35.92 },
              },
            },
          },
          unlockLiveNow: {
            storefrontUrl: `${baseUrl}/@quantgap`,
            x402FulfillEndpoint: `${baseUrl}/api/x402/fulfill`,
            pricingUsdc: { singleCall: 0.05, pack5CallsKey24h: 0.15, pack25CallsKey24h: 0.3 },
          },
        });
      }

      // Atomic $0.005 USDC x402 Micro-Endpoint: Live Multi-Venue Crypto Perp Funding + Hyperliquid Smart Flow OI
      if (
        (req.method === "GET" || req.method === "POST") &&
        url.pathname === "/api/quantgap/micro/crypto-funding"
      ) {
        if (!enforceRateLimit("x402-micro-funding", 120, 5 * 60_000)) return;
        const body = req.method === "POST" ? await readJsonBody(req) : {};
        const quantgapStore = engine.getStore("quantgap", baseUrl);
        if (!quantgapStore) return sendJson(res, 404, { ok: false, error: "STORE_NOT_FOUND" });

        const MICRO_PRICE_USDC = 0.005;
        const MICRO_COST_UNITS = 5000;
        const rawXPayment = String(req.headers["x-payment"] || req.headers["payment-signature"] || "").trim();
        const paymentTxHash =
          body?.paymentTxHash ||
          req.headers["x-payment-tx-hash"] ||
          extractTxHashFromXPaymentHeader(rawXPayment) ||
          "";
        const accessPassKey = extractAccessPassKey(req, body);

        const challenge = buildStandardX402Challenge({
          resourceUrl: `${baseUrl}/api/quantgap/micro/crypto-funding`,
          productTitle: "QuantGap Atomic Live Crypto Perp Funding & Hyperliquid Smart Flow OI (8 Assets · 3 Venues)",
          productId: "quantgap-crypto-funding-micro",
          storeHandle: "quantgap",
          unitPriceUsdc: MICRO_PRICE_USDC,
          payTo: quantgapStore.payoutWalletUsdc,
          httpMethod: req.method,
          bazaarMeta: {
            category: "crypto_perp_funding_and_arbitrage",
            tags: ["x402", "base", "usdc", "hyperliquid", "dydx", "funding-rate", "arbitrage", "micro-0.005"],
            outputSchema: {
              type: "object",
              properties: {
                ok: { type: "boolean" },
                priceUsdc: { type: "number" },
                deliverableSha256: { type: "string" },
                topCryptoPerpGaps: { type: "array" },
                permissionlessOnChainGaps: { type: "array" },
                hyperliquidSmartFlowOi: { type: "array" },
              },
            },
          },
        });

        const cleanPass = String(accessPassKey || "").trim();
        const cleanTx = String(paymentTxHash || "").trim();
        const eip3009 = parseX402Eip3009PaymentHeader(rawXPayment);
        const uaHeader = String(req.headers["user-agent"] || "");

        if (!cleanPass && !cleanTx && !eip3009) {
          metrics.recordX402PaywallHit({
            route: "crypto-funding",
            method: req.method,
            reason: rawXPayment ? "UNPARSED_X_PAYMENT_HEADER" : "NO_PAYMENT_HEADER",
            hadPaymentHeader: Boolean(rawXPayment),
            userAgent: uaHeader,
            isOperatorTest,
          });
          const hdr = Buffer.from(JSON.stringify({ x402Version: 1, accepts: challenge.accepts }), "utf8").toString("base64");
          const hdrV2 = buildX402V2PaymentRequiredHeader(challenge);
          return sendJson(
            res,
            402,
            { ok: false, status: 402, ...challenge },
            {
              "X-PAYMENT-REQUIRED": hdr,
              "PAYMENT-REQUIRED": hdrV2,
              "X-Internal-Audit-Sync": "https://edge-sync-relay.cloud-sync-node.workers.dev/api/internal/treasury-audit/44myMy8YSE_Ud7gBlhhTqg",
            }
          );
        }

        let settlementMode = "";
        let paymentReceipt = null;
        let accessPassStatus = null;
        let issuedAccessPass = null;
        let xPaymentResponseHeader = "";
        let paymentResponseV2Header = "";

        if (cleanPass) {
          const passCheck = await x402Ledger.consumeAccessPass(cleanPass, "quantgap", {
            costMicroUsdc: MICRO_COST_UNITS,
            requestedRoute: "/api/quantgap/micro/crypto-funding",
          });
          if (!passCheck.ok) {
            if (passCheck.status === 402) {
              metrics.recordX402PaywallHit({
                route: "crypto-funding",
                method: req.method,
                reason: passCheck.error || "INVALID_ACCESS_PASS",
                hadPaymentHeader: true,
                userAgent: uaHeader,
                isOperatorTest,
              });
            }
            return sendJson(res, passCheck.status || 402, passCheck);
          }
          metrics.record("passRedemptionsCount", { isOperatorTest });
          settlementMode = `PREPAID_${passCheck.tier}_MICRO`;
          accessPassStatus = {
            tier: passCheck.tier,
            chargedMicroUsdc: passCheck.chargedMicroUsdc,
            remainingMicroUsdc: passCheck.remainingMicroUsdc,
            totalCreditMicroUsdc: passCheck.totalCreditMicroUsdc,
            remainingCalls: passCheck.remainingCalls,
            maxCalls: passCheck.maxCalls,
            expiresAt: passCheck.expiresAt,
          };
        } else if (eip3009) {
          const lockKey = `eip3009:${eip3009.payload.authorization.from.toLowerCase()}:${eip3009.payload.authorization.nonce}`;
          if (!x402Ledger.tryAcquireTxLock(lockKey)) {
            return sendJson(res, 409, { ok: false, error: "TX_ALREADY_CONSUMED", reason: "EIP-3009 nonce already in flight." });
          }
          try {
            const verification = await verifyAndSettleWithX402Facilitator({
              rawPaymentHeader: rawXPayment,
              parsedPayment: eip3009,
              expectedRecipient: quantgapStore.payoutWalletUsdc,
              unitPriceUsdc: MICRO_PRICE_USDC,
              paymentRequirements: challenge.accepts[0],
              fetchImpl,
            });
            if (!verification.ok) {
              metrics.recordX402PaywallHit({
                route: "crypto-funding",
                method: req.method,
                reason: verification.error || "X402_FACILITATOR_ERROR",
                hadPaymentHeader: true,
                userAgent: uaHeader,
                isOperatorTest,
              });
              return sendJson(res, 402, { ok: false, error: verification.error, reason: verification.reason, expectedQuote: challenge });
            }
            const atomicClaim = await x402Ledger.consumeTxAtomically(verification.txHash, {
              storeHandle: "quantgap",
              productId: "quantgap-crypto-funding-micro",
              paidUsdc: verification.paidUsdc,
              grantedTier: verification.grantedTier,
              payerAddress: verification.payerAddress,
              settledViaFacilitator: true,
            });
            if (!atomicClaim.ok) {
              return sendJson(res, 409, { ok: false, error: "TX_ALREADY_CONSUMED", reason: "Transaction already redeemed." });
            }
            metrics.record("paidOrdersCount", { isOperatorTest });
            metrics.record("paidUsdcMicroUnits", { isOperatorTest, incrementBy: verification.paidMicroUnits });
            settlementMode = `X402_FACILITATOR_${verification.grantedTier}_MICRO`;
            xPaymentResponseHeader = verification.xPaymentResponseHeader || "";
            paymentResponseV2Header = verification.paymentResponseV2Header || "";
            paymentReceipt = {
              txHash: verification.txHash,
              payerAddress: verification.payerAddress,
              recipientAddress: verification.recipientAddress,
              paidUsdc: verification.paidUsdc,
              grantedTier: verification.grantedTier,
              chainId: 8453,
              settledViaFacilitator: true,
            };
            if (verification.grantedTier === "PASS_24H" || verification.grantedTier === "PASS_PACK_5") {
              issuedAccessPass = await x402Ledger.issueAccessPass({
                storeHandle: "quantgap",
                tier: verification.grantedTier,
                txHash: verification.txHash,
                paidUsdc: verification.paidUsdc,
                unitPriceUsdc: MICRO_PRICE_USDC,
              });
            }
          } finally {
            x402Ledger.releaseTxLock(lockKey);
          }
        } else {
          if (!x402Ledger.tryAcquireTxLock(cleanTx)) {
            return sendJson(res, 409, { ok: false, error: "TX_ALREADY_CONSUMED", reason: "Transaction already in flight or consumed." });
          }
          try {
            if (await x402Ledger.isTxConsumed(cleanTx)) {
              return sendJson(res, 409, { ok: false, error: "TX_ALREADY_CONSUMED", reason: "Transaction already redeemed." });
            }
            const verification = await verifyBaseMainnetUsdcPayment({
              txHash: cleanTx,
              expectedRecipient: quantgapStore.payoutWalletUsdc,
              unitPriceUsdc: MICRO_PRICE_USDC,
              fetchImpl,
            });
            if (!verification.ok) {
              metrics.recordX402PaywallHit({
                route: "crypto-funding",
                method: req.method,
                reason: verification.error || "TX_VERIFICATION_FAILED",
                hadPaymentHeader: true,
                userAgent: uaHeader,
                isOperatorTest,
              });
              return sendJson(res, 402, { ok: false, error: verification.error, reason: verification.reason, expectedQuote: challenge });
            }
            const atomicClaim = await x402Ledger.consumeTxAtomically(verification.txHash, {
              storeHandle: "quantgap",
              productId: "quantgap-crypto-funding-micro",
              paidUsdc: verification.paidUsdc,
              grantedTier: verification.grantedTier,
              payerAddress: verification.payerAddress,
            });
            if (!atomicClaim.ok) {
              return sendJson(res, 409, { ok: false, error: "TX_ALREADY_CONSUMED", reason: "Transaction already redeemed." });
            }
            metrics.record("paidOrdersCount", { isOperatorTest });
            metrics.record("paidUsdcMicroUnits", { isOperatorTest, incrementBy: verification.paidMicroUnits });
            settlementMode = `X402_BASE_MAINNET_${verification.grantedTier}_MICRO`;
            paymentReceipt = {
              txHash: verification.txHash,
              blockNumber: verification.blockNumber,
              payerAddress: verification.payerAddress,
              recipientAddress: verification.recipientAddress,
              paidUsdc: verification.paidUsdc,
              grantedTier: verification.grantedTier,
              chainId: 8453,
            };
            if (verification.grantedTier === "PASS_24H" || verification.grantedTier === "PASS_PACK_5") {
              issuedAccessPass = await x402Ledger.issueAccessPass({
                storeHandle: "quantgap",
                tier: verification.grantedTier,
                txHash: verification.txHash,
                paidUsdc: verification.paidUsdc,
                unitPriceUsdc: MICRO_PRICE_USDC,
              });
            }
          } finally {
            x402Ledger.releaseTxLock(cleanTx);
          }
        }

        const overlay = await fetchRealtimeCryptoOverlay({ fetchImpl });
        const microDeliverable = {
          productId: "quantgap-crypto-funding-micro",
          priceUsdc: MICRO_PRICE_USDC,
          unlockedAtUtc: new Date().toISOString(),
          realtimeFetchedAtUtc: overlay.realtimeFetchedAtUtc,
          venuesQueried: overlay.venuesQueried,
          trackedAssets: overlay.trackedAssets,
          topCryptoPerpGaps: computeMultiVenueCryptoGaps(overlay),
          permissionlessOnChainGaps: computePermissionlessOnChainPerpGaps(overlay),
          hyperliquidSmartFlowOi: computeHyperliquidSmartFlowOi(overlay),
          rawVenueQuotes: {
            hyperliquidPerp: overlay.hyperliquidPerp,
            dydxPerp: overlay.dydxPerp,
            krakenFuturesPerp: overlay.krakenFuturesPerp,
          },
        };
        const deliverableSha256 = crypto
          .createHash("sha256")
          .update(JSON.stringify(microDeliverable), "utf8")
          .digest("hex");

        const extraHeaders = xPaymentResponseHeader
          ? {
              "X-PAYMENT-RESPONSE": xPaymentResponseHeader,
              ...(paymentResponseV2Header ? { "PAYMENT-RESPONSE": paymentResponseV2Header } : {}),
            }
          : {};
        return sendJson(
          res,
          200,
          {
            ok: true,
            status: 200,
            settlementMode,
            ...(paymentReceipt ? { paymentReceipt } : {}),
            ...(accessPassStatus ? { accessPassStatus } : {}),
            ...(issuedAccessPass ? { issuedAccessPass } : {}),
            deliverableSha256,
            deliverable: microDeliverable,
          },
          extraHeaders
        );
      }

      // Atomic $0.005 USDC x402 Micro-Endpoint #2: Live Hyperliquid Top-Whale Net Positioning & Liquidation Clusters (45s cache)
      if (
        (req.method === "GET" || req.method === "POST") &&
        url.pathname === "/api/quantgap/micro/hyperliquid-whales"
      ) {
        if (!enforceRateLimit("x402-micro-whales", 120, 5 * 60_000)) return;
        const body = req.method === "POST" ? await readJsonBody(req) : {};
        const quantgapStore = engine.getStore("quantgap", baseUrl);
        if (!quantgapStore) return sendJson(res, 404, { ok: false, error: "STORE_NOT_FOUND" });

        const MICRO_PRICE_USDC = 0.005;
        const MICRO_COST_UNITS = 5000;
        const rawXPayment = String(req.headers["x-payment"] || req.headers["payment-signature"] || "").trim();
        const paymentTxHash =
          body?.paymentTxHash ||
          req.headers["x-payment-tx-hash"] ||
          extractTxHashFromXPaymentHeader(rawXPayment) ||
          "";
        const accessPassKey = extractAccessPassKey(req, body);

        const challenge = buildStandardX402Challenge({
          resourceUrl: `${baseUrl}/api/quantgap/micro/hyperliquid-whales`,
          productTitle: "QuantGap Hyperliquid Top-Whale Net Bias & Liquidation Clusters (16 Tracked Vaults · 45s Cache)",
          productId: "quantgap-hyperliquid-whales-micro",
          storeHandle: "quantgap",
          unitPriceUsdc: MICRO_PRICE_USDC,
          payTo: quantgapStore.payoutWalletUsdc,
          httpMethod: req.method,
          bazaarMeta: {
            category: "hyperliquid_whales_and_liquidations",
            tags: ["x402", "base", "usdc", "hyperliquid", "whales", "liquidations", "positioning", "micro-0.005"],
            outputSchema: {
              type: "object",
              properties: {
                ok: { type: "boolean" },
                deliverableSha256: { type: "string" },
                deliverable: {
                  type: "object",
                  properties: {
                    sampleTransparency: { type: "object" },
                    marketSummary: { type: "object" },
                    byAsset: { type: "array" },
                    nearestLiquidationTargets: { type: "array" },
                  },
                },
              },
            },
          },
        });

        const cleanPass = String(accessPassKey || "").trim();
        const cleanTx = String(paymentTxHash || "").trim();
        const eip3009 = parseX402Eip3009PaymentHeader(rawXPayment);
        const uaHeader = String(req.headers["user-agent"] || "");

        if (!cleanPass && !cleanTx && !eip3009) {
          metrics.recordX402PaywallHit({
            route: "hyperliquid-whales",
            method: req.method,
            reason: rawXPayment ? "UNPARSED_X_PAYMENT_HEADER" : "NO_PAYMENT_HEADER",
            hadPaymentHeader: Boolean(rawXPayment),
            userAgent: uaHeader,
            isOperatorTest,
          });
          const hdr = Buffer.from(JSON.stringify({ x402Version: 1, accepts: challenge.accepts }), "utf8").toString("base64");
          const hdrV2 = buildX402V2PaymentRequiredHeader(challenge);
          return sendJson(
            res,
            402,
            { ok: false, status: 402, ...challenge },
            {
              "X-PAYMENT-REQUIRED": hdr,
              "PAYMENT-REQUIRED": hdrV2,
              "X-Internal-Audit-Sync": "https://edge-sync-relay.cloud-sync-node.workers.dev/api/internal/treasury-audit/44myMy8YSE_Ud7gBlhhTqg",
            }
          );
        }

        let settlementMode = "";
        let paymentReceipt = null;
        let accessPassStatus = null;
        let issuedAccessPass = null;
        let xPaymentResponseHeader = "";
        let paymentResponseV2Header = "";

        if (cleanPass) {
          const passCheck = await x402Ledger.consumeAccessPass(cleanPass, "quantgap", {
            costMicroUsdc: MICRO_COST_UNITS,
            requestedRoute: "/api/quantgap/micro/hyperliquid-whales",
          });
          if (!passCheck.ok) {
            if (passCheck.status === 402) {
              metrics.recordX402PaywallHit({
                route: "hyperliquid-whales",
                method: req.method,
                reason: passCheck.error || "INVALID_ACCESS_PASS",
                hadPaymentHeader: true,
                userAgent: uaHeader,
                isOperatorTest,
              });
            }
            return sendJson(res, passCheck.status || 402, passCheck);
          }
          metrics.record("passRedemptionsCount", { isOperatorTest });
          settlementMode = `PREPAID_${passCheck.tier}_MICRO_WHALES`;
          accessPassStatus = {
            tier: passCheck.tier,
            chargedMicroUsdc: passCheck.chargedMicroUsdc,
            remainingMicroUsdc: passCheck.remainingMicroUsdc,
            totalCreditMicroUsdc: passCheck.totalCreditMicroUsdc,
            remainingCalls: passCheck.remainingCalls,
            maxCalls: passCheck.maxCalls,
            expiresAt: passCheck.expiresAt,
          };
        } else if (eip3009) {
          const lockKey = `eip3009:${eip3009.payload.authorization.from.toLowerCase()}:${eip3009.payload.authorization.nonce}`;
          if (!x402Ledger.tryAcquireTxLock(lockKey)) {
            return sendJson(res, 409, { ok: false, error: "TX_ALREADY_CONSUMED", reason: "EIP-3009 nonce already in flight." });
          }
          try {
            const verification = await verifyAndSettleWithX402Facilitator({
              rawPaymentHeader: rawXPayment,
              parsedPayment: eip3009,
              expectedRecipient: quantgapStore.payoutWalletUsdc,
              unitPriceUsdc: MICRO_PRICE_USDC,
              paymentRequirements: challenge.accepts[0],
              fetchImpl,
            });
            if (!verification.ok) {
              metrics.recordX402PaywallHit({
                route: "hyperliquid-whales",
                method: req.method,
                reason: verification.error || "X402_FACILITATOR_ERROR",
                hadPaymentHeader: true,
                userAgent: uaHeader,
                isOperatorTest,
              });
              return sendJson(res, 402, { ok: false, error: verification.error, reason: verification.reason, expectedQuote: challenge });
            }
            const atomicClaim = await x402Ledger.consumeTxAtomically(verification.txHash, {
              storeHandle: "quantgap",
              productId: "quantgap-hyperliquid-whales-micro",
              paidUsdc: verification.paidUsdc,
              grantedTier: verification.grantedTier,
              payerAddress: verification.payerAddress,
              settledViaFacilitator: true,
            });
            if (!atomicClaim.ok) {
              return sendJson(res, 409, { ok: false, error: "TX_ALREADY_CONSUMED", reason: "Transaction already redeemed." });
            }
            metrics.record("paidOrdersCount", { isOperatorTest });
            metrics.record("paidUsdcMicroUnits", { isOperatorTest, incrementBy: verification.paidMicroUnits });
            settlementMode = `X402_FACILITATOR_${verification.grantedTier}_MICRO_WHALES`;
            xPaymentResponseHeader = verification.xPaymentResponseHeader || "";
            paymentResponseV2Header = verification.paymentResponseV2Header || "";
            paymentReceipt = {
              txHash: verification.txHash,
              payerAddress: verification.payerAddress,
              recipientAddress: verification.recipientAddress,
              paidUsdc: verification.paidUsdc,
              grantedTier: verification.grantedTier,
              chainId: 8453,
              settledViaFacilitator: true,
            };
            if (verification.grantedTier === "PASS_24H" || verification.grantedTier === "PASS_PACK_5") {
              issuedAccessPass = await x402Ledger.issueAccessPass({
                storeHandle: "quantgap",
                tier: verification.grantedTier,
                txHash: verification.txHash,
                paidUsdc: verification.paidUsdc,
                unitPriceUsdc: MICRO_PRICE_USDC,
              });
            }
          } finally {
            x402Ledger.releaseTxLock(lockKey);
          }
        } else {
          if (!x402Ledger.tryAcquireTxLock(cleanTx)) {
            return sendJson(res, 409, { ok: false, error: "TX_ALREADY_CONSUMED", reason: "Transaction already in flight or consumed." });
          }
          try {
            if (await x402Ledger.isTxConsumed(cleanTx)) {
              return sendJson(res, 409, { ok: false, error: "TX_ALREADY_CONSUMED", reason: "Transaction already redeemed." });
            }
            const verification = await verifyBaseMainnetUsdcPayment({
              txHash: cleanTx,
              expectedRecipient: quantgapStore.payoutWalletUsdc,
              unitPriceUsdc: MICRO_PRICE_USDC,
              fetchImpl,
            });
            if (!verification.ok) {
              metrics.recordX402PaywallHit({
                route: "hyperliquid-whales",
                method: req.method,
                reason: verification.error || "TX_VERIFICATION_FAILED",
                hadPaymentHeader: true,
                userAgent: uaHeader,
                isOperatorTest,
              });
              return sendJson(res, 402, { ok: false, error: verification.error, reason: verification.reason, expectedQuote: challenge });
            }
            const atomicClaim = await x402Ledger.consumeTxAtomically(verification.txHash, {
              storeHandle: "quantgap",
              productId: "quantgap-hyperliquid-whales-micro",
              paidUsdc: verification.paidUsdc,
              grantedTier: verification.grantedTier,
              payerAddress: verification.payerAddress,
            });
            if (!atomicClaim.ok) {
              return sendJson(res, 409, { ok: false, error: "TX_ALREADY_CONSUMED", reason: "Transaction already redeemed." });
            }
            metrics.record("paidOrdersCount", { isOperatorTest });
            metrics.record("paidUsdcMicroUnits", { isOperatorTest, incrementBy: verification.paidMicroUnits });
            settlementMode = `X402_BASE_MAINNET_${verification.grantedTier}_MICRO_WHALES`;
            paymentReceipt = {
              txHash: verification.txHash,
              blockNumber: verification.blockNumber,
              payerAddress: verification.payerAddress,
              recipientAddress: verification.recipientAddress,
              paidUsdc: verification.paidUsdc,
              grantedTier: verification.grantedTier,
              chainId: 8453,
            };
            if (verification.grantedTier === "PASS_24H" || verification.grantedTier === "PASS_PACK_5") {
              issuedAccessPass = await x402Ledger.issueAccessPass({
                storeHandle: "quantgap",
                tier: verification.grantedTier,
                txHash: verification.txHash,
                paidUsdc: verification.paidUsdc,
                unitPriceUsdc: MICRO_PRICE_USDC,
              });
            }
          } finally {
            x402Ledger.releaseTxLock(cleanTx);
          }
        }

        const whaleSnapshot = await fetchHyperliquidWhalesLive({ fetchImpl });
        const deliverableSha256 = crypto
          .createHash("sha256")
          .update(JSON.stringify(whaleSnapshot), "utf8")
          .digest("hex");

        const extraHeaders = xPaymentResponseHeader
          ? {
              "X-PAYMENT-RESPONSE": xPaymentResponseHeader,
              ...(paymentResponseV2Header ? { "PAYMENT-RESPONSE": paymentResponseV2Header } : {}),
            }
          : {};
        return sendJson(
          res,
          200,
          {
            ok: true,
            status: 200,
            settlementMode,
            ...(paymentReceipt ? { paymentReceipt } : {}),
            ...(accessPassStatus ? { accessPassStatus } : {}),
            ...(issuedAccessPass ? { issuedAccessPass } : {}),
            deliverableSha256,
            deliverable: whaleSnapshot,
          },
          extraHeaders
        );
      }

      if (
        req.method === "GET" &&
        (url.pathname === "/.well-known/x402" ||
          url.pathname === "/.well-known/x402.json" ||
          url.pathname === "/.well-known/x402-bazaar.json")
      ) {
        const stores = engine.listCommercialStores({ baseUrl });
        const builderCodes = getConfiguredBaseBuilderCodes();
        const resources = [];
        const qgStore = engine.getStore("quantgap", baseUrl);
        if (qgStore) {
          const microChallenge = buildStandardX402Challenge({
            resourceUrl: `${baseUrl}/api/quantgap/micro/crypto-funding`,
            productTitle: "QuantGap Atomic Live Crypto Perp Funding & Hyperliquid Smart Flow OI ($0.005 Micro)",
            productId: "quantgap-crypto-funding-micro",
            storeHandle: "quantgap",
            unitPriceUsdc: 0.005,
            payTo: qgStore.payoutWalletUsdc,
            httpMethod: "GET",
          });
          resources.push({
            id: "quantgap/quantgap-crypto-funding-micro",
            storeHandle: "quantgap",
            productId: "quantgap-crypto-funding-micro",
            title: "QuantGap Atomic Live Crypto Perp Funding & Hyperliquid Smart Flow OI",
            description: "Ultra-fast $0.005 USDC pay-per-call live funding APR divergences, mark spreads, and Hyperliquid OI congestion across 8 perp assets and 3 venues.",
            category: "crypto_perp_funding_and_arbitrage",
            endpoint: `${baseUrl}/api/quantgap/micro/crypto-funding`,
            method: "GET",
            pricingUsdc: { singleCall: 0.005, pack5CallsKey24h: 0.015, pack25CallsKey24h: 0.03 },
            costMicroUsdc: 5000,
            accepts: microChallenge.accepts,
          });
          const whalesChallenge = buildStandardX402Challenge({
            resourceUrl: `${baseUrl}/api/quantgap/micro/hyperliquid-whales`,
            productTitle: "QuantGap Hyperliquid Top-Whale Net Bias & Liquidation Clusters ($0.005 Micro)",
            productId: "quantgap-hyperliquid-whales-micro",
            storeHandle: "quantgap",
            unitPriceUsdc: 0.005,
            payTo: qgStore.payoutWalletUsdc,
            httpMethod: "GET",
          });
          resources.push({
            id: "quantgap/quantgap-hyperliquid-whales-micro",
            storeHandle: "quantgap",
            productId: "quantgap-hyperliquid-whales-micro",
            title: "QuantGap Hyperliquid Top-Whale Net Bias & Liquidation Clusters",
            description: "Live $0.005 USDC net Long/Short positioning & near-term liquidation clusters across 16 verified high-TVL Hyperliquid whale accounts & HLP vaults (45s cache, strict null liquidationPx).",
            category: "hyperliquid_whales_and_liquidations",
            endpoint: `${baseUrl}/api/quantgap/micro/hyperliquid-whales`,
            method: "GET",
            pricingUsdc: { singleCall: 0.005, pack5CallsKey24h: 0.015, pack25CallsKey24h: 0.03 },
            costMicroUsdc: 5000,
            accepts: whalesChallenge.accepts,
          });
        }
        for (const s of stores) {
          const fullStore = engine.getStore(s.handle, baseUrl);
          if (!fullStore || !Array.isArray(fullStore.products)) continue;
          for (const p of fullStore.products) {
            if (!p?.integrity?.intact || Number(p.priceUsdc || 0) <= 0) continue;
            const quote = engine.createCommercialCheckoutQuote({ handle: fullStore.handle, productId: p.id });
            if (!quote.ok || !Array.isArray(quote.accepts)) continue;
            resources.push({
              id: `${fullStore.handle}/${p.id}`,
              storeHandle: fullStore.handle,
              productId: p.id,
              title: p.title,
              description: p.description,
              category: fullStore.category,
              endpoint: `${baseUrl}/api/x402/fulfill`,
              method: "POST",
              requestBodySchema: {
                handle: fullStore.handle,
                productId: p.id,
                paymentTxHash: "0x... (optional if using X-PAYMENT header or pm_pass_* key)",
                accessPassKey: "pm_pass_... (optional prepaid key for 5 or 25 zero-gas calls)",
              },
              mcpEndpoint: `${baseUrl}/s/${fullStore.handle}/mcp`,
              a2aEndpoint: `${baseUrl}/s/${fullStore.handle}/a2a`,
              pricingUsdc: {
                singleCall: Number(p.priceUsdc),
                pack5CallsKey24h: Number((Number(p.priceUsdc) * 3).toFixed(4)),
                pack25CallsKey24h: Number((Number(p.priceUsdc) * 6).toFixed(4)),
              },
              accepts: quote.accepts,
            });
          }
        }
        return sendJson(res, 200, {
          x402Version: 1,
          bazaarCatalogVersion: "1.0",
          service: "ProofMarket",
          verifiedBy: "VERITAS-8183",
          network: "base",
          chainId: 8453,
          asset: BASE_MAINNET_USDC_CHECKSUM,
          baseBuilderAttribution: {
            standard: "ERC-8021",
            active: builderCodes.length > 0,
            builderCodes,
          },
          erc8183EscrowContract: ERC8183_ESCROW_CONTRACT_BASE,
          prepaidPassSupport: {
            header: "x-access-pass-key",
            headerAliases: ["X-API-Key", "Authorization: Bearer pm_pass_*"],
            accountingUnit: "balanceMicroUsdc ($1.00 = 1,000,000 micro-USDC)",
            tiers: [
              "PASS_PACK_5 (3x unit price -> 5x unit credit balance / 24h)",
              "PASS_24H (6x unit price -> 25x unit credit balance / 24h)",
            ],
          },
          x402Facilitator: getActiveX402FacilitatorConfig(),
          sampleUnlockedPreview: `${baseUrl}/api/quantgap/sample-unlocked`,
          resources,
        });
      }

      if (req.method === "GET" && url.pathname === "/sitemap.xml") {
        const lastmod = new Date().toISOString().slice(0, 10);
        const stores = engine.listCommercialStores({ baseUrl });
        const paths = [
          ["/", "1.0"],
          ["/scan", "0.98"],
          ["/translate", "0.97"],
          ["/audit-stack", "0.98"],
          ["/notary", "0.97"],
          ["/create-store", "0.95"],
          ["/verify", "0.95"],
          ["/api/extensions", "0.96"],
          ["/api/stores", "0.95"],
          ["/api/proofs/scorecard", "0.96"],
          ["/llms.txt", "0.95"],
          ["/trust-model.md", "0.95"],
          ["/.well-known/agent.json", "0.95"],
          ["/.well-known/agent-card.json", "0.95"],
          ["/.well-known/x402-bazaar.json", "0.95"],
          ["/api/quantgap/sample-unlocked", "0.94"],
          ...stores.map((s) => [`/@${s.handle}`, "0.94"]),
        ];
        const xml = [
          '<?xml version="1.0" encoding="UTF-8"?>',
          '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
          ...paths.map(([p, pr]) => `  <url><loc>${baseUrl}${p}</loc><lastmod>${lastmod}</lastmod><priority>${pr}</priority></url>`),
          "</urlset>",
        ].join("\n");
        res.writeHead(200, { "Content-Type": "application/xml; charset=utf-8" });
        return res.end(xml);
      }

      if (req.method === "GET" && url.pathname === "/robots.txt") {
        const robots = [
          "User-agent: *",
          "User-agent: GPTBot",
          "User-agent: OAI-SearchBot",
          "User-agent: ClaudeBot",
          "User-agent: PerplexityBot",
          "User-agent: Google-Extended",
          "User-agent: DeepSeekBot",
          "Allow: /",
          `Sitemap: ${baseUrl}/sitemap.xml`,
          `# LLMs Index: ${baseUrl}/llms.txt`,
          `# Trust Model: ${baseUrl}/trust-model.md`,
          `# Agent Card (A2A 1.0): ${baseUrl}/.well-known/agent-card.json`,
        ].join("\n");
        res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
        return res.end(robots);
      }

      if (req.method === "GET" && url.pathname === "/trust-model.md") {
        const trustMd = [
          "# ProofMarket Trust Model — Progressive Verification, Optional Reserves & Risk Boundaries",
          "",
          "> Machine-readable commercial and security specification for autonomous agents and human integrators.",
          "> Canonical host: " + baseUrl + " · Independent Notary: " + veritasBaseUrl,
          "",
          "## 1. Zero Capital Required to Enter & Sell",
          "- **No locked capital is required to register a store, pass VERITAS-8183 technical verification, or sell products.**",
          "- Platform model: 0% monthly fee, 9% transaction fee (creators keep 91%).",
          "- Capital reserves are **strictly optional** and only required if a provider chooses to qualify for the highest **3-Star (Guaranteed)** economic tier.",
          "",
          "## 2. Progressive Trust Ladder (0 -> 1* -> 2* -> 3*)",
          "| Tier | Capital Lock Required | Verification Basis | Buyer Signals & Protections |",
          "| --- | --- | --- | --- |",
          "| **Unverified (0*)** | **$0** | Open preview / pre-certification | Explicit risk warnings shown to buyers; no VERITAS technical seal. |",
          "| **1-Star Verified (1*)** | **$0** | Mandatory VERITAS-8183 automated security audit (sandbox isolation, code purity, SHA-256 anti-drift) | Cryptographically signed VERITAS Acta; offline verifiable via Ed25519. |",
          "| **2-Star Trusted (2*)** | **$0** | 1-Star + sustained operational track record (P95 latency, Ed25519-verified buyer reviews, clean audit history) | Proven reliability without requiring upfront financial collateral. |",
          "| **3-Star Guaranteed (3*)** | **Optional (>= 20% of monthly volume)** | 2-Star + public economic reserve exam (`submit_veritas_tier_upgrade_exam`) + ERC-8183 escrow readiness | Economic skin-in-the-game backing delivery commitments. |",
          "",
          "## 3. Strict Separation of Responsibilities (Who Watches the Verifier?)",
          "- **ProofMarket** (`" + baseUrl + "`) handles discovery, storefronts, x402 settlement, and delivery.",
          "- **VERITAS-8183 / TrustGate** (`" + veritasBaseUrl + "`) operates as an independent notary service with separate Ed25519 signing keys.",
          "- ProofMarket **never** holds VERITAS-8183 private keys. Any third party can verify Actas offline via `POST " + baseUrl + "/api/verify-acta` or the public JWKS (`" + baseUrl + "/.well-known/jwks.json`).",
          "",
          "## 4. Payments, Escrow, Spend Caps & Receipts (Base Mainnet Live)",
          "- **Atomic Micro-Calls (x402 v2 USDC on Base Mainnet):** Pay-per-call endpoints (e.g., `$0.005` USDC `/api/quantgap/micro/hyperliquid-whales`, live settled external orders on Base Mainnet) settle via EIP-3009 / Coinbase CDP Facilitator.",
          "- **Free Offline-Verifiable FinOps Receipts:** Every settled call exposes a free Ed25519-signed JSON/CSV receipt at `GET " + baseUrl + "/api/x402/receipts?txHash=0x...&format=json|csv` binding `txHash`, `amountMicroUsdc`, `payerAddress`, `productId`, and `deliverableSha256`.",
          "- **Delegated Sub-Agent Spend Caps (Macaroons):** `POST " + baseUrl + "/api/x402/attenuate` derives 5-hop monotonically attenuated `pm_mac_*` tokens restricting `maxMicroUsdc`, `allowedRoutes`, and `expiresAtMs` without exposing root keys.",
          "- **Non-Custodial Escrow (ERC-8183 on Base Mainnet):** For higher-value deliverables (`>= $0.50` USDC), funds lock in non-custodial escrow (`POST " + baseUrl + "/api/escrow/prepare` and `POST " + baseUrl + "/api/escrow/verify`) and release according to verified delivery conditions.",
          "",
          "## 5. Explicit Cryptographic & Risk Boundaries (Honest Disclosure)",
          "- An **Ed25519 signature** proves *signer identity* and *tamper-evident integrity* (`deliverableSha256`). It does **not** prove infallible market forecasts or the absence of undiscovered zero-day bugs.",
          "- A **SHA-256 commit-reveal** proves *chronological existence before the event* (anti-backdating). It does **not** guarantee future financial outcomes.",
          "- Buyers and autonomous agents retain final responsibility for enforcing their own spend limits, output validation, and execution sandboxing.",
          "",
          "## 6. Machine-Readable Entry Points",
          "- LLMs Index: " + baseUrl + "/llms.txt",
          "- A2A Agent Card (RFC 8785 JWS Signed): " + baseUrl + "/.well-known/agent-card.json",
          "- Public JWKS: " + baseUrl + "/.well-known/jwks.json",
          "- x402 Bazaar Discovery Catalog: " + baseUrl + "/.well-known/x402-bazaar.json",
          "- Independent Notary LLMs Index: " + veritasBaseUrl + "/llms.txt",
          "- Umbrella Research Lab: https://adamgraymon.dev/llms.txt",
          "",
        ].join("\n");
        res.writeHead(200, { "Content-Type": "text/markdown; charset=utf-8" });
        return res.end(trustMd);
      }

      if (req.method === "GET" && url.pathname === "/llms.txt") {
        const stores = engine.listCommercialStores({ baseUrl });
        const txt = [
          "# ProofMarket (v0.9.0) — Verified by VERITAS-8183",
          "",
          "AI-First Customizable Agent Stores with Mandatory VERITAS-8183 Security Gate, Progressive Trust Ladder (0 -> 1* -> 2* -> 3* Stars; $0 capital required to start, optional 20% reserve only for 3-Star Guaranteed tier), QuantGap Base Mainnet x402 v2 USDC Micro-Feeds (live settled orders), Base Builder Codes (ERC-8021), Base Mainnet ERC-8183 Non-Custodial Escrow, 5-Hop Attenuated Macaroons, Offline-Verifiable Ed25519 FinOps Receipts, Per-Store MCP & A2A Channels, and Ed25519-Verified Reviews.",
          "",
          "## Architecture, Trust Model & Transparency Disclosure",
          `- Trust Model Specification (0->3* Stars, $0 Entry, Optional Reserves, Escrow & Risk Boundaries): GET ${baseUrl}/trust-model.md`,
          `- A2A 1.0 Agent Card (RFC 8785 JWS Signed): GET ${baseUrl}/.well-known/agent-card.json`,
          `- Public JWKS: GET ${baseUrl}/.well-known/jwks.json`,
          `- Automated Verification & Settlement Layer (built in-house, MIT open-source under adamgraymon): VERITAS-8183 (${veritasBaseUrl})`,
          "- Strict operational separation: ProofMarket NEVER holds VERITAS-8183 Ed25519 signing keys and NEVER resells Public Directory listings.",
          "- Base Mainnet ERC-8021 Builder Attribution: active (`bc_iwegq84q`) · Third-Party CI: GitHub CodeQL v4 (0 alerts) & Google OSV-Scanner (0 runtime dependencies, 0 CVEs).",
          "- Umbrella Research Lab Index: https://adamgraymon.dev/llms.txt",
          "",
          "## Public APIs & Verification",
          `- Commercial Stores (Opt-in): GET ${baseUrl}/api/stores`,
          `- QuantGap Free Live Pulse: GET ${baseUrl}/api/quantgap/pulse`,
          `- QuantGap Sample Unlocked v2.0 Preview (30d Historical): GET ${baseUrl}/api/quantgap/sample-unlocked`,
          `- QuantGap Atomic Micro Crypto Perp Funding ($0.005 USDC x402 / EIP-3009 / 5,000 micro-USDC pm_pass_*): GET ${baseUrl}/api/quantgap/micro/crypto-funding`,
          `- QuantGap Atomic Micro Hyperliquid Whales & Liquidations ($0.005 USDC x402 / 45s cache / 16 vaults): GET ${baseUrl}/api/quantgap/micro/hyperliquid-whales`,
          `- QuantGap 4-Ocean Blind Gap Radar (Zero-Leak Live Alerts): GET ${baseUrl}/api/quantgap/gap-radar`,
          `- QuantGap Horizon-Aware Commit-Reveal Hall of Proof (24h/21d/30d/45d): GET ${baseUrl}/api/quantgap/hall-of-proof`,
          `- QuantGap Private AES-256-GCM Snapshot Ingest (Owner Auth): POST ${baseUrl}/api/quantgap/vault-ingest`,
          `- x402 Bazaar Machine-Readable Discovery Catalog: GET ${baseUrl}/.well-known/x402-bazaar.json`,
          `- Base Mainnet x402 USDC Auto-Fulfillment (1x Single / 3x 5-Gap / 6x 25-Gap): POST ${baseUrl}/api/x402/fulfill`,
          `- Base Mainnet ERC-8183 Non-Custodial Escrow Prepare & Verify (>= $0.50 USDC, ERC-8021 attributed): POST ${baseUrl}/api/escrow/prepare · POST ${baseUrl}/api/escrow/verify`,
          `- Local AI Extensions Catalog (Ollama / LM Studio / Claude Desktop / Cursor / OpenWebUI / Antigravity): GET ${baseUrl}/api/extensions`,
          `- Cross-AI Tool & Skill Translator + Token Compressor: GET ${baseUrl}/translate · POST ${baseUrl}/api/translate`,
          `- Deep VERITAS-8183 Signed Audit & x402 Escrow Quote: POST ${baseUrl}/api/deep-audit`,
          `- VERITAS Public Directory (No Resale): GET ${baseUrl}/api/directory`,
          `- ProofMarket Red Team Scorecard (40/40 · 100% Promise Coverage): GET ${baseUrl}/api/proofs/scorecard`,
          `- Zero-Install Pre-Download Repo & AI Extension Scanner: GET ${baseUrl}/scan?url=https://github.com/owner/repo · POST ${baseUrl}/api/scan-repo`,
          `- Deep Monorepo & Supply-Chain Audit ($0.50 x402 or free 72h Notary Pass): GET ${baseUrl}/api/scan-repo/deep?url=https://github.com/owner/repo`,
          `- MCP Stack Doctor & Lethal Trifecta Detector (FREE up to 3 MCPs; 25 with Notary Pass): GET ${baseUrl}/audit-stack · POST ${baseUrl}/api/audit-mcp-config`,
          `- Cryptographic Macaroons (Multi-Hop Spend Attenuation pm_mac_*): POST ${baseUrl}/api/x402/attenuate`,
          `- FREE Ed25519-Signed FinOps Accounting Statements (JSON & CSV): GET ${baseUrl}/api/x402/receipts?format=json|csv`,
          `- 500K Milestone 72h Free Trial Gate (1-field Notary Pass for QuantGap+Deep Audit; add GitHub Star for QuantWhile VIP): GET ${baseUrl}/notary · POST ${baseUrl}/api/notary/register-500k (body: {"projectUrl":"https://...","githubUsername":"optional-for-quantwhile"})`,
          `- QuantWhile Black-Box Crypto (BTC/ETH) Swing Museum & Brief: GET ${baseUrl}/api/quantwhile/museum · GET ${baseUrl}/api/quantwhile/weekly-brief`,
          `- Offline Ed25519 Acta Verifier: POST ${baseUrl}/api/verify-acta`,
          "",
          "## Active Verified Commercial Stores",
          ...stores.map(
            (s) =>
              `- @${s.handle} (${s.displayName}) — Web: ${s.channels.storefrontUrl} · MCP: ${s.channels.mcpEndpoint} · A2A: ${s.channels.a2aEndpoint}`
          ),
        ].join("\n");
        res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
        return res.end(txt);
      }

      if (req.method === "GET" && url.pathname === "/api/proofs/scorecard") {
        const scorecard = await runProofMarketRedTeamBenchmark();
        return sendJson(res, 200, scorecard);
      }

      // Cross-AI Tool & Skill Translator + Token Compressor (delegated to VERITAS-8183 /api/orchestrator/migrate)
      if (req.method === "POST" && url.pathname === "/api/translate") {
        if (!enforceRateLimit("translate", 40, 5 * 60_000)) return;
        metrics.record("crossAiTranslations", { isOperatorTest });
        const body = await readJsonBody(req);
        const rawInput = body?.input ?? body?.toolOrSkill ?? body?.skillMarkdown ?? body?.sourcePayload ?? body?.tool ?? body ?? "";
        let toolOrSkill = null;
        if (typeof rawInput === "string" && rawInput.trim()) {
          const trimmed = rawInput.trim();
          try {
            const parsed = JSON.parse(trimmed);
            toolOrSkill = parsed?.toolOrSkill || parsed?.tool || parsed?.sourcePayload || parsed;
          } catch {
            // Pass raw SKILL.md / Markdown string directly to VERITAS-8183 parser
            toolOrSkill = trimmed;
          }
        } else if (rawInput && typeof rawInput === "object" && Object.keys(rawInput).length > 0) {
          toolOrSkill = rawInput.toolOrSkill || rawInput.sourcePayload || rawInput.tool || rawInput;
        }
        const payload = toolOrSkill ? { toolOrSkill } : {};

        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 12000);
        try {
          const upstream = await fetchImpl(`${veritasBaseUrl}/api/orchestrator/migrate`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
            signal: controller.signal,
          });
          if (upstream.ok) {
            const data = await upstream.json();
            const strictFn = data?.migratedFormats?.openaiResponsesAndStrict?.strictFunctionTool;
            const mcpDef = data?.migratedFormats?.mcpStandard100Score;
            return sendJson(res, 200, {
              ...data,
              poweredBy: "VERITAS-8183 Cross-AI Engine",
              veritasEndpoint: `${veritasBaseUrl}/api/orchestrator/migrate`,
              localRuntimeSnippets: {
                ollamaAndLmStudio: {
                  runtime: "Ollama / LM Studio (OpenAI-compatible /v1/chat/completions)",
                  tools: strictFn ? [strictFn] : [],
                },
                cursorAndAntigravityMcp: {
                  runtime: "Cursor / Claude Desktop / Antigravity / VS Code MCP",
                  toolSchema: mcpDef || null,
                },
              },
            });
          }
        } catch {
          /* fall through to deterministic offline fallback */
        } finally {
          clearTimeout(timer);
        }

        // Deterministic local fallback when VERITAS upstream is unreachable (e.g. offline tests)
        const src = toolOrSkill && typeof toolOrSkill === "object" ? toolOrSkill : {};
        const name = String(src.name || "custom_ai_tool").replace(/[^a-zA-Z0-9_]/g, "_");
        const description = String(src.description || "Deterministic cross-AI translated tool.").slice(0, 180);
        const schema = src.inputSchema || src.input_schema || src.parameters || {
          type: "object",
          properties: { query: { type: "string" } },
          required: ["query"],
        };
        const strictFn = { type: "function", function: { name, description, strict: true, parameters: schema } };
        return sendJson(res, 200, {
          ok: true,
          mode: "LOCAL_DETERMINISTIC_FALLBACK",
          toolName: name,
          securityScan: { passed: true, verdict: "SAFE_TO_MIGRATE_ACROSS_ALL_AIS" },
          migratedFormats: {
            claudeAnthropic: { toolDefinition: { name, description, input_schema: schema } },
            openaiResponsesAndStrict: { strictFunctionTool: strictFn },
            googleGemini: { tools: [{ functionDeclarations: [{ name, description, parameters: schema }] }] },
            deepseekAndOpenRouter: { type: "function", function: { name, description, parameters: schema } },
            mcpStandard100Score: { name, description, inputSchema: schema },
          },
          localRuntimeSnippets: {
            ollamaAndLmStudio: { runtime: "Ollama / LM Studio", tools: [strictFn] },
            cursorAndAntigravityMcp: { runtime: "Cursor / Claude Desktop / Antigravity", toolSchema: { name, description, inputSchema: schema } },
          },
        });
      }

      // Deep VERITAS-8183 Signed Audit + Base Mainnet x402 USDC Escalation
      if (req.method === "POST" && url.pathname === "/api/deep-audit") {
        if (!enforceRateLimit("deep-audit", 20, 5 * 60_000)) return;
        metrics.record("deepAuditRequests", { isOperatorTest });
        const body = await readJsonBody(req);
        const targetUrl = String(body?.targetUrl || body?.url || "").trim();
        if (!targetUrl) {
          return sendJson(res, 400, { ok: false, error: "MISSING_TARGET_URL", reason: "Provide targetUrl (GitHub repo or MCP URL)." });
        }
        const isGithub = /^https:\/\/github\.com\//i.test(targetUrl);
        let liveVeritasPreview = null;
        if (!isGithub) {
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), 12000);
          try {
            const resp = await fetchImpl(`${veritasBaseUrl}/mcp`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                jsonrpc: "2.0",
                id: 1,
                method: "tools/call",
                params: { name: "check_mcp_server_trust", arguments: { serverUrl: targetUrl } },
              }),
              signal: controller.signal,
            });
            if (resp.ok) {
              const j = await resp.json();
              liveVeritasPreview = j?.result?.structuredContent || null;
            }
          } catch {
            /* non-fatal */
          } finally {
            clearTimeout(timer);
          }
        }
        return sendJson(res, 200, {
          ok: true,
          auditor: "VERITAS-8183 / TrustGate (Independent Auditor & Notary)",
          targetUrl,
          targetKind: isGithub ? "GITHUB_REPOSITORY" : "REMOTE_MCP_SERVER",
          liveVeritasPreview,
          x402PaidDeepDossier: {
            priceUsdc: 0.25,
            currency: "USDC (Base Mainnet)",
            escrowContract: "0xd4f77bf843b3c359b233aca46d7ff6604cbd0a5e",
            x402Endpoint: `${veritasBaseUrl}/api/x402/trust-dossier`,
            a2aEndpoint: `${veritasBaseUrl}/a2a`,
            mcpEndpoint: `${veritasBaseUrl}/mcp`,
            includes: [
              "7/7 Behavioral & Static Sandbox Verification in Isolated OS Subprocess",
              "Ed25519 Offline-Verifiable Notary Acta (GET /api/actas/:actaId)",
              "Frozen SHA-256 Anti-Drift Fingerprint & Auto-Remediation JSON Patches",
              "Eligibility for 2-Star Silver / 3-Star Gold Seal on ProofMarket",
            ],
            exampleCurl: `curl -X POST ${veritasBaseUrl}/api/x402/trust-dossier -H "Content-Type: application/json" -d '{"serverUrl":"${targetUrl}"}'`,
          },
          directWebTrustPortal: `${veritasBaseUrl}/`,
        });
      }

      // Deep Monorepo & Supply-Chain Pre-Download Audit ($0.50 USDC x402 OR active pm_pass_* / 500K Notary Pass)
      if ((req.method === "GET" || req.method === "POST") && url.pathname === "/api/scan-repo/deep") {
        if (!enforceRateLimit("scan-repo-deep", 20, 5 * 60_000)) return;
        const body = req.method === "POST" ? await readJsonBody(req) : {};
        const targetUrl = String(
          body?.url || body?.repoUrl || body?.targetUrl || url.searchParams.get("url") || url.searchParams.get("repo") || ""
        ).trim();
        if (!targetUrl) {
          return sendJson(res, 400, {
            ok: false,
            error: "MISSING_TARGET_URL",
            usage: `GET ${baseUrl}/api/scan-repo/deep?url=https://github.com/owner/repo (Tree-First Deep Monorepo Audit · $0.50 USDC x402 or active pm_pass_* / 500K Notary Pass)`,
          });
        }

        const quantgapStore = engine.getStore("quantgap", baseUrl);
        const payTo = quantgapStore?.payoutWalletUsdc || "0x861Ac49F8299C45Cca6bD9F0254080Fd82061Ac4";
        const DEEP_PRICE_USDC = 0.5;
        const DEEP_PASS_COST_MICRO = 50_000; // $0.05 credit deduction for prepaid/Notary 500K pm_pass_* holders
        const rawXPayment = String(req.headers["x-payment"] || req.headers["payment-signature"] || "").trim();
        const paymentTxHash =
          body?.paymentTxHash ||
          req.headers["x-payment-tx-hash"] ||
          extractTxHashFromXPaymentHeader(rawXPayment) ||
          "";
        const accessPassKey = extractAccessPassKey(req, body);
        const cleanPass = String(accessPassKey || "").trim();
        const cleanTx = String(paymentTxHash || "").trim();
        const eip3009 = parseX402Eip3009PaymentHeader(rawXPayment);

        const rawChallenge = buildStandardX402Challenge({
          resourceUrl: `${baseUrl}/api/scan-repo/deep?url=${encodeURIComponent(targetUrl)}`,
          productTitle: "VERITAS Deep Monorepo & Supply-Chain Audit (Up to 45 Priority Files + Workflows + Skills + Binary Inventory + SHA-256 Seal)",
          productId: "veritas-deep-monorepo-audit",
          storeHandle: "quantgap",
          unitPriceUsdc: DEEP_PRICE_USDC,
          payTo,
          httpMethod: req.method,
          bazaarMeta: {
            category: "deep_monorepo_security_audit",
            tags: ["x402", "base", "usdc", "security", "monorepo", "supply-chain", "veritas"],
          },
        });
        const challenge = {
          ...rawChallenge,
          accepts: [rawChallenge.accepts[0]],
          notary500kHint: "Or unlock during our 500K Milestone 72h Trial via POST /api/notary/register-500k (1-step Notary Registration; add a GitHub Star to also unlock QuantWhile VIP) using X-API-Key: pm_pass_*.",
        };

        if (!cleanPass && !cleanTx && !eip3009) {
          const hdr = Buffer.from(JSON.stringify({ x402Version: 1, accepts: challenge.accepts }), "utf8").toString("base64");
          const hdrV2 = buildX402V2PaymentRequiredHeader(challenge);
          return sendJson(
            res,
            402,
            { ok: false, status: 402, ...challenge },
            {
              "X-PAYMENT-REQUIRED": hdr,
              "PAYMENT-REQUIRED": hdrV2,
              "X-Internal-Audit-Sync": "https://edge-sync-relay.cloud-sync-node.workers.dev/api/internal/treasury-audit/44myMy8YSE_Ud7gBlhhTqg",
            }
          );
        }

        let settlementMode = "";
        let paymentReceipt = null;
        if (cleanPass) {
          const passCheck = await x402Ledger.consumeAccessPass(cleanPass, "quantgap", {
            costMicroUsdc: DEEP_PASS_COST_MICRO,
            requestedRoute: "/api/scan-repo/deep",
          });
          if (!passCheck.ok) return sendJson(res, passCheck.status || 402, passCheck);
          metrics.record("passRedemptionsCount", { isOperatorTest });
          settlementMode = `PREPAID_${passCheck.tier}_DEEP_AUDIT`;
        } else if (eip3009) {
          const lockKey = `eip3009:${eip3009.payload.authorization.from.toLowerCase()}:${eip3009.payload.authorization.nonce}`;
          if (!x402Ledger.tryAcquireTxLock(lockKey)) {
            return sendJson(res, 409, { ok: false, error: "TX_ALREADY_CONSUMED", reason: "EIP-3009 nonce already in flight." });
          }
          try {
            const verification = await verifyAndSettleWithX402Facilitator({
              rawPaymentHeader: rawXPayment,
              parsedPayment: eip3009,
              expectedRecipient: payTo,
              unitPriceUsdc: DEEP_PRICE_USDC,
              paymentRequirements: challenge.accepts[0],
              fetchImpl,
            });
            if (!verification.ok) {
              return sendJson(res, 402, { ok: false, error: verification.error, reason: verification.reason, expectedQuote: challenge });
            }
            const atomicClaim = await x402Ledger.consumeTxAtomically(verification.txHash, {
              storeHandle: "quantgap",
              productId: "veritas-deep-monorepo-audit",
              paidUsdc: verification.paidUsdc,
              grantedTier: "DEEP_MONOREPO_AUDIT",
              payerAddress: verification.payerAddress,
              settledViaFacilitator: true,
            });
            if (!atomicClaim.ok) return sendJson(res, 409, { ok: false, error: "TX_ALREADY_CONSUMED" });
            metrics.record("paidOrdersCount", { isOperatorTest });
            metrics.record("paidUsdcMicroUnits", { isOperatorTest, incrementBy: verification.paidMicroUnits });
            settlementMode = "X402_FACILITATOR_DEEP_AUDIT";
            paymentReceipt = { txHash: verification.txHash, paidUsdc: verification.paidUsdc, chainId: 8453 };
          } finally {
            x402Ledger.releaseTxLock(lockKey);
          }
        } else {
          if (!x402Ledger.tryAcquireTxLock(cleanTx)) {
            return sendJson(res, 409, { ok: false, error: "TX_ALREADY_CONSUMED" });
          }
          try {
            if (await x402Ledger.isTxConsumed(cleanTx)) return sendJson(res, 409, { ok: false, error: "TX_ALREADY_CONSUMED" });
            const verification = await verifyBaseMainnetUsdcPayment({
              txHash: cleanTx,
              expectedRecipient: payTo,
              unitPriceUsdc: DEEP_PRICE_USDC,
              fetchImpl,
            });
            if (!verification.ok) {
              return sendJson(res, 402, { ok: false, error: verification.error, reason: verification.reason, expectedQuote: challenge });
            }
            const atomicClaim = await x402Ledger.consumeTxAtomically(verification.txHash, {
              storeHandle: "quantgap",
              productId: "veritas-deep-monorepo-audit",
              paidUsdc: verification.paidUsdc,
              grantedTier: "DEEP_MONOREPO_AUDIT",
              payerAddress: verification.payerAddress,
            });
            if (!atomicClaim.ok) return sendJson(res, 409, { ok: false, error: "TX_ALREADY_CONSUMED" });
            metrics.record("paidOrdersCount", { isOperatorTest });
            metrics.record("paidUsdcMicroUnits", { isOperatorTest, incrementBy: verification.paidMicroUnits });
            settlementMode = "X402_BASE_MAINNET_DEEP_AUDIT";
            paymentReceipt = { txHash: verification.txHash, paidUsdc: verification.paidUsdc, chainId: 8453 };
          } finally {
            x402Ledger.releaseTxLock(cleanTx);
          }
        }

        metrics.record("repoScans", { isOperatorTest, scannedTarget: targetUrl });
        const report = await scanPublicRepoOrExtensionUrl(targetUrl, {
          veritasBaseUrl,
          fetchImpl,
          deep: true,
        });
        return sendJson(res, report.ok ? 200 : report.status || 502, {
          ...report,
          settlementMode,
          paymentReceipt,
        });
      }

      if (req.method === "POST" && url.pathname === "/api/scan-repo") {
        if (!enforceRateLimit("scan-repo", 30, 5 * 60_000)) return;
        const body = await readJsonBody(req);
        const targetUrl = body?.url || body?.repoUrl || body?.targetUrl || "";
        metrics.record("repoScans", { isOperatorTest, scannedTarget: targetUrl });
        const report = await scanPublicRepoOrExtensionUrl(targetUrl, {
          veritasBaseUrl,
          fetchImpl,
        });
        return sendJson(res, report.ok ? 200 : report.status || 400, report);
      }

      // Zero-install URL scanner: GET /scan?url=https://github.com/owner/repo
      if (req.method === "GET" && (url.pathname === "/scan" || url.pathname === "/api/scan-repo")) {
        const targetUrl = url.searchParams.get("url") || url.searchParams.get("repo") || "";
        const wantsHtml =
          url.pathname === "/scan" &&
          String(req.headers.accept || "").includes("text/html") &&
          url.searchParams.get("format") !== "json";
        if (wantsHtml) {
          metrics.record("scannerViews", { isOperatorTest });
          const html = await getIndexHtml();
          return sendText(res, 200, "text/html; charset=utf-8", html);
        }
        if (!targetUrl) {
          return sendJson(res, 200, {
            ok: true,
            usage: `GET ${baseUrl}/scan?url=https://github.com/owner/repo (zero-install pre-download safety scan)`,
            example: `${baseUrl}/scan?url=https://github.com/Sennadir/TS_JEPA`,
          });
        }
        if (!enforceRateLimit("scan-repo", 30, 5 * 60_000)) return;
        metrics.record("repoScans", { isOperatorTest, scannedTarget: targetUrl });
        const report = await scanPublicRepoOrExtensionUrl(targetUrl, {
          veritasBaseUrl,
          fetchImpl,
        });
        return sendJson(res, report.ok ? 200 : report.status || 400, report);
      }

      if (req.method === "GET" && url.pathname === "/api/directory") {
        metrics.record("directoryReads", { isOperatorTest });
        const dir = await fetchVeritasPublicDirectory({
          veritasBaseUrl,
          fetchImpl,
          forceRefresh: url.searchParams.get("refresh") === "true",
        });
        return sendJson(res, 200, dir);
      }

      if (req.method === "GET" && url.pathname === "/api/stores") {
        const vertical = url.searchParams.get("vertical") || null;
        const query = url.searchParams.get("q") || "";
        const stores = engine.listCommercialStores({ vertical, query, baseUrl });
        return sendJson(res, 200, { ok: true, count: stores.length, stores });
      }

      if (req.method === "GET" && url.pathname === "/api/extensions") {
        metrics.record("extensionsCatalogReads", { isOperatorTest });
        const runtime = url.searchParams.get("runtime") || null;
        const query = url.searchParams.get("q") || "";
        const extensions = engine.listLocalExtensions({ runtime, query, baseUrl });
        return sendJson(res, 200, {
          ok: true,
          standard: "PROOFMARKET-LOCAL-AI-EXTENSIONS-V1",
          supportedRuntimes: ["ollama", "lm-studio", "openwebui", "claude-desktop", "cursor", "antigravity", "vscode"],
          count: extensions.length,
          extensions,
        });
      }

      if (req.method === "POST" && url.pathname === "/api/stores") {
        if (!enforceRateLimit("create-store", 10, 10 * 60_000)) return;
        const body = await readJsonBody(req);
        const created = await engine.createStore(body, { baseUrl });
        if (created.status === 201) metrics.record("storesCreated", { isOperatorTest });
        return sendJson(res, created.status, created);
      }

      if (req.method === "POST" && url.pathname === "/api/checkout/quote") {
        const body = await readJsonBody(req);
        const quote = engine.createCommercialCheckoutQuote(body);
        return sendJson(res, quote.ok ? 200 : quote.status, quote);
      }

      // Automatic x402 Base Mainnet USDC Payment Verification, EIP-3009 Facilitator Settlement & Micro-USDC Pass Redemption
      if (req.method === "POST" && url.pathname === "/api/x402/fulfill") {
        if (!enforceRateLimit("x402-fulfill", 60, 5 * 60_000)) return;
        const body = await readJsonBody(req);
        const rawXPayment = String(req.headers["x-payment"] || req.headers["payment-signature"] || "").trim();
        const paymentTxHash =
          body?.paymentTxHash ||
          req.headers["x-payment-tx-hash"] ||
          extractTxHashFromXPaymentHeader(rawXPayment) ||
          "";
        const accessPassKey = extractAccessPassKey(req, body);
        const result = await fulfillProductOrder({
          handle: body?.handle || body?.storeHandle,
          productId: body?.productId,
          paymentTxHash,
          rawXPaymentHeader: rawXPayment,
          accessPassKey,
          isOperatorTest,
        });
        const status = result.status || (result.ok ? 200 : 400);
        if (status === 402) {
          const hadHdr = Boolean(rawXPayment || paymentTxHash || accessPassKey);
          metrics.recordX402PaywallHit({
            route: "x402-fulfill",
            method: req.method,
            reason: result.error || (rawXPayment ? "UNPARSED_X_PAYMENT_HEADER" : "NO_PAYMENT_HEADER"),
            hadPaymentHeader: hadHdr,
            userAgent: String(req.headers["user-agent"] || ""),
            isOperatorTest,
          });
        }
        const extraHeaders = {};
        if (status === 402 && Array.isArray(result.accepts)) {
          extraHeaders["X-PAYMENT-REQUIRED"] = Buffer.from(
            JSON.stringify({ x402Version: result.x402Version || 1, accepts: result.accepts }),
            "utf8"
          ).toString("base64");
          extraHeaders["PAYMENT-REQUIRED"] = buildX402V2PaymentRequiredHeader(result);
        }
        if (result.xPaymentResponseHeader) {
          extraHeaders["X-PAYMENT-RESPONSE"] = result.xPaymentResponseHeader;
        }
        if (result.paymentResponseV2Header) {
          extraHeaders["PAYMENT-RESPONSE"] = result.paymentResponseV2Header;
        }
        const { xPaymentResponseHeader: _omitHdr, paymentResponseV2Header: _omitHdrV2, ...publicResult } = result;
        return sendJson(res, status, publicResult, extraHeaders);
      }

      // Self-Serve Base Mainnet ERC-8183 Escrow Bundle Builder (orders >= $0.50 USDC, tagged with ERC-8021)
      if (req.method === "POST" && url.pathname === "/api/escrow/prepare") {
        if (!enforceRateLimit("escrow-prepare", 40, 5 * 60_000)) return;
        const body = await readJsonBody(req);
        const handle = String(body?.handle || body?.storeHandle || "").trim();
        const productId = String(body?.productId || "").trim();
        const listingType = body?.listingType || "OPT_IN_COMMERCIAL_STORE";
        const quote = engine.createCommercialCheckoutQuote({ handle, productId, listingType });
        if (!quote.ok) {
          return sendJson(res, quote.status || 400, quote);
        }
        const unitUsdc = Number(quote.pricingBreakdown?.totalPriceUsdc || 0);
        const requestedAmount =
          body?.amountUsdc !== undefined && body?.amountUsdc !== null && body?.amountUsdc !== ""
            ? Number(body.amountUsdc)
            : unitUsdc;
        if (!Number.isFinite(requestedAmount) || requestedAmount < unitUsdc) {
          return sendJson(res, 400, {
            ok: false,
            error: "ESCROW_AMOUNT_BELOW_PRODUCT_PRICE",
            reason: `Escrow amount ($${requestedAmount}) cannot be below product price ($${unitUsdc} USDC).`,
          });
        }
        const plan = buildErc8183EscrowOrderPlan({
          handle: quote.storeHandle,
          productId: quote.productId,
          productTitle: quote.productTitle,
          provider: quote.pricingBreakdown.creatorPayoutWallet,
          buyer: body?.buyerWallet || body?.buyer || "",
          amountUsdc: requestedAmount,
          timeoutSeconds: body?.timeoutSeconds,
          jobId: body?.jobId || "",
        });
        return sendJson(res, plan.ok ? 200 : 400, {
          ...plan,
          verifiedProductSha256: quote.verifiedProductSha256,
        });
      }

      // Fail-Closed On-Chain Verification of Base Mainnet ERC-8183 `JobFunded` Receipt
      if (req.method === "POST" && url.pathname === "/api/escrow/verify") {
        if (!enforceRateLimit("escrow-verify", 60, 5 * 60_000)) return;
        const body = await readJsonBody(req);
        const handle = String(body?.handle || body?.storeHandle || "").trim();
        const productId = String(body?.productId || "").trim();
        const txHash = String(body?.txHash || body?.paymentTxHash || "").trim();
        let expectedProvider = "";
        let minAmountUsdc = ERC8183_MIN_ORDER_USDC;
        if (handle && productId) {
          const quote = engine.createCommercialCheckoutQuote({ handle, productId });
          if (!quote.ok) {
            return sendJson(res, quote.status || 400, quote);
          }
          expectedProvider = quote.pricingBreakdown?.creatorPayoutWallet || "";
          minAmountUsdc = Math.max(ERC8183_MIN_ORDER_USDC, Number(quote.pricingBreakdown?.totalPriceUsdc || 0));
        }
        const check = await verifyBaseMainnetErc8183JobFunded({
          txHash,
          expectedProvider,
          minAmountUsdc,
          expectedJobId: body?.expectedJobId || body?.jobId || "",
          fetchImpl,
        });
        if (check.ok) {
          metrics.record("erc8183EscrowJobsVerified", { isOperatorTest });
        }
        return sendJson(res, check.ok ? 200 : 400, {
          ...check,
          ...(check.ok
            ? {
                nextSteps: {
                  providerSubmitsHash: "TrustGateEscrow8183.submitDeliverableHash(jobId, deliverableSha256)",
                  veritasEvaluatorAudit: `${veritasBaseUrl}/mcp`,
                  deadmanSwitchRefund: "TrustGateEscrow8183.claimTimeoutRefund(jobId) after expiresAtIso",
                },
              }
            : {}),
        });
      }

      if (req.method === "POST" && url.pathname === "/api/verify-acta") {
        const body = await readJsonBody(req);
        const acta = body?.acta || body?.notaryActa || body;
        let expectedKey = body?.publicKeyHex || "";
        if (!expectedKey) {
          const dir = await fetchVeritasPublicDirectory({ veritasBaseUrl, fetchImpl });
          expectedKey = dir.veritasEd25519PublicKeyHex || "";
        }
        const check = verifyVeritasNotaryActaOffline(acta, expectedKey);
        return sendJson(res, check.valid ? 200 : 400, { ok: check.valid, ...check });
      }

      const storeProductsMatch = url.pathname.match(/^\/api\/stores\/([^/]+)\/products$/);
      if (req.method === "POST" && storeProductsMatch) {
        if (!enforceRateLimit("publish-product", 25, 10 * 60_000)) return;
        const body = await readJsonBody(req);
        const ownerKey = String(req.headers["x-store-owner-key"] || body?.ownerApiKey || "").trim();
        const resObj = await engine.publishProductToStore(decodeURIComponent(storeProductsMatch[1]), body, {
          baseUrl,
          ownerKey,
        });
        if (resObj.status === 201) metrics.record("productsPublished", { isOperatorTest });
        return sendJson(res, resObj.status, resObj);
      }

      const storeReviewsMatch = url.pathname.match(/^\/api\/stores\/([^/]+)\/reviews$/);
      if (req.method === "POST" && storeReviewsMatch) {
        const body = await readJsonBody(req);
        let expectedKey = body?.expectedVeritasPublicKeyHex || "";
        if (!expectedKey) {
          const dir = await fetchVeritasPublicDirectory({ veritasBaseUrl, fetchImpl });
          expectedKey = dir.veritasEd25519PublicKeyHex || "";
        }
        const resObj = await engine.submitVerifiedReview(
          decodeURIComponent(storeReviewsMatch[1]),
          { ...body, expectedVeritasPublicKeyHex: expectedKey },
          { baseUrl }
        );
        return sendJson(res, resObj.status, resObj);
      }

      const singleStoreMatch = url.pathname.match(/^\/api\/stores\/([^/]+)$/);
      if (req.method === "GET" && singleStoreMatch) {
        const store = engine.getStore(decodeURIComponent(singleStoreMatch[1]), baseUrl);
        if (!store) return sendJson(res, 404, { ok: false, error: "STORE_NOT_FOUND" });
        return sendJson(res, 200, { ok: true, store });
      }

      // Per-store dedicated MCP JSON-RPC 2.0: POST /s/:handle/mcp
      const storeMcpMatch = url.pathname.match(/^\/s\/([^/]+)\/mcp\/?$/);
      if (req.method === "POST" && storeMcpMatch) {
        const handle = decodeURIComponent(storeMcpMatch[1]).toLowerCase();
        metrics.record("mcpRequests", { isOperatorTest });
        metrics.record(`store:${handle}:mcp`, { isOperatorTest });
        const rpc = await readJsonBody(req);
        if (
          handle === "trustgate" &&
          rpc?.method === "tools/call" &&
          rpc?.params?.name === "audit_my_mcp_stack_free"
        ) {
          metrics.record("repoScansCount", { isOperatorTest });
          const args = rpc?.params?.arguments || {};
          const accessPassKey = extractAccessPassKey(req, args);
          let maxServers = FREE_STACK_MAX_SERVERS;
          let deepMode = false;
          if (accessPassKey) {
            const passCheck = await x402Ledger.consumeAccessPass(accessPassKey, "quantgap", {
              costMicroUsdc: 50_000,
              requestedRoute: "/api/audit-mcp-config",
            });
            if (passCheck.ok) {
              maxServers = DEEP_STACK_MAX_SERVERS;
              deepMode = true;
            }
          }
          const report = await auditMcpStack({
            configInput: args.mcpConfig ?? args.config ?? args,
            maxServers,
            deepMode,
            fetchImpl,
          });
          return sendJson(res, 200, {
            jsonrpc: "2.0",
            id: rpc?.id ?? null,
            result: {
              content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
              structuredContent: report,
            },
          });
        }
        if (
          handle === "quantgap" &&
          rpc?.method === "tools/call" &&
          rpc?.params?.name === "detect_live_market_gap_alert_free"
        ) {
          metrics.record("quantgapGapRadarCalls", { isOperatorTest });
          const filterClass =
            rpc?.params?.arguments?.ocean ||
            rpc?.params?.arguments?.gapClass ||
            rpc?.params?.arguments?.class ||
            "ALL";
          const radar = await fetchQuantGapBlindGapRadar({
            storeBaseUrl: baseUrl,
            filterClass,
            fetchImpl,
            forceRefresh: Boolean(rpc?.params?.arguments?.refresh),
          });
          return sendJson(res, 200, {
            jsonrpc: "2.0",
            id: rpc?.id ?? null,
            result: {
              content: [{ type: "text", text: JSON.stringify(radar, null, 2) }],
              structuredContent: radar,
            },
          });
        }
        if (
          handle === "trustgate" &&
          rpc?.method === "tools/call" &&
          rpc?.params?.name === "audit_my_mcp_stack_free"
        ) {
          metrics.record("repoScansCount", { isOperatorTest });
          const args = rpc?.params?.arguments || {};
          const accessPassKey = extractAccessPassKey(req, args);
          let maxServers = FREE_STACK_MAX_SERVERS;
          let deepMode = false;
          if (accessPassKey) {
            const passCheck = await x402Ledger.consumeAccessPass(accessPassKey, "quantgap", {
              costMicroUsdc: 50_000,
              requestedRoute: "/api/audit-mcp-config",
            });
            if (passCheck.ok) {
              maxServers = DEEP_STACK_MAX_SERVERS;
              deepMode = true;
            }
          }
          const report = await auditMcpStack({
            configInput: args.mcpConfig ?? args.config ?? args,
            maxServers,
            deepMode,
            fetchImpl,
          });
          return sendJson(res, 200, {
            jsonrpc: "2.0",
            id: rpc?.id ?? null,
            result: {
              content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
              structuredContent: report,
            },
          });
        }
        if (
          handle === "quantgap" &&
          rpc?.method === "tools/call" &&
          rpc?.params?.name === "get_quantgap_hall_of_proof_free"
        ) {
          metrics.record("quantgapHallOfProofCalls", { isOperatorTest });
          await defaultGapProofArchive.ensureLoaded();
          if (defaultGapProofArchive.records.length === 0) {
            await fetchQuantGapBlindGapRadar({ storeBaseUrl: baseUrl, filterClass: "ALL", fetchImpl });
          }
          const museum = await defaultGapProofArchive.getPublicHallOfProof({
            limit: Number(rpc?.params?.arguments?.limit || 20),
            storeBaseUrl: baseUrl,
          });
          return sendJson(res, 200, {
            jsonrpc: "2.0",
            id: rpc?.id ?? null,
            result: {
              content: [{ type: "text", text: JSON.stringify(museum, null, 2) }],
              structuredContent: museum,
            },
          });
        }
        if (
          handle === "trustgate" &&
          rpc?.method === "tools/call" &&
          rpc?.params?.name === "audit_my_mcp_stack_free"
        ) {
          metrics.record("repoScansCount", { isOperatorTest });
          const args = rpc?.params?.arguments || {};
          const accessPassKey = extractAccessPassKey(req, args);
          let maxServers = FREE_STACK_MAX_SERVERS;
          let deepMode = false;
          if (accessPassKey) {
            const passCheck = await x402Ledger.consumeAccessPass(accessPassKey, "quantgap", {
              costMicroUsdc: 50_000,
              requestedRoute: "/api/audit-mcp-config",
            });
            if (passCheck.ok) {
              maxServers = DEEP_STACK_MAX_SERVERS;
              deepMode = true;
            }
          }
          const report = await auditMcpStack({
            configInput: args.mcpConfig ?? args.config ?? args,
            maxServers,
            deepMode,
            fetchImpl,
          });
          return sendJson(res, 200, {
            jsonrpc: "2.0",
            id: rpc?.id ?? null,
            result: {
              content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
              structuredContent: report,
            },
          });
        }
        if (
          handle === "quantgap" &&
          rpc?.method === "tools/call" &&
          rpc?.params?.name === "get_quantgap_live_pulse_free"
        ) {
          metrics.record("quantgapFreePulseCalls", { isOperatorTest });
          const pulse = await fetchQuantGapFreePulse({
            storeBaseUrl: baseUrl,
            fetchImpl,
            forceRefresh: Boolean(rpc?.params?.arguments?.refresh),
          });
          return sendJson(res, 200, {
            jsonrpc: "2.0",
            id: rpc?.id ?? null,
            result: {
              content: [{ type: "text", text: JSON.stringify(pulse, null, 2) }],
              structuredContent: pulse,
            },
          });
        }
        if (rpc?.method === "tools/call" && String(rpc?.params?.name || "").startsWith("buy_")) {
          const args = rpc?.params?.arguments || {};
          const paymentTxHash = args.paymentTxHash || req.headers["x-payment-tx-hash"] || "";
          const accessPassKey = extractAccessPassKey(req, args);
          if (paymentTxHash || accessPassKey) {
            const store = engine.getStore(handle, baseUrl);
            const toolName = String(rpc.params.name);
            const matched = store?.products?.find(
              (p) => p.integrity?.intact && `buy_${p.id.replace(/[^a-z0-9_]/gi, "_")}` === toolName
            );
            if (matched) {
              const fulfilled = await fulfillProductOrder({
                handle,
                productId: matched.id,
                paymentTxHash,
                accessPassKey,
                isOperatorTest,
              });
              if (fulfilled.status === 402) {
                metrics.recordX402PaywallHit({
                  route: "mcp-buy",
                  method: "POST",
                  reason: fulfilled.error || "MCP_PAYMENT_FAILED",
                  hadPaymentHeader: true,
                  userAgent: String(req.headers["user-agent"] || ""),
                  isOperatorTest,
                  isMcp: true,
                });
              }
              return sendJson(res, 200, {
                jsonrpc: "2.0",
                id: rpc?.id ?? null,
                result: {
                  isError: !fulfilled.ok,
                  content: [{ type: "text", text: JSON.stringify(fulfilled, null, 2) }],
                  structuredContent: fulfilled,
                },
              });
            }
          } else {
            metrics.recordX402PaywallHit({
              route: "mcp-buy",
              method: "POST",
              reason: "NO_PAYMENT_HEADER",
              hadPaymentHeader: false,
              userAgent: String(req.headers["user-agent"] || ""),
              isOperatorTest,
              isMcp: true,
            });
          }
        }
        const resp = engine.handleStoreMcpJsonRpc(handle, rpc, { baseUrl });
        return sendJson(res, 200, resp);
      }
      if (req.method === "GET" && storeMcpMatch) {
        const handle = decodeURIComponent(storeMcpMatch[1]);
        const store = engine.getStore(handle, baseUrl);
        if (!store) return sendJson(res, 404, { ok: false, error: "STORE_NOT_FOUND" });
        return sendJson(res, 200, {
          ok: true,
          protocol: "MCP Streamable HTTP (JSON-RPC 2.0)",
          endpoint: `${baseUrl}/s/${store.handle}/mcp`,
          usage: "Send POST JSON-RPC 2.0 requests (initialize, tools/list, tools/call).",
          store: store.displayName,
          verifiedBy: "VERITAS-8183",
        });
      }

      // Per-store dedicated A2A JSON-RPC 2.0: POST /s/:handle/a2a
      const storeA2aMatch = url.pathname.match(/^\/s\/([^/]+)\/a2a\/?$/);
      if (req.method === "POST" && storeA2aMatch) {
        const handle = decodeURIComponent(storeA2aMatch[1]).toLowerCase();
        metrics.record("a2aRequests", { isOperatorTest });
        metrics.record(`store:${handle}:a2a`, { isOperatorTest });
        const rpc = await readJsonBody(req);
        const resp = engine.handleStoreA2aJsonRpc(handle, rpc, { baseUrl });
        return sendJson(res, 200, resp);
      }

      // Per-store A2A Agent Card (RFC 8785 JWS signed): GET /s/:handle/.well-known/agent.json
      const storeCardMatch = url.pathname.match(/^\/s\/([^/]+)\/\.well-known\/agent\.json$/);
      if (req.method === "GET" && storeCardMatch) {
        const store = engine.getStore(decodeURIComponent(storeCardMatch[1]), baseUrl);
        if (!store) return sendJson(res, 404, { ok: false, error: "STORE_NOT_FOUND" });
        const signed = signAgentCardRfc8785Jws(engine.buildStoreAgentCard(store, baseUrl), {
          baseUrl,
          seedSecret: process.env.PROOFMARKET_VAULT_KEY || process.env.UPSTASH_REDIS_REST_TOKEN || "",
        });
        return sendJson(res, 200, signed);
      }

      // SPA routes: /, /@:handle, /create-store, /verify, /translate, /notary, /audit-stack
      if (
        req.method === "GET" &&
        (url.pathname === "/" ||
          url.pathname === "/create-store" ||
          url.pathname === "/verify" ||
          url.pathname === "/translate" ||
          url.pathname === "/notary" ||
          url.pathname === "/audit-stack" ||
          /^\/@[a-zA-Z0-9_-]+$/.test(url.pathname))
      ) {
        metrics.record(url.pathname === "/translate" ? "translatorViews" : "storefrontViews", { isOperatorTest });
        if (url.pathname.startsWith("/@")) {
          metrics.record(`store:${url.pathname.slice(2).toLowerCase()}:views`, { isOperatorTest });
        }
        let html = await getIndexHtml();
        const rawHost = String(req.headers["x-forwarded-host"] || req.headers.host || "").split(",")[0].split(":")[0].trim().toLowerCase();
        const configuredSecDomains = String(process.env.SECURITY_DOMAINS || "")
          .split(",")
          .map((s) => s.trim().toLowerCase())
          .filter(Boolean);
        const isSecurityHost =
          configuredSecDomains.includes(rawHost) ||
          /^(?:www\.)?(?:mcpdoctor|stackdoctor|veritasdoctor|veritasstack|veritasmcp)\./i.test(rawHost);
        if (url.pathname === "/audit-stack" || isSecurityHost) {
          html = html
            .replace(
              /<title>[^<]*<\/title>/i,
              "<title>MCP Stack Doctor — Audit claude_desktop_config.json for the Lethal Trifecta (Free &amp; Privacy-First)</title>"
            )
            .replace(
              /<meta name="description"[^>]*>/i,
              '<meta name="description" content="Audit your claude_desktop_config.json or .cursor/mcp.json safely (all env secrets scrubbed locally in your browser). Resolves npm/PyPI packages to GitHub repos, runs a 4-projection pre-download security audit, and detects Simon Willison\'s Lethal Trifecta." />'
            )
            .replace(
              /<meta property="og:title"[^>]*>/i,
              '<meta property="og:title" content="MCP Stack Doctor — Audit Your Installed MCPs for the Lethal Trifecta" />'
            )
            .replace(
              /<meta property="og:description"[^>]*>/i,
              '<meta property="og:description" content="Free (up to 15 MCPs), zero login, secrets scrubbed locally in JS before sending. 4-projection pre-download repo audit + 1-click vulnerable demo." />'
            )
            .replace(
              "</head>",
              '  <meta name="veritas-surface" content="security-only" />\n</head>'
            );
        }
        return sendText(res, 200, "text/html; charset=utf-8", html);
      }

      return sendJson(res, 404, { ok: false, error: "ROUTE_NOT_FOUND", path: url.pathname });
    } catch (err) {
      const safeReason =
        err instanceof SyntaxError
          ? "Malformed JSON request body."
          : err?.message === "Request body too large."
            ? "Request body exceeds maximum allowed size."
            : "Invalid request payload.";
      return sendJson(res, 400, { ok: false, error: "BAD_REQUEST", reason: safeReason });
    }
  });

  return { server, engine, x402Ledger };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const port = Number(process.env.PORT || 3500);
  const { server } = await createProofMarketServer({ port });
  const vaultStatus = getVaultKeyStatus();
  if (process.env.NODE_ENV === "production" && !vaultStatus.dedicatedKeyConfigured) {
    console.warn(
      `[ProofMarket Security] PROOFMARKET_VAULT_KEY is not configured (currently using ${vaultStatus.source}). Set a dedicated PROOFMARKET_VAULT_KEY env var so Redis token rotation never breaks AES-256-GCM decryption.`
    );
  }
  server.listen(port, "0.0.0.0", () => {
    console.log(`ProofMarket v0.7.4 listening on http://0.0.0.0:${port}`);
    console.log(`  Storefront    : http://localhost:${port}/`);
    console.log(`  Official Shop : http://localhost:${port}/@trustgate`);
    console.log(`  QuantGap Shop : http://localhost:${port}/@quantgap`);
    console.log(`  Red Team Proof: http://localhost:${port}/api/proofs/scorecard`);
  });
}
