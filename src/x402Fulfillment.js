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
import {
  ERC8183_ESCROW_CONTRACT_BASE,
  ERC8183_JOB_FUNDED_TOPIC,
  encodeErc20TransferCalldata,
  getBaseBuilderAttributionMeta,
} from "./baseOnchainBuilders.js";
import { activePersistenceBackend, runUpstashCommand } from "./redisStore.js";
import {
  decryptVaultPayload,
  encryptVaultPayload,
  hashSecretSha256,
  isEncryptedVaultEnvelope,
} from "./securityVault.js";
import {
  MACAROON_PREFIX,
  attenuateAccessPass,
  parseMacaroonToken,
  verifyMacaroonChain,
} from "./macaroonFinops.js";

const REDIS_MACAROON_ROOT_INDEX_KEY = "proofmarket:x402:macaroon_roots:v1";
const REDIS_FINOPS_RECEIPTS_KEY = "proofmarket:x402:finops_receipts:v1";

export { encodeErc20TransferCalldata };

export const BASE_MAINNET_RPC_DEFAULT = "https://mainnet.base.org";
export const BASE_MAINNET_USDC_ADDRESS = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
export const BASE_MAINNET_USDC_CHECKSUM = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const DEFAULT_X402_FACILITATOR_URL = "https://x402.org/facilitator";
export const CDP_MAINNET_X402_FACILITATOR_URL = "https://api.cdp.coinbase.com/platform/v2/x402";
export const ERC20_TRANSFER_TOPIC =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

/**
 * Generates an official Coinbase Developer Platform (CDP) REST Bearer JWT using native node:crypto
 * (zero third-party dependencies). Supports both Ed25519 (base64 64-byte) and EC P-256 PEM (ES256).
 */
export function generateCdpBearerJwt({
  apiKeyId,
  apiKeySecret,
  requestMethod = "POST",
  requestHost = "api.cdp.coinbase.com",
  requestPath = "/platform/v2/x402/verify",
  expiresIn = 120,
  nowSec = Math.floor(Date.now() / 1000),
} = {}) {
  const kid = String(apiKeyId || "").trim();
  const rawSecret = String(apiKeySecret || "").trim().replace(/\\n/g, "\n");
  if (!kid || !rawSecret) {
    throw new Error("CDP_API_KEY_ID and CDP_API_KEY_SECRET are required to sign CDP JWTs.");
  }

  const nonceHex = crypto.randomBytes(16).toString("hex");
  const uri = `${String(requestMethod).toUpperCase()} ${requestHost}${requestPath}`;
  const payloadObj = {
    sub: kid,
    iss: "cdp",
    iat: nowSec,
    nbf: nowSec,
    exp: nowSec + Number(expiresIn || 120),
    uris: [uri],
  };

  let alg = "";
  let keyObj = null;

  if (rawSecret.includes("-----BEGIN")) {
    alg = "ES256";
    keyObj = crypto.createPrivateKey({ key: rawSecret, format: "pem" });
  } else {
    const decoded = Buffer.from(rawSecret, "base64");
    if (decoded.length !== 64) {
      throw new Error("Unsupported CDP_API_KEY_SECRET format (expected 64-byte base64 Ed25519 key or EC PEM).");
    }
    alg = "EdDSA";
    const seed = decoded.subarray(0, 32);
    const pub = decoded.subarray(32, 64);
    keyObj = crypto.createPrivateKey({
      key: {
        kty: "OKP",
        crv: "Ed25519",
        d: seed.toString("base64url"),
        x: pub.toString("base64url"),
      },
      format: "jwk",
    });
  }

  const headerB64 = Buffer.from(JSON.stringify({ alg, kid, typ: "JWT", nonce: nonceHex }), "utf8").toString("base64url");
  const payloadB64 = Buffer.from(JSON.stringify(payloadObj), "utf8").toString("base64url");
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, "utf8");

  const sigBuf =
    alg === "EdDSA"
      ? crypto.sign(null, signingInput, keyObj)
      : crypto.sign("sha256", signingInput, { key: keyObj, dsaEncoding: "ieee-p1363" });

  return `${headerB64}.${payloadB64}.${sigBuf.toString("base64url")}`;
}

export function getActiveX402FacilitatorConfig() {
  const cdpKeyId = String(process.env.CDP_API_KEY_ID || "").trim();
  const cdpKeySecret = String(process.env.CDP_API_KEY_SECRET || "").trim();
  const cdpConfigured = Boolean(cdpKeyId && cdpKeySecret);
  const explicitUrl = String(process.env.X402_FACILITATOR_URL || "").trim();
  const activeUrl = explicitUrl || (cdpConfigured ? CDP_MAINNET_X402_FACILITATOR_URL : DEFAULT_X402_FACILITATOR_URL);
  const mode = cdpConfigured
    ? "COINBASE_CDP_MAINNET_JWT"
    : explicitUrl
      ? "CUSTOM_FACILITATOR"
      : "PUBLIC_X402_ORG_DEFAULT";
  return {
    activeUrl: activeUrl.replace(/\/+$/, ""),
    mode,
    cdpCredentialsConfigured: cdpConfigured,
    eip3009ExactSupported: true,
    directBaseTxHashFallback: true,
  };
}

const REDIS_USED_TX_KEY = "proofmarket:x402:used-txs:v1";
const REDIS_PASSES_KEY = "proofmarket:x402:passes:v1";

const PASS_TIERS = Object.freeze({
  PASS_PACK_5: { multiplier: 3, maxCalls: 5, ttlMs: 24 * 60 * 60 * 1000, label: "5-Gap Starter Key (24h · max 5 unlocks)" },
  PASS_24H: { multiplier: 6, maxCalls: 25, ttlMs: 24 * 60 * 60 * 1000, label: "25-Gap Daily Pro Key (24h · max 25 unlocks)" },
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
      description: "Pay 1x via Base Mainnet USDC to unlock THIS live gap immediately (anti-replay txHash).",
    },
    pack5Gaps: {
      tier: "PASS_PACK_5",
      priceUsdc: round6(unit * PASS_TIERS.PASS_PACK_5.multiplier),
      callsIncluded: PASS_TIERS.PASS_PACK_5.maxCalls,
      validDuration: "24 hours",
      description: "Send 3x in one USDC tx to receive a unique pm_pass_* key for up to 5 real-time gap unlocks over 24h.",
    },
    pass24h: {
      tier: "PASS_24H",
      priceUsdc: round6(unit * PASS_TIERS.PASS_24H.multiplier),
      callsIncluded: PASS_TIERS.PASS_24H.maxCalls,
      validDuration: "24 hours",
      description: "Send 6x in one USDC tx to receive a unique pm_pass_* key for up to 25 real-time gap unlocks over 24h (anti-sharing cap).",
    },
  };
}

/**
 * Standard x402 v1 challenge payload (`accepts[]`) compatible with Coinbase AgentKit,
 * x402-fetch, elizaOS, and autonomous Base Mainnet USDC agent wallets.
 */
export function buildStandardX402Challenge({
  resourceUrl = "https://proofmarket-z9dq.onrender.com/api/x402/fulfill",
  productTitle = "ProofMarket Verified Deliverable",
  productId = "",
  storeHandle = "",
  unitPriceUsdc = 0.05,
  payTo = "",
  httpMethod = "POST",
  bazaarMeta = null,
} = {}) {
  const tiers = buildHybridPricingTiers(unitPriceUsdc);
  const attribution = getBaseBuilderAttributionMeta();
  const toMicro = (usd) => String(Math.max(1, Math.round(Number(usd) * 1e6)));
  const unitMicro = Math.max(1000, Math.round(Number(unitPriceUsdc) * 1e6));
  const safeCalldata = (micro) => {
    try {
      return /^0x[0-9a-fA-F]{40}$/.test(String(payTo || "").trim())
        ? encodeErc20TransferCalldata(payTo, micro, attribution.builderCodes)
        : null;
    } catch {
      return null;
    }
  };
  const cleanMethod = String(httpMethod || "POST").toUpperCase();
  const isQueryMethod = cleanMethod === "GET" || cleanMethod === "HEAD" || cleanMethod === "DELETE";
  const bazaarInfoInput = isQueryMethod
    ? { type: "http", method: cleanMethod }
    : {
        type: "http",
        method: cleanMethod,
        bodyType: "json",
        body: {
          handle: storeHandle || "quantgap",
          productId: productId || "quantgap-physical-macro-snapshot",
        },
      };
  const bazaarInfoOutput = {
    type: "json",
    example: bazaarMeta?.exampleOutput || {
      ok: true,
      deliverableSha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      deliverable: { productId: productId || "quantgap-crypto-funding-micro", priceUsdc: Number(unitPriceUsdc) },
    },
  };
  const bazaarOfficialExtension = {
    info: {
      input: bazaarInfoInput,
      output: bazaarInfoOutput,
    },
    schema: {
      $schema: "https://json-schema.org/draft/2020-12/schema",
      type: "object",
      properties: {
        input: {
          type: "object",
          properties: {
            type: { type: "string", const: "http" },
            method: { type: "string", enum: [cleanMethod] },
            ...(isQueryMethod
              ? {}
              : {
                  bodyType: { type: "string", enum: ["json"] },
                  body: {
                    type: "object",
                    properties: {
                      handle: { type: "string" },
                      productId: { type: "string" },
                    },
                    required: ["handle", "productId"],
                  },
                }),
          },
          required: isQueryMethod ? ["type", "method"] : ["type", "method", "bodyType", "body"],
        },
        output: {
          type: "object",
          properties: {
            type: { type: "string" },
            example: { type: "object" },
          },
          required: ["type"],
        },
      },
      required: ["input"],
    },
  };
  const discoveryExtension = {
    discoverable: true,
    category: bazaarMeta?.category || "financial_data_and_quant",
    tags: bazaarMeta?.tags || ["x402", "base", "usdc", "quant", "deterministic", "sha256"],
    ...bazaarOfficialExtension,
    inputSchema: bazaarMeta?.inputSchema || bazaarInfoInput,
    outputSchema: bazaarMeta?.outputSchema || {
      type: "object",
      properties: {
        ok: { type: "boolean" },
        deliverableSha256: { type: "string" },
        deliverable: { type: "object" },
      },
    },
  };
  const howToPay = {
    oneLine:
      `Pay $${round6(unitPriceUsdc)} USDC (${unitMicro} micro-USDC) gasless via Base Mainnet x402 EIP-3009 (X-PAYMENT header), OR pass a prepaid pm_pass_* key via X-API-Key, x-access-pass-key, or Authorization: Bearer pm_pass_*.`,
    pythonSdk: "pip install quantgap-sdk",
    agentKitPlugin: "npm install @adamgraymon/quantgap-agentkit",
    webCheckout1ClickGasless: "https://proofmarket-z9dq.onrender.com/@quantgap",
    freeSampleUnlocked: "https://proofmarket-z9dq.onrender.com/api/quantgap/sample-unlocked",
  };
  const mkOption = (t) => {
    const micro = toMicro(t.priceUsdc);
    const creditMicro = t.callsIncluded * unitMicro;
    return {
      scheme: "exact",
      network: "base",
      chainId: 8453,
      maxAmountRequired: micro,
      resource: resourceUrl,
      description: `[${t.tier} · ${t.callsIncluded} call(s) · ${t.validDuration}] ${productTitle}`,
      mimeType: "application/json",
      payTo,
      maxTimeoutSeconds: 120,
      asset: BASE_MAINNET_USDC_CHECKSUM,
      outputSchema: {
        input: discoveryExtension.inputSchema,
        output: discoveryExtension.outputSchema,
      },
      extra: {
        name: "USD Coin",
        version: "2",
        tier: t.tier,
        priceUsdc: t.priceUsdc,
        callsIncluded: t.callsIncluded,
        creditBalanceMicroUsdc: creditMicro,
        validDuration: t.validDuration,
        storeHandle,
        productId,
        erc8021DataSuffix: attribution.dataSuffix,
        erc8021BuilderCodes: attribution.builderCodes,
        transferCalldata: safeCalldata(micro),
        bazaar: discoveryExtension,
      },
    };
  };

  return {
    x402Version: 1,
    error: "Payment Required (Base Mainnet USDC via x402)",
    howToPay,
    erc8021Attribution: attribution,
    extensions: {
      bazaar: discoveryExtension,
    },
    accepts: [mkOption(tiers.singleCall), mkOption(tiers.pack5Gaps), mkOption(tiers.pass24h)],
  };
}

/**
 * Builds the official x402 v2 `PAYMENT-REQUIRED` base64 header alongside v1 `X-PAYMENT-REQUIRED`,
 * enabling modern `@x402/fetch` v2, `x402-python` v2, and Coinbase AgentKit v2 bots to pay automatically.
 */
export function buildX402V2PaymentRequiredHeader(challenge) {
  const accepts = Array.isArray(challenge?.accepts) ? challenge.accepts : [];
  const primary = accepts[0] || {};
  const bazaar = challenge?.extensions?.bazaar || primary?.extra?.bazaar;
  const v2Payload = {
    x402Version: 2,
    error: challenge?.error || "Payment Required",
    resource: {
      url: String(primary.resource || "https://proofmarket-z9dq.onrender.com/api/x402/fulfill"),
      description: String(primary.description || "QuantGap deterministic telemetry").slice(0, 280),
      mimeType: String(primary.mimeType || "application/json"),
    },
    accepts: accepts.map((opt) => ({
      scheme: String(opt.scheme || "exact"),
      network: "eip155:8453",
      amount: String(opt.maxAmountRequired || opt.amount || "5000"),
      asset: String(opt.asset || BASE_MAINNET_USDC_CHECKSUM),
      payTo: String(opt.payTo || ""),
      maxTimeoutSeconds: Number(opt.maxTimeoutSeconds || 120),
      extra: {
        name: String(opt.extra?.name || "USD Coin"),
        version: String(opt.extra?.version || "2"),
      },
    })),
    ...(bazaar?.info && bazaar?.schema
      ? { extensions: { bazaar: { info: bazaar.info, schema: bazaar.schema } } }
      : {}),
  };
  return Buffer.from(JSON.stringify(v2Payload), "utf8").toString("base64");
}

/**
 * Parses an x402 v1 or v2 standard EIP-3009 `exact` payment header (`X-PAYMENT` / `PAYMENT-SIGNATURE`),
 * including long ERC-6492 / ERC-1271 Coinbase Smart Wallet signatures up to 4096 hex chars.
 * Returns null if the header is a plain txHash or does not carry an EIP-3009 authorization payload.
 */
export function parseX402Eip3009PaymentHeader(rawHeader) {
  const clean = String(rawHeader || "").trim();
  if (!clean || /^0x[0-9a-fA-F]{64}$/.test(clean)) return null;
  const tryDecode = (str) => {
    try {
      const obj = JSON.parse(str);
      if (!obj || typeof obj !== "object") return null;
      const auth = obj?.payload?.authorization;
      const sig = obj?.payload?.signature;
      if (!auth || typeof auth !== "object" || typeof sig !== "string" || !/^0x[0-9a-fA-F]{128,4096}$/.test(sig)) {
        return null;
      }
      if (!/^0x[0-9a-fA-F]{40}$/.test(String(auth.from || "")) || !/^0x[0-9a-fA-F]{40}$/.test(String(auth.to || ""))) {
        return null;
      }
      if (!/^\d+$/.test(String(auth.value || ""))) return null;
      return {
        x402Version: Number(obj.x402Version || 1),
        scheme: String(obj.scheme || obj.accepted?.scheme || "exact").toLowerCase(),
        network: String(obj.network || obj.accepted?.network || "base").toLowerCase(),
        payload: {
          signature: sig,
          authorization: {
            from: String(auth.from),
            to: String(auth.to),
            value: String(auth.value),
            validAfter: String(auth.validAfter ?? "0"),
            validBefore: String(auth.validBefore ?? "0"),
            nonce: String(auth.nonce || ""),
          },
        },
        rawObject: obj,
      };
    } catch {
      return null;
    }
  };
  const direct = tryDecode(clean);
  if (direct) return direct;
  try {
    return tryDecode(Buffer.from(clean, "base64").toString("utf8"));
  } catch {
    return null;
  }
}

/**
 * Verifies and settles an x402 v1 EIP-3009 `exact` payment via the configured CDP / x402 Facilitator
 * (`/verify` then `/settle`), failing closed on any recipient/amount/network mismatch or settlement error.
 */
export async function verifyAndSettleWithX402Facilitator({
  rawPaymentHeader,
  parsedPayment,
  expectedRecipient,
  unitPriceUsdc,
  paymentRequirements,
  facilitatorUrl = "",
  facilitatorAuthHeader = process.env.X402_FACILITATOR_AUTH_HEADER || "",
  cdpApiKeyId = process.env.CDP_API_KEY_ID || "",
  cdpApiKeySecret = process.env.CDP_API_KEY_SECRET || "",
  fetchImpl = fetch,
  timeoutMs = 15000,
} = {}) {
  const parsed = parsedPayment || parseX402Eip3009PaymentHeader(rawPaymentHeader);
  if (!parsed) {
    return { ok: false, error: "INVALID_X402_EIP3009_PAYLOAD", reason: "Malformed x402 EIP-3009 authorization header." };
  }
  if (parsed.scheme !== "exact") {
    return { ok: false, error: "UNSUPPORTED_X402_SCHEME", reason: "Only x402 scheme 'exact' is supported." };
  }
  if (parsed.network !== "base" && parsed.network !== "eip155:8453") {
    return { ok: false, error: "UNSUPPORTED_X402_NETWORK", reason: "Only Base Mainnet ('base' / 'eip155:8453') is accepted." };
  }

  const recipient = String(expectedRecipient || "").trim().toLowerCase();
  const auth = parsed.payload.authorization;
  if (auth.to.toLowerCase() !== recipient) {
    return {
      ok: false,
      error: "X402_RECIPIENT_MISMATCH",
      reason: "EIP-3009 authorization recipient does not match store payout wallet.",
    };
  }

  const requiredUnits = BigInt(Math.max(1, Math.round(Number(unitPriceUsdc) * 1e6)));
  const authUnits = BigInt(auth.value);
  if (authUnits < requiredUnits) {
    return {
      ok: false,
      error: "INSUFFICIENT_X402_AUTHORIZATION_AMOUNT",
      reason: `Authorized ${Number(authUnits) / 1e6} USDC is below required ${Number(requiredUnits) / 1e6} USDC.`,
    };
  }

  const hasCdpCreds = Boolean(String(cdpApiKeyId || "").trim() && String(cdpApiKeySecret || "").trim());
  const resolvedBase =
    String(facilitatorUrl || process.env.X402_FACILITATOR_URL || "").trim() ||
    (hasCdpCreds ? CDP_MAINNET_X402_FACILITATOR_URL : DEFAULT_X402_FACILITATOR_URL);
  const cleanBase = resolvedBase.replace(/\/+$/, "");

  const buildHeadersForAction = (action) => {
    const baseHeaders = {
      "Content-Type": "application/json",
      "User-Agent": "ProofMarket-x402-Facilitator-Client/1.1",
    };
    if (String(facilitatorAuthHeader || "").trim()) {
      baseHeaders.Authorization = String(facilitatorAuthHeader).trim();
      return baseHeaders;
    }
    if (hasCdpCreds) {
      const targetUrl = new URL(`${cleanBase}/${action}`);
      const jwt = generateCdpBearerJwt({
        apiKeyId: cdpApiKeyId,
        apiKeySecret: cdpApiKeySecret,
        requestMethod: "POST",
        requestHost: targetUrl.host,
        requestPath: targetUrl.pathname,
      });
      baseHeaders.Authorization = `Bearer ${jwt}`;
    }
    return baseHeaders;
  };

  // Build strictly spec-compliant x402 v1 and v2 facilitator request bodies (no extra/non-standard keys)
  const cleanResourceUrl = String(paymentRequirements?.resource || "https://proofmarket-z9dq.onrender.com/api/x402/fulfill");
  const cleanDescription = String(paymentRequirements?.description || "QuantGap deterministic telemetry");
  const cleanMimeType = String(paymentRequirements?.mimeType || "application/json");
  const cleanTimeoutSec = Number(paymentRequirements?.maxTimeoutSeconds || 120);
  const cleanPayTo = String(expectedRecipient || "").trim();
  const amountStr = String(authUnits);
  const usdcExtra = { name: "USD Coin", version: "2" };

  const buildV1Body = () =>
    JSON.stringify({
      x402Version: 1,
      paymentPayload: {
        x402Version: 1,
        scheme: "exact",
        network: "base",
        payload: parsed.payload,
      },
      paymentRequirements: {
        scheme: "exact",
        network: "base",
        maxAmountRequired: amountStr,
        resource: cleanResourceUrl,
        description: cleanDescription,
        mimeType: cleanMimeType,
        payTo: cleanPayTo,
        maxTimeoutSeconds: cleanTimeoutSec,
        asset: BASE_MAINNET_USDC_CHECKSUM,
        extra: usdcExtra,
      },
    });

  const buildV2Body = ({ includeBazaarExt = true } = {}) => {
    const v2Req = {
      scheme: "exact",
      network: "eip155:8453",
      asset: BASE_MAINNET_USDC_CHECKSUM,
      amount: amountStr,
      payTo: cleanPayTo,
      maxTimeoutSeconds: cleanTimeoutSec,
      extra: usdcExtra,
    };
    const rawBazaar = paymentRequirements?.extra?.bazaar;
    const bazaarExt =
      includeBazaarExt && rawBazaar?.info && rawBazaar?.schema
        ? { bazaar: { info: rawBazaar.info, schema: rawBazaar.schema } }
        : null;
    return JSON.stringify({
      x402Version: 2,
      paymentPayload: {
        x402Version: 2,
        accepted: v2Req,
        payload: parsed.payload,
        resource: {
          url: cleanResourceUrl,
          description: cleanDescription.slice(0, 280),
          mimeType: cleanMimeType,
        },
        ...(bazaarExt ? { extensions: bazaarExt } : {}),
      },
      paymentRequirements: v2Req,
    });
  };

  // Prefer v2 envelope (with official Bazaar discovery extension for CDP cataloging),
  // falling back cleanly to v2-without-extensions and v1 if a strict facilitator rejects extensions.
  const preferV2 = parsed.x402Version === 2 || parsed.network === "eip155:8453" || cleanBase.includes("/v2/x402");
  let activeBody = preferV2 ? buildV2Body({ includeBazaarExt: true }) : buildV1Body();

  // Step 1: /verify
  let verifyJson = null;
  try {
    let vResp = await fetchImpl(`${cleanBase}/verify`, {
      method: "POST",
      headers: buildHeadersForAction("verify"),
      body: activeBody,
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (vResp.status === 400) {
      const candidates = preferV2
        ? [buildV2Body({ includeBazaarExt: false }), buildV1Body()]
        : [buildV2Body({ includeBazaarExt: true }), buildV2Body({ includeBazaarExt: false })];
      for (const altBody of candidates) {
        const vRetry = await fetchImpl(`${cleanBase}/verify`, {
          method: "POST",
          headers: buildHeadersForAction("verify"),
          body: altBody,
          signal: AbortSignal.timeout(timeoutMs),
        });
        if (vRetry.ok) {
          vResp = vRetry;
          activeBody = altBody;
          break;
        }
        vResp = vRetry;
      }
      if (!vResp.ok) {
        const errSnippet = await vResp.text().catch(() => "");
        console.warn("[x402-facilitator] /verify HTTP 400 after retries:", errSnippet.slice(0, 240));
      }
    }
    if (!vResp.ok) {
      return { ok: false, error: "FACILITATOR_VERIFY_HTTP_ERROR", reason: `x402 facilitator /verify returned HTTP ${vResp.status}.` };
    }
    verifyJson = await vResp.json();
  } catch {
    return { ok: false, error: "FACILITATOR_VERIFY_UNREACHABLE", reason: "Unable to reach x402 facilitator /verify endpoint." };
  }
  if (!verifyJson?.isValid) {
    return {
      ok: false,
      error: "FACILITATOR_SIGNATURE_INVALID",
      reason: String(verifyJson?.invalidReason || "x402 facilitator rejected EIP-3009 authorization."),
    };
  }

  // Step 2: /settle
  let settleJson = null;
  try {
    const sResp = await fetchImpl(`${cleanBase}/settle`, {
      method: "POST",
      headers: buildHeadersForAction("settle"),
      body: activeBody,
      signal: AbortSignal.timeout(timeoutMs),
    });
    const extFeedback = sResp.headers?.get?.("extension-responses") || "";
    if (extFeedback) {
      console.log("[x402-bazaar] EXTENSION-RESPONSES:", extFeedback.slice(0, 240));
    }
    if (!sResp.ok) {
      const errSnippet = await sResp.text().catch(() => "");
      console.warn("[x402-facilitator] /settle HTTP error:", sResp.status, errSnippet.slice(0, 240));
      return { ok: false, error: "FACILITATOR_SETTLE_HTTP_ERROR", reason: `x402 facilitator /settle returned HTTP ${sResp.status}.` };
    }
    settleJson = await sResp.json();
  } catch {
    return { ok: false, error: "FACILITATOR_SETTLE_UNREACHABLE", reason: "Unable to reach x402 facilitator /settle endpoint." };
  }

  const settledTx = String(settleJson?.txHash || settleJson?.transaction || "").trim().toLowerCase();
  if (!settleJson?.success || !/^0x[0-9a-f]{64}$/.test(settledTx)) {
    return {
      ok: false,
      error: "FACILITATOR_SETTLE_FAILED",
      reason: String(settleJson?.errorReason || settleJson?.error || "x402 facilitator settlement did not return a valid transaction hash."),
    };
  }

  const tier24hUnits = requiredUnits * BigInt(PASS_TIERS.PASS_24H.multiplier);
  const tierPack5Units = requiredUnits * BigInt(PASS_TIERS.PASS_PACK_5.multiplier);
  const grantedTier =
    authUnits >= tier24hUnits
      ? "PASS_24H"
      : authUnits >= tierPack5Units
        ? "PASS_PACK_5"
        : "SINGLE_CALL";

  const paymentResponseObj = {
    success: true,
    transaction: settledTx,
    network: "base",
    payer: auth.from.toLowerCase(),
  };
  const paymentResponseV2Obj = {
    success: true,
    transaction: settledTx,
    network: "eip155:8453",
    payer: auth.from.toLowerCase(),
  };

  return {
    ok: true,
    settledViaFacilitator: true,
    facilitatorUrl: cleanBase,
    txHash: settledTx,
    blockNumber: settleJson?.blockNumber || null,
    payerAddress: auth.from.toLowerCase(),
    recipientAddress: recipient,
    paidUsdc: round6(Number(authUnits) / 1e6),
    paidMicroUnits: Number(authUnits),
    grantedTier,
    xPaymentResponseHeader: Buffer.from(JSON.stringify(paymentResponseObj), "utf8").toString("base64"),
    paymentResponseV2Header: Buffer.from(JSON.stringify(paymentResponseV2Obj), "utf8").toString("base64"),
  };
}

/**
 * Extracts a 0x txHash from either direct x-payment-tx-hash or standard x-payment header
 * (supports raw 0x hash, JSON string, or base64-encoded JSON with txHash/transactionHash).
 */
export function extractTxHashFromXPaymentHeader(rawHeader) {
  const clean = String(rawHeader || "").trim();
  if (!clean) return "";
  if (/^0x[0-9a-fA-F]{64}$/.test(clean)) return clean;
  const tryParse = (str) => {
    try {
      const obj = JSON.parse(str);
      const h = obj?.txHash || obj?.transactionHash || obj?.payload?.txHash || obj?.paymentTxHash || "";
      return /^0x[0-9a-fA-F]{64}$/.test(String(h).trim()) ? String(h).trim() : "";
    } catch {
      return "";
    }
  };
  const direct = tryParse(clean);
  if (direct) return direct;
  try {
    return tryParse(Buffer.from(clean, "base64").toString("utf8"));
  } catch {
    return "";
  }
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
  minBlockNumber = Number(process.env.X402_MIN_BLOCK_NUMBER || 0),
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
  } catch {
    return { ok: false, error: "BASE_RPC_UNREACHABLE", reason: "Unable to reach Base Mainnet RPC endpoint." };
  } finally {
    clearTimeout(timer);
  }

  if (!receipt) {
    return { ok: false, error: "TX_NOT_FOUND_OR_PENDING", reason: "Transaction receipt not found yet on Base Mainnet (wait 2-4s for confirmation)." };
  }
  if (String(receipt.status || "").toLowerCase() !== "0x1") {
    return { ok: false, error: "TX_REVERTED_ONCHAIN", reason: "Transaction did not succeed on Base Mainnet (status != 0x1)." };
  }

  const receiptBlockNum = receipt.blockNumber ? Number.parseInt(String(receipt.blockNumber), 16) : Number.NaN;
  const minBlockFloor = Number(minBlockNumber || 0);
  if (Number.isFinite(minBlockFloor) && minBlockFloor > 0) {
    if (!Number.isFinite(receiptBlockNum) || receiptBlockNum < minBlockFloor) {
      return {
        ok: false,
        error: "TX_BLOCK_TOO_OLD",
        reason: `Transaction block ${Number.isFinite(receiptBlockNum) ? receiptBlockNum : "unknown"} is below minimum accepted Base Mainnet block floor (${minBlockFloor}).`,
        blockNumber: receipt.blockNumber || null,
        minBlockNumber: minBlockFloor,
      };
    }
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
  const tierPack5Units = requiredUnits * BigInt(PASS_TIERS.PASS_PACK_5.multiplier);
  const grantedTier =
    matchedUnits >= tier24hUnits
      ? "PASS_24H"
      : matchedUnits >= tierPack5Units
        ? "PASS_PACK_5"
        : "SINGLE_CALL";

  return {
    ok: true,
    txHash: cleanHash,
    blockNumber: receipt.blockNumber || null,
    blockNumberDecimal: Number.isFinite(receiptBlockNum) ? receiptBlockNum : null,
    payerAddress,
    recipientAddress: recipient,
    paidUsdc,
    paidMicroUnits: Number(matchedUnits),
    grantedTier,
  };
}

/**
 * Verifies a real Base Mainnet TrustGateEscrow8183 `JobFunded` event on-chain (fail-closed).
 * Event signature: JobFunded(bytes32 indexed jobId, address indexed buyer, address indexed provider, uint256 usdcAmount, uint256 feeAmount, uint64 expiresAt)
 */
export async function verifyBaseMainnetErc8183JobFunded({
  txHash,
  expectedProvider = "",
  minAmountUsdc = 0.5,
  expectedJobId = "",
  escrowContract = ERC8183_ESCROW_CONTRACT_BASE,
  rpcUrl = process.env.BASE_MAINNET_RPC_URL || BASE_MAINNET_RPC_DEFAULT,
  minBlockNumber = Number(process.env.X402_MIN_BLOCK_NUMBER || 0),
  fetchImpl = fetch,
  timeoutMs = 10000,
} = {}) {
  const cleanHash = String(txHash || "").trim().toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(cleanHash)) {
    return { ok: false, error: "INVALID_TX_HASH_FORMAT", reason: "txHash must be a 0x-prefixed 64-hex Base Mainnet transaction hash." };
  }
  const cleanContract = String(escrowContract || "").trim().toLowerCase();
  const cleanProvider = String(expectedProvider || "").trim().toLowerCase();
  const cleanJobId = String(expectedJobId || "").trim().toLowerCase();
  const requiredUnits = BigInt(Math.max(500_000, Math.round(Number(minAmountUsdc || 0.5) * 1e6)));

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
  } catch {
    return { ok: false, error: "BASE_RPC_UNREACHABLE", reason: "Unable to reach Base Mainnet RPC endpoint." };
  } finally {
    clearTimeout(timer);
  }

  if (!receipt) {
    return { ok: false, error: "TX_NOT_FOUND_OR_PENDING", reason: "Transaction receipt not found yet on Base Mainnet (wait 2-4s)." };
  }
  if (String(receipt.status || "").toLowerCase() !== "0x1") {
    return { ok: false, error: "TX_REVERTED_ONCHAIN", reason: "ERC-8183 transaction reverted on Base Mainnet." };
  }

  const receiptBlockNum = receipt.blockNumber ? Number.parseInt(String(receipt.blockNumber), 16) : Number.NaN;
  const minBlockFloor = Number(minBlockNumber || 0);
  if (Number.isFinite(minBlockFloor) && minBlockFloor > 0 && (!Number.isFinite(receiptBlockNum) || receiptBlockNum < minBlockFloor)) {
    return {
      ok: false,
      error: "TX_BLOCK_TOO_OLD",
      reason: `Transaction block is below minimum accepted Base Mainnet block floor (${minBlockFloor}).`,
    };
  }

  for (const log of receipt.logs || []) {
    const addr = String(log.address || "").toLowerCase();
    const topics = Array.isArray(log.topics) ? log.topics : [];
    if (addr !== cleanContract) continue;
    if (String(topics[0] || "").toLowerCase() !== ERC8183_JOB_FUNDED_TOPIC) continue;
    if (topics.length < 4) continue;
    const jobId = String(topics[1] || "").toLowerCase();
    const buyer = decodeTopicAddress(topics[2]);
    const provider = decodeTopicAddress(topics[3]);
    if (cleanJobId && jobId !== cleanJobId) continue;
    if (cleanProvider && provider !== cleanProvider) continue;

    const rawData = String(log.data || "").toLowerCase().replace(/^0x/, "");
    if (rawData.length < 192) continue;
    try {
      const usdcAmount = BigInt(`0x${rawData.slice(0, 64)}`);
      const feeAmount = BigInt(`0x${rawData.slice(64, 128)}`);
      const expiresAtSec = Number(BigInt(`0x${rawData.slice(128, 192)}`));
      if (usdcAmount < requiredUnits) {
        return {
          ok: false,
          error: "ERC8183_INSUFFICIENT_ESCROW_AMOUNT",
          reason: `Expected >= ${Number(requiredUnits) / 1e6} USDC locked in TrustGateEscrow8183; observed ${Number(usdcAmount) / 1e6} USDC.`,
        };
      }
      return {
        ok: true,
        standard: "ERC-8183",
        escrowState: "FUNDED_ONCHAIN_AWAITING_DELIVERABLE_AND_VERITAS_VERDICT",
        txHash: cleanHash,
        blockNumber: receipt.blockNumber || null,
        blockNumberDecimal: Number.isFinite(receiptBlockNum) ? receiptBlockNum : null,
        escrowContract: cleanContract,
        jobId,
        buyer,
        provider,
        lockedUsdc: round6(Number(usdcAmount) / 1e6),
        lockedMicroUnits: Number(usdcAmount),
        contractFeeUsdc: round6(Number(feeAmount) / 1e6),
        expiresAtUnix: expiresAtSec,
        expiresAtIso: Number.isFinite(expiresAtSec) ? new Date(expiresAtSec * 1000).toISOString() : null,
      };
    } catch {
      /* ignore malformed event data */
    }
  }

  return {
    ok: false,
    error: "ERC8183_JOB_FUNDED_EVENT_NOT_FOUND",
    reason: `No matching JobFunded event found on ${cleanContract} in transaction ${cleanHash}.`,
  };
}

export class X402FulfillmentLedger {
  constructor({ fetchImpl = fetch, ephemeralMemoryOnly = false } = {}) {
    this.fetchImpl = fetchImpl;
    this.ephemeralMemoryOnly = Boolean(ephemeralMemoryOnly);
    this.usedTxs = new Map();
    this.inFlightTxs = new Set();
    this.passes = new Map();
    this.rootKeyIndex = new Map();
    this.finopsReceipts = [];
  }

  async _indexMacaroonRoot(keyHash) {
    const rootKeyId = String(keyHash || "").slice(0, 16).toLowerCase();
    if (!rootKeyId) return;
    this.rootKeyIndex.set(rootKeyId, keyHash);
    if (!this.ephemeralMemoryOnly && activePersistenceBackend() === "upstash-redis") {
      await runUpstashCommand(["HSET", REDIS_MACAROON_ROOT_INDEX_KEY, rootKeyId, keyHash], {
        fetchImpl: this.fetchImpl,
      });
    }
  }

  async _resolveMacaroonRootHash(rootKeyId) {
    const id = String(rootKeyId || "").trim().toLowerCase();
    if (!id) return null;
    if (this.rootKeyIndex.has(id)) return this.rootKeyIndex.get(id);
    for (const k of this.passes.keys()) {
      if (k.startsWith(id)) {
        this.rootKeyIndex.set(id, k);
        return k;
      }
    }
    if (!this.ephemeralMemoryOnly && activePersistenceBackend() === "upstash-redis") {
      const found = await runUpstashCommand(["HGET", REDIS_MACAROON_ROOT_INDEX_KEY, id], { fetchImpl: this.fetchImpl });
      if (found) {
        this.rootKeyIndex.set(id, found);
        return found;
      }
    }
    return null;
  }

  async recordFinOpsReceipt(entry = {}) {
    const rec = {
      receiptId: entry.receiptId || `rcpt_${crypto.randomBytes(6).toString("hex")}`,
      timestampUtc: entry.timestampUtc || new Date().toISOString(),
      settlementMode: entry.settlementMode || "X402_BASE_USDC",
      storeHandle: String(entry.storeHandle || "quantgap").toLowerCase(),
      productId: entry.productId || "quantgap-signal",
      usdcPaid: Number(entry.usdcPaid || 0),
      payerAddress: entry.payerAddress ? String(entry.payerAddress).toLowerCase() : null,
      txHash: entry.txHash ? String(entry.txHash).toLowerCase() : null,
      passKeyHash: entry.passKeyHash || null,
      macaroonId: entry.macaroonId || null,
      deliverableSha256: entry.deliverableSha256 || null,
    };
    this.finopsReceipts.unshift(rec);
    if (this.finopsReceipts.length > 500) this.finopsReceipts.length = 500;
    if (!this.ephemeralMemoryOnly && activePersistenceBackend() === "upstash-redis") {
      await runUpstashCommand(["LPUSH", REDIS_FINOPS_RECEIPTS_KEY, JSON.stringify(rec)], { fetchImpl: this.fetchImpl });
      await runUpstashCommand(["LTRIM", REDIS_FINOPS_RECEIPTS_KEY, "0", "499"], { fetchImpl: this.fetchImpl });
    }
    return rec;
  }

  async listFinOpsReceipts({ passKey = "", txHash = "", payerAddress = "", limit = 100 } = {}) {
    const cleanPass = String(passKey || "").trim();
    const cleanTx = String(txHash || "").trim().toLowerCase();
    const cleanPayer = String(payerAddress || "").trim().toLowerCase();

    let targetPassHash = null;
    let targetSourceTx = null;
    if (cleanPass.startsWith("pm_pass_")) {
      targetPassHash = hashSecretSha256(cleanPass);
      const rec = await this._loadPassRecord(targetPassHash);
      if (rec?.sourceTxHash) targetSourceTx = String(rec.sourceTxHash).toLowerCase();
    } else if (cleanPass.startsWith(MACAROON_PREFIX)) {
      const parsed = parseMacaroonToken(cleanPass);
      if (parsed.ok) {
        targetPassHash = await this._resolveMacaroonRootHash(parsed.payload.rootKeyId);
        if (targetPassHash) {
          const rec = await this._loadPassRecord(targetPassHash);
          if (rec?.sourceTxHash) targetSourceTx = String(rec.sourceTxHash).toLowerCase();
        }
      }
    }

    let pool = [...this.finopsReceipts];
    if (!this.ephemeralMemoryOnly && activePersistenceBackend() === "upstash-redis") {
      const rawList = await runUpstashCommand(["LRANGE", REDIS_FINOPS_RECEIPTS_KEY, "0", "299"], {
        fetchImpl: this.fetchImpl,
      });
      if (Array.isArray(rawList) && rawList.length > 0) {
        const parsedList = rawList
          .map((item) => {
            try {
              return JSON.parse(item);
            } catch {
              return null;
            }
          })
          .filter(Boolean);
        const seenIds = new Set(pool.map((r) => r.receiptId));
        for (const r of parsedList) {
          if (!seenIds.has(r.receiptId)) pool.push(r);
        }
      }
      if (cleanTx && !pool.some((r) => r.txHash === cleanTx)) {
        const rawTx = await runUpstashCommand(["HGET", REDIS_USED_TX_KEY, cleanTx], { fetchImpl: this.fetchImpl });
        if (rawTx) {
          try {
            const parsedTx = JSON.parse(rawTx);
            pool.push({
              receiptId: `tx_${cleanTx.slice(2, 14)}`,
              timestampUtc: parsedTx.consumedAt || new Date().toISOString(),
              settlementMode: parsedTx.tier || "X402_BASE_USDC",
              storeHandle: parsedTx.storeHandle || "quantgap",
              productId: parsedTx.productId || "quantgap-signal",
              usdcPaid: Number(parsedTx.paidUsdc || parsedTx.amountUsdc || 0),
              payerAddress: parsedTx.payerAddress || parsedTx.from || null,
              txHash: cleanTx,
              deliverableSha256: parsedTx.deliverableSha256 || null,
            });
          } catch {}
        }
      }
    }
    for (const [kTx, meta] of this.usedTxs.entries()) {
      if (!pool.some((r) => r.txHash === kTx)) {
        pool.push({
          receiptId: `tx_${kTx.slice(2, 14)}`,
          timestampUtc: meta.consumedAt || new Date().toISOString(),
          settlementMode: meta.tier || "X402_BASE_USDC",
          storeHandle: meta.storeHandle || "quantgap",
          productId: meta.productId || "quantgap-signal",
          usdcPaid: Number(meta.paidUsdc || meta.amountUsdc || 0),
          payerAddress: meta.payerAddress ? String(meta.payerAddress).toLowerCase() : null,
          txHash: kTx,
          deliverableSha256: meta.deliverableSha256 || null,
        });
      }
    }

    const filtered = pool.filter((r) => {
      if (targetPassHash && (r.passKeyHash === targetPassHash || (targetSourceTx && r.txHash === targetSourceTx))) return true;
      if (cleanTx && r.txHash === cleanTx) return true;
      if (cleanPayer && r.payerAddress && r.payerAddress.toLowerCase() === cleanPayer) return true;
      return false;
    });
    return filtered.slice(0, Math.max(1, Math.min(250, Number(limit) || 100)));
  }

  async mintAttenuatedMacaroon({ parentToken, maxMicroUsdc, allowedRoutes = ["*"], expiresAtMs, delegateLabel = "", nowMs = Date.now() } = {}) {
    const rawParent = String(parentToken || "").trim();
    let parentRecord = null;
    if (rawParent.startsWith("pm_pass_")) {
      parentRecord = await this._loadPassRecord(hashSecretSha256(rawParent));
    } else if (rawParent.startsWith(MACAROON_PREFIX)) {
      const parsed = parseMacaroonToken(rawParent);
      if (parsed.ok) {
        const rootHash = await this._resolveMacaroonRootHash(parsed.payload.rootKeyId);
        if (rootHash) parentRecord = await this._loadPassRecord(rootHash);
      }
    }
    if (!parentRecord) {
      return { ok: false, status: 403, error: "PARENT_PASS_NOT_FOUND", reason: "Parent pm_pass_* or pm_mac_* token not found." };
    }
    const parentExpMs = Date.parse(parentRecord.expiresAt);
    if (parentExpMs <= nowMs) {
      return { ok: false, status: 402, error: "PARENT_PASS_EXPIRED", reason: "Parent pass has expired." };
    }
    const boundedMax = Math.min(Number(maxMicroUsdc || parentRecord.balanceMicroUsdc || 0), Number(parentRecord.balanceMicroUsdc || 0));
    if (!Number.isFinite(boundedMax) || boundedMax <= 0) {
      return { ok: false, status: 402, error: "INSUFFICIENT_PARENT_BALANCE", reason: "Parent pass has 0 micro-USDC remaining." };
    }
    const boundedExp = Math.min(Number(expiresAtMs || parentExpMs), parentExpMs);
    await this._indexMacaroonRoot(parentRecord.keyHash);
    return attenuateAccessPass({
      parentToken: rawParent,
      maxMicroUsdc: boundedMax,
      allowedRoutes,
      expiresAtMs: boundedExp,
      delegateLabel,
      nowMs,
    });
  }

  tryAcquireTxLock(txHash) {
    const clean = String(txHash || "").trim().toLowerCase();
    if (!clean || this.usedTxs.has(clean) || this.inFlightTxs.has(clean)) return false;
    this.inFlightTxs.add(clean);
    return true;
  }

  releaseTxLock(txHash) {
    const clean = String(txHash || "").trim().toLowerCase();
    if (clean) this.inFlightTxs.delete(clean);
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

  async consumeTxAtomically(txHash, meta = {}) {
    const clean = String(txHash || "").trim().toLowerCase();
    if (!clean || this.usedTxs.has(clean)) {
      return { ok: false, alreadyConsumed: true };
    }
    const record = { ...meta, consumedAt: new Date().toISOString() };
    if (!this.ephemeralMemoryOnly && activePersistenceBackend() === "upstash-redis") {
      const inserted = await runUpstashCommand(["HSETNX", REDIS_USED_TX_KEY, clean, JSON.stringify(record)], {
        fetchImpl: this.fetchImpl,
      });
      if (Number(inserted) !== 1) {
        this.usedTxs.set(clean, { persisted: true, alreadyConsumed: true });
        return { ok: false, alreadyConsumed: true };
      }
    }
    this.usedTxs.set(clean, record);
    return { ok: true, alreadyConsumed: false, record };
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

  async issueAccessPass({ storeHandle, tier, txHash, paidUsdc, unitPriceUsdc = null, nowMs = Date.now() }) {
    const spec = PASS_TIERS[tier];
    if (!spec) return null;
    const rawPassKey = `pm_pass_${crypto.randomBytes(24).toString("hex")}`;
    const keyHash = hashSecretSha256(rawPassKey);
    const derivedUnitUsdc = Number(unitPriceUsdc) > 0 ? Number(unitPriceUsdc) : Number(paidUsdc || 0) / spec.multiplier;
    const unitMicroUsdc = Math.max(1000, Math.round(derivedUnitUsdc * 1e6));
    const totalCreditMicroUsdc = spec.maxCalls * unitMicroUsdc;
    const balanceMicroUsdc = Math.max(0, totalCreditMicroUsdc - unitMicroUsdc); // current fulfillment consumes call #1
    const remainingCalls = Math.floor(balanceMicroUsdc / unitMicroUsdc);
    const passRecord = {
      keyHash,
      storeHandle: String(storeHandle).toLowerCase(),
      tier,
      maxCalls: spec.maxCalls,
      remainingCalls,
      issuedUnitMicroUsdc: unitMicroUsdc,
      totalCreditMicroUsdc,
      balanceMicroUsdc,
      issuedAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + spec.ttlMs).toISOString(),
      sourceTxHash: txHash,
      paidUsdc,
    };
    this.passes.set(keyHash, passRecord);
    await this._indexMacaroonRoot(keyHash);
    if (!this.ephemeralMemoryOnly && activePersistenceBackend() === "upstash-redis") {
      const encrypted = encryptVaultPayload(passRecord);
      await runUpstashCommand(["HSET", REDIS_PASSES_KEY, keyHash, JSON.stringify(encrypted)], {
        fetchImpl: this.fetchImpl,
      });
    }
    await this.recordFinOpsReceipt({
      settlementMode: tier,
      storeHandle: passRecord.storeHandle,
      productId: `access-pass-${tier.toLowerCase()}`,
      usdcPaid: Number(paidUsdc || 0),
      txHash,
      passKeyHash: keyHash,
    });
    return {
      accessPassKey: rawPassKey,
      tier,
      storeHandle: passRecord.storeHandle,
      remainingCalls: passRecord.remainingCalls,
      maxCalls: passRecord.maxCalls,
      balanceMicroUsdc: passRecord.balanceMicroUsdc,
      totalCreditMicroUsdc: passRecord.totalCreditMicroUsdc,
      issuedUnitMicroUsdc: passRecord.issuedUnitMicroUsdc,
      expiresAt: passRecord.expiresAt,
      usageHint:
        "Pass this pm_pass_* key via x-access-pass-key header or accessPassKey argument. Credits are denominated in balanceMicroUsdc ($0.005 micro-calls deduct 5,000; $0.05 full snapshots deduct 50,000).",
    };
  }

  /**
   * Mints a time-limited 72-hour Notary Milestone Trial pass (`pm_pass_*`) for verified registrants.
   * Leaves HTTP 402 paywalls 100% active for automated x402 buyers while rewarding Notary signups.
   */
  async issueNotaryTrialPass({
    storeHandle = "quantgap",
    notaryId = "notary_500k",
    creditMicroUsdc = 225_000,
    maxCallsPerDay = 15,
    ttlHours = 72,
    nowMs = Date.now(),
  } = {}) {
    const rawPassKey = `pm_pass_${crypto.randomBytes(24).toString("hex")}`;
    const keyHash = hashSecretSha256(rawPassKey);
    const cleanCredit = Math.max(5000, Math.round(Number(creditMicroUsdc) || 225_000));
    const passRecord = {
      keyHash,
      storeHandle: String(storeHandle).toLowerCase(),
      tier: "NOTARY_500K_TRIAL_72H",
      maxCalls: Math.floor(cleanCredit / 5000),
      remainingCalls: Math.floor(cleanCredit / 5000),
      maxCallsPerDay: Math.max(1, Number(maxCallsPerDay) || 15),
      dailyUsageDateUtc: new Date(nowMs).toISOString().slice(0, 10),
      dailyUsageCount: 0,
      issuedUnitMicroUsdc: 5000,
      totalCreditMicroUsdc: cleanCredit,
      balanceMicroUsdc: cleanCredit,
      issuedAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + ttlHours * 3600 * 1000).toISOString(),
      sourceTxHash: `notary:${notaryId}`,
      paidUsdc: 0,
    };
    this.passes.set(keyHash, passRecord);
    await this._indexMacaroonRoot(keyHash);
    if (!this.ephemeralMemoryOnly && activePersistenceBackend() === "upstash-redis") {
      const encrypted = encryptVaultPayload(passRecord);
      await runUpstashCommand(["HSET", REDIS_PASSES_KEY, keyHash, JSON.stringify(encrypted)], {
        fetchImpl: this.fetchImpl,
      });
    }
    return {
      accessPassKey: rawPassKey,
      tier: passRecord.tier,
      storeHandle: passRecord.storeHandle,
      balanceMicroUsdc: passRecord.balanceMicroUsdc,
      creditUsdEquivalent: Number((cleanCredit / 1e6).toFixed(3)),
      maxCallsPerDay: passRecord.maxCallsPerDay,
      maxTotalCalls72h: passRecord.maxCalls,
      expiresAt: passRecord.expiresAt,
      headerName: "X-API-Key",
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

  async consumeAccessPass(rawPassKey, storeHandle, { costMicroUsdc = null, requestedRoute = "*", nowMs = Date.now() } = {}) {
    const clean = String(rawPassKey || "").trim();
    const isMacaroon = clean.startsWith(MACAROON_PREFIX);
    if (!clean.startsWith("pm_pass_") && !isMacaroon) {
      return {
        ok: false,
        status: 401,
        error: "INVALID_ACCESS_PASS_FORMAT",
        reason: "Access pass must start with pm_pass_ or pm_mac_.",
      };
    }

    let keyHash = "";
    let parsedMacaroon = null;
    if (isMacaroon) {
      parsedMacaroon = parseMacaroonToken(clean);
      if (!parsedMacaroon.ok) {
        return { ok: false, status: 401, error: parsedMacaroon.error, reason: "Malformed pm_mac_* macaroon token." };
      }
      keyHash = await this._resolveMacaroonRootHash(parsedMacaroon.payload.rootKeyId);
      if (!keyHash) {
        return { ok: false, status: 403, error: "MACAROON_ROOT_NOT_FOUND", reason: "Parent pass for this macaroon was not found." };
      }
    } else {
      keyHash = hashSecretSha256(clean);
    }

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

    // Enforce per-day cap when configured (e.g. 500K Milestone Notary Trial: max 15 calls/day)
    if (Number(rec.maxCallsPerDay) > 0) {
      const todayUtc = new Date(nowMs).toISOString().slice(0, 10);
      if (rec.dailyUsageDateUtc !== todayUtc) {
        rec.dailyUsageDateUtc = todayUtc;
        rec.dailyUsageCount = 0;
      }
      if (Number(rec.dailyUsageCount || 0) >= Number(rec.maxCallsPerDay)) {
        return {
          ok: false,
          status: 429,
          error: "ACCESS_PASS_DAILY_LIMIT_REACHED",
          reason: `Daily trial quota reached (${rec.maxCallsPerDay} calls/day UTC). Quota resets tomorrow UTC, or pay via x402 USDC for unlimited access.`,
          maxCallsPerDay: Number(rec.maxCallsPerDay),
          dailyUsageDateUtc: todayUtc,
        };
      }
    }

    // Backfill balanceMicroUsdc transparently for legacy passes issued prior to micro-USDC ledger upgrade
    const fallbackMult = PASS_TIERS[rec.tier]?.multiplier || 3;
    const unitMicro = Number(rec.issuedUnitMicroUsdc) > 0
      ? Number(rec.issuedUnitMicroUsdc)
      : Math.max(1000, Math.round((Number(rec.paidUsdc || 0.15) / fallbackMult) * 1e6));
    if (!Number.isFinite(Number(rec.balanceMicroUsdc))) {
      rec.issuedUnitMicroUsdc = unitMicro;
      rec.totalCreditMicroUsdc = Math.max(1, Number(rec.maxCalls || 5)) * unitMicro;
      rec.balanceMicroUsdc = Math.max(0, Number(rec.remainingCalls || 0)) * unitMicro;
    }

    const chargeMicro = Number(costMicroUsdc) > 0 ? Math.round(Number(costMicroUsdc)) : unitMicro;

    // Verify full cryptographic Macaroon chain & strict monotonic multi-hop spend cap before deducting!
    let macCheck = null;
    if (isMacaroon) {
      const alreadySpent = Number(rec.macaroonSpend?.[parsedMacaroon.macaroonId] || 0);
      macCheck = verifyMacaroonChain({
        token: clean,
        parentPassKeyHash: rec.keyHash,
        requestedRoute,
        costMicroUsdc: chargeMicro,
        alreadySpentMicroUsdc: alreadySpent,
        nowMs,
      });
      if (!macCheck.ok) {
        return macCheck;
      }
    }

    if (rec.balanceMicroUsdc <= 0) {
      return { ok: false, status: 402, error: "ACCESS_PASS_DEPLETED", reason: "Access pass credit balance reached 0 micro-USDC. Send a new USDC payment to renew." };
    }
    if (rec.balanceMicroUsdc < chargeMicro) {
      return {
        ok: false,
        status: 402,
        error: "INSUFFICIENT_PASS_BALANCE",
        reason: `Pass balance (${rec.balanceMicroUsdc} micro-USDC) is below this endpoint's price (${chargeMicro} micro-USDC).`,
        remainingMicroUsdc: rec.balanceMicroUsdc,
        requiredMicroUsdc: chargeMicro,
      };
    }

    rec.balanceMicroUsdc -= chargeMicro;
    rec.remainingCalls = Math.floor(rec.balanceMicroUsdc / unitMicro);
    if (isMacaroon && macCheck) {
      rec.macaroonSpend = rec.macaroonSpend && typeof rec.macaroonSpend === "object" ? rec.macaroonSpend : {};
      rec.macaroonSpend[macCheck.macaroonId] = Number(rec.macaroonSpend[macCheck.macaroonId] || 0) + chargeMicro;
    }
    if (Number(rec.maxCallsPerDay) > 0) {
      const todayUtc = new Date(nowMs).toISOString().slice(0, 10);
      rec.dailyUsageDateUtc = todayUtc;
      rec.dailyUsageCount = Number(rec.dailyUsageCount || 0) + 1;
    }
    rec.lastUsedAt = new Date(nowMs).toISOString();
    this.passes.set(keyHash, rec);
    if (!this.ephemeralMemoryOnly && activePersistenceBackend() === "upstash-redis") {
      const encrypted = encryptVaultPayload(rec);
      await runUpstashCommand(["HSET", REDIS_PASSES_KEY, keyHash, JSON.stringify(encrypted)], {
        fetchImpl: this.fetchImpl,
      });
    }
    await this.recordFinOpsReceipt({
      settlementMode: isMacaroon ? `MACAROON_HOP_${macCheck.hop}` : rec.tier,
      storeHandle: rec.storeHandle,
      productId: requestedRoute && requestedRoute !== "*" ? requestedRoute : "prepaid-pass-call",
      usdcPaid: Number((chargeMicro / 1e6).toFixed(6)),
      txHash: rec.sourceTxHash || null,
      passKeyHash: keyHash,
      macaroonId: macCheck?.macaroonId || null,
    });
    return {
      ok: true,
      tier: rec.tier,
      chargedMicroUsdc: chargeMicro,
      remainingMicroUsdc: rec.balanceMicroUsdc,
      totalCreditMicroUsdc: rec.totalCreditMicroUsdc || rec.maxCalls * unitMicro,
      remainingCalls: rec.remainingCalls,
      maxCalls: rec.maxCalls,
      expiresAt: rec.expiresAt,
      ...(macCheck
        ? {
            macaroonDelegation: {
              hop: macCheck.hop,
              macaroonId: macCheck.macaroonId,
              remainingHopMicroUsdc: macCheck.remainingHopMicroUsdc,
              allowedRoutes: macCheck.effectiveAllowedRoutes,
            },
          }
        : {}),
    };
  }
}

export const TRACKED_PERP_ASSETS = Object.freeze(["BTC", "ETH", "SOL", "XRP", "DOGE", "AVAX", "LINK", "ADA"]);

// 30-second micro-cache for real-time US-accessible multi-venue crypto perp funding & mark prices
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
    trackedAssets: [...TRACKED_PERP_ASSETS],
    venuesQueried: ["hyperliquid", "dydx_v4", "kraken_futures"],
    hyperliquidPerp: {},
    dydxPerp: {},
    krakenFuturesPerp: {},
  };

  await Promise.all([
    (async () => {
      try {
        const resp = await fetchImpl("https://api.hyperliquid.xyz/info", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ type: "metaAndAssetCtxs" }),
          signal: AbortSignal.timeout(4500),
        });
        if (!resp.ok) return;
        const hl = await resp.json();
        const universe = hl?.[0]?.universe || [];
        const ctxs = hl?.[1] || [];
        for (const coin of TRACKED_PERP_ASSETS) {
          const idx = universe.findIndex((u) => u.name === coin);
          if (idx >= 0 && ctxs[idx]) {
            const px = Number(ctxs[idx].markPx);
            const fr1h = Number(ctxs[idx].funding);
            const oiCoins = Number(ctxs[idx].openInterest || 0);
            const dayVol = Number(ctxs[idx].dayNtlVlm || 0);
            const prem = Number(ctxs[idx].premium || 0);
            if (Number.isFinite(px) && px > 0 && Number.isFinite(fr1h)) {
              const oiUsd = Number.isFinite(oiCoins) ? Math.round(oiCoins * px) : 0;
              const volUsd = Number.isFinite(dayVol) ? Math.round(dayVol) : 0;
              overlay.hyperliquidPerp[coin] = {
                markPrice: Number(px.toFixed(px >= 100 ? 2 : 5)),
                funding1hPct: Number((fr1h * 100).toFixed(5)),
                annualizedAprPct: Number((fr1h * 24 * 365 * 100).toFixed(2)),
                openInterestUsd: oiUsd,
                dayVolumeUsd: volUsd,
                oiToVolumeRatio: volUsd > 0 ? Number((oiUsd / volUsd).toFixed(2)) : 0,
                oraclePremiumBps: Number.isFinite(prem) ? Number((prem * 10000).toFixed(2)) : 0,
              };
            }
          }
        }
      } catch {
        /* non-fatal */
      }
    })(),
    (async () => {
      try {
        const resp = await fetchImpl("https://indexer.dydx.trade/v4/perpetualMarkets", {
          signal: AbortSignal.timeout(4500),
        });
        if (!resp.ok) return;
        const dy = await resp.json();
        const markets = dy?.markets || {};
        for (const coin of TRACKED_PERP_ASSETS) {
          const m = markets[`${coin}-USD`];
          if (!m) continue;
          const px = Number(m.oraclePrice);
          const fr1h = Number(m.nextFundingRate);
          if (Number.isFinite(px) && px > 0 && Number.isFinite(fr1h)) {
            overlay.dydxPerp[coin] = {
              markPrice: Number(px.toFixed(px >= 100 ? 2 : 5)),
              funding1hPct: Number((fr1h * 100).toFixed(5)),
              annualizedAprPct: Number((fr1h * 24 * 365 * 100).toFixed(2)),
            };
          }
        }
      } catch {
        /* non-fatal */
      }
    })(),
    (async () => {
      try {
        const resp = await fetchImpl("https://futures.kraken.com/derivatives/api/v3/tickers", {
          signal: AbortSignal.timeout(4500),
        });
        if (!resp.ok) return;
        const kr = await resp.json();
        const tickers = Array.isArray(kr?.tickers) ? kr.tickers : [];
        const bySym = Object.fromEntries(tickers.filter((t) => t.tag === "perpetual").map((t) => [t.symbol, t]));
        for (const coin of TRACKED_PERP_ASSETS) {
          const sym = coin === "BTC" ? "PF_XBTUSD" : `PF_${coin}USD`;
          const t = bySym[sym];
          if (!t) continue;
          const px = Number(t.markPrice);
          const frAbs1h = Number(t.fundingRate);
          if (Number.isFinite(px) && px > 0 && Number.isFinite(frAbs1h)) {
            const frRel1h = frAbs1h / px;
            overlay.krakenFuturesPerp[coin] = {
              symbol: sym,
              markPrice: Number(px.toFixed(px >= 100 ? 2 : 5)),
              funding1hPct: Number((frRel1h * 100).toFixed(5)),
              annualizedAprPct: Number((frRel1h * 24 * 365 * 100).toFixed(2)),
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
 * Computes cross-venue perp funding & mark-price arbitrage gaps across Hyperliquid, dYdX v4 & Kraken Futures.
 */
export function computeMultiVenueCryptoGaps(realtimeOverlay) {
  if (!realtimeOverlay) return [];
  const venueMaps = [
    ["HYPERLIQUID", realtimeOverlay.hyperliquidPerp || {}],
    ["DYDX_V4", realtimeOverlay.dydxPerp || {}],
    ["KRAKEN_FUTURES", realtimeOverlay.krakenFuturesPerp || {}],
  ];

  const gaps = [];
  for (const coin of TRACKED_PERP_ASSETS) {
    const quotes = [];
    for (const [venue, map] of venueMaps) {
      const q = map[coin];
      if (q && Number.isFinite(Number(q.markPrice)) && Number(q.markPrice) > 0) {
        quotes.push({ venue, markPrice: Number(q.markPrice), annualizedAprPct: Number(q.annualizedAprPct || 0) });
      }
    }
    if (quotes.length < 2) continue;

    // Best funding carry pair (short highest APR venue, long lowest APR venue)
    const byApr = [...quotes].sort((a, b) => b.annualizedAprPct - a.annualizedAprPct);
    const highApr = byApr[0];
    const lowApr = byApr[byApr.length - 1];
    const fundingAprDivergencePct = Number((highApr.annualizedAprPct - lowApr.annualizedAprPct).toFixed(2));

    // Widest mark-price spread across venues
    const byPx = [...quotes].sort((a, b) => b.markPrice - a.markPrice);
    const highPx = byPx[0];
    const lowPx = byPx[byPx.length - 1];
    const avgPx = (highPx.markPrice + lowPx.markPrice) / 2;
    const markSpreadBps = avgPx > 0 ? Number((((highPx.markPrice - lowPx.markPrice) / avgPx) * 10000).toFixed(2)) : 0;

    gaps.push({
      asset: coin,
      venuesCount: quotes.length,
      fundingAprDivergencePct,
      shortFundingVenue: highApr.venue,
      shortFundingAprPct: highApr.annualizedAprPct,
      longFundingVenue: lowApr.venue,
      longFundingAprPct: lowApr.annualizedAprPct,
      fundingCarryDirection: `SHORT_${coin}_${highApr.venue} / LONG_${coin}_${lowApr.venue}`,
      markSpreadBps,
      highestMarkVenue: highPx.venue,
      highestMarkPrice: highPx.markPrice,
      lowestMarkVenue: lowPx.venue,
      lowestMarkPrice: lowPx.markPrice,
      compositeScore: Number((fundingAprDivergencePct + markSpreadBps * 1.25).toFixed(2)),
    });
  }

  gaps.sort((a, b) => b.compositeScore - a.compositeScore);
  return gaps;
}

/**
 * Computes strictly 100% Permissionless / No-KYC On-Chain Perp Gaps (Hyperliquid vs. dYdX v4 only).
 * Designed specifically for autonomous AI agents with self-custodial wallets that cannot open CEX KYC accounts.
 */
export function computePermissionlessOnChainPerpGaps(realtimeOverlay) {
  if (!realtimeOverlay) return [];
  const hlMap = realtimeOverlay.hyperliquidPerp || {};
  const dydxMap = realtimeOverlay.dydxPerp || {};
  const gaps = [];

  for (const coin of TRACKED_PERP_ASSETS) {
    const hl = hlMap[coin];
    const dy = dydxMap[coin];
    if (!hl || !dy) continue;
    const hlPx = Number(hl.markPrice);
    const dyPx = Number(dy.markPrice);
    if (!Number.isFinite(hlPx) || hlPx <= 0 || !Number.isFinite(dyPx) || dyPx <= 0) continue;

    const hlApr = Number(hl.annualizedAprPct || 0);
    const dyApr = Number(dy.annualizedAprPct || 0);
    const aprDiff = Number(Math.abs(hlApr - dyApr).toFixed(2));
    const avgPx = (hlPx + dyPx) / 2;
    const markSpreadBps = avgPx > 0 ? Number(((Math.abs(hlPx - dyPx) / avgPx) * 10000).toFixed(2)) : 0;
    const shortVenue = hlApr >= dyApr ? "HYPERLIQUID" : "DYDX_V4";
    const longVenue = shortVenue === "HYPERLIQUID" ? "DYDX_V4" : "HYPERLIQUID";

    gaps.push({
      asset: coin,
      executionMode: "100_PCT_PERMISSIONLESS_ONCHAIN_NO_KYC",
      venues: ["HYPERLIQUID", "DYDX_V4"],
      fundingAprDivergencePct: aprDiff,
      shortFundingVenue: shortVenue,
      shortFundingAprPct: shortVenue === "HYPERLIQUID" ? hlApr : dyApr,
      longFundingVenue: longVenue,
      longFundingAprPct: longVenue === "HYPERLIQUID" ? hlApr : dyApr,
      agentExecutableOnChainRoute: `SHORT_${coin}_${shortVenue} / LONG_${coin}_${longVenue}`,
      markSpreadBps,
      hyperliquidMarkPrice: hlPx,
      dydxMarkPrice: dyPx,
      compositeScore: Number((aprDiff + markSpreadBps * 1.25).toFixed(2)),
    });
  }

  gaps.sort((a, b) => b.compositeScore - a.compositeScore);
  return gaps;
}

/**
 * Computes Hyperliquid Smart Flow / Open-Interest Congestion & Oracle Premium Skew across tracked assets.
 * Zero extra API calls (derived directly from metaAndAssetCtxs).
 */
export function computeHyperliquidSmartFlowOi(realtimeOverlay) {
  const hlMap = realtimeOverlay?.hyperliquidPerp || {};
  const list = [];
  for (const coin of TRACKED_PERP_ASSETS) {
    const q = hlMap[coin];
    if (!q || !Number.isFinite(Number(q.openInterestUsd))) continue;
    const premBps = Number(q.oraclePremiumBps || 0);
    const oiToVol = Number(q.oiToVolumeRatio || 0);
    list.push({
      asset: coin,
      openInterestUsdM: Number((Number(q.openInterestUsd) / 1e6).toFixed(2)),
      dayVolumeUsdM: Number((Number(q.dayVolumeUsd || 0) / 1e6).toFixed(2)),
      oiToVolumeRatio: oiToVol,
      oraclePremiumBps: premBps,
      annualizedAprPct: Number(q.annualizedAprPct || 0),
      flowRegime:
        premBps >= 2 ? "AGGRESSIVE_LONG_PREMIUM" : premBps <= -2 ? "AGGRESSIVE_SHORT_DISCOUNT" : oiToVol >= 1.2 ? "HIGH_OI_CONGESTION" : "BALANCED",
      congestionScore: Number((Math.abs(premBps) * 2 + oiToVol * 3).toFixed(2)),
    });
  }
  list.sort((a, b) => b.congestionScore - a.congestionScore);
  return list;
}

/**
 * Fetches the full unlocked deliverable for a paid product (with real-time overlay for QuantGap).
 */
export async function buildUnlockedProductDeliverable(product, { fetchImpl = fetch } = {}) {
  const OCEAN_PRODUCT_MAP = {
    "quantgap-ocean-crypto": "OCEAN_CRYPTO",
    "quantgap-ocean-energy": "OCEAN_ENERGY",
    "quantgap-ocean-insiders": "OCEAN_INSIDERS",
    "quantgap-ocean-macro": "OCEAN_MACRO",
    "quantgap-physical-macro-snapshot": "ALL",
  };
  const oceanScope = OCEAN_PRODUCT_MAP[product.id] || null;

  let upstreamPayload = null;
  if (oceanScope) {
    // Load unredacted paid snapshot from encrypted private Redis vault (never exposed in public GitHub)
    const { loadQuantGapCanonicalSnapshot } = await import("./quantgapPulse.js");
    const loaded = await loadQuantGapCanonicalSnapshot({
      snapshotUrl: product.endpointUrl || undefined,
      fetchImpl,
    });
    upstreamPayload = loaded.doc || null;
  } else if (product.endpointUrl && /^https:\/\//i.test(product.endpointUrl) && /\.json(\?.*)?$/i.test(product.endpointUrl)) {
    try {
      const resp = await fetchImpl(product.endpointUrl, {
        headers: { "User-Agent": "ProofMarket-x402-Fulfillment/0.7" },
        signal: AbortSignal.timeout(8000),
      });
      if (resp.ok) upstreamPayload = await resp.json();
    } catch {
      /* non-fatal */
    }
  }

  let realtimeOverlay = null;
  let unlockedOceans = null;
  if (oceanScope) {
    const { fetchAllFourClassesLive } = await import("./multiClassGapRadar.js");
    const allFour = await fetchAllFourClassesLive({ quantgapDoc: upstreamPayload, fetchImpl });
    if (oceanScope === "ALL") {
      realtimeOverlay = allFour.classAOverlay;
      unlockedOceans = allFour.unlockedOceans;
    } else {
      if (oceanScope === "OCEAN_CRYPTO") realtimeOverlay = allFour.classAOverlay;
      unlockedOceans = {
        unlockedAtUtc: allFour.unlockedOceans.unlockedAtUtc,
        oceanScope,
        [oceanScope]: allFour.unlockedOceans[oceanScope],
      };
    }
  }

  const cryptoGaps = realtimeOverlay ? computeMultiVenueCryptoGaps(realtimeOverlay) : [];
  const unlockedLiveGaps = realtimeOverlay
    ? {
        unlockedAtUtc: realtimeOverlay.realtimeFetchedAtUtc,
        venuesScanned: realtimeOverlay.venuesQueried,
        assetsScannedCount: TRACKED_PERP_ASSETS.length,
        topCryptoPerpGaps: cryptoGaps,
        note: "Exact live asset identities, venue prices & carry directions unlocked exclusively after verified USDC payment or active unique pm_pass_* key.",
      }
    : null;

  const deliverable = {
    productId: product.id,
    title: product.title,
    deliveryType: product.deliveryType,
    unlockedAtUtc: new Date().toISOString(),
    endpointUrl: product.endpointUrl || null,
    skillMarkdown: product.skillMarkdown || null,
    ...(oceanScope === "ALL" || !oceanScope ? { fullDataPayload: upstreamPayload } : {}),
    ...(realtimeOverlay ? { liveRealtimeOverlay: realtimeOverlay } : {}),
    ...(unlockedLiveGaps ? { unlockedLiveGaps } : {}),
    ...(unlockedOceans ? { unlockedOceans } : {}),
  };

  const deliverableSha256 = crypto
    .createHash("sha256")
    .update(JSON.stringify(deliverable), "utf8")
    .digest("hex");

  return { deliverable, deliverableSha256 };
}
