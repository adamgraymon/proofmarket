/**
 * Base Mainnet On-Chain Calldata Builders:
 *  1. ERC-8021 Base Builder Codes (Canonical Schema ID 0 suffix encoder & reverse decoder)
 *  2. ERC-20 Base Mainnet USDC pure ABI encoders (transfer / approve)
 *  3. ERC-8183 TrustGateEscrow8183 pure ABI encoders (openAndFundJob / claimTimeoutRefund)
 *
 * Zero third-party npm dependencies (Node 20+ built-in crypto only).
 */

import crypto from "node:crypto";

export const BASE_MAINNET_CHAIN_ID = 8453;
export const BASE_MAINNET_USDC_CHECKSUM = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const BASE_MAINNET_USDC_LOWER = BASE_MAINNET_USDC_CHECKSUM.toLowerCase();

export const ERC8183_ESCROW_CONTRACT_BASE = "0xd4f77bf843b3c359b233aca46d7ff6604cbd0a5e";
export const ERC8183_MIN_ORDER_USDC = 0.5;
export const ERC8183_MAX_ORDER_USDC = 500;
export const ERC8183_MIN_TIMEOUT_SECONDS = 60;
export const ERC8183_DEFAULT_TIMEOUT_SECONDS = 3600;

export const ERC8183_SELECTORS = Object.freeze({
  erc20Transfer: "0xa9059cbb",
  erc20Approve: "0x095ea7b3",
  openAndFundJob: "0xc886b163",
  claimTimeoutRefund: "0x574531c7",
});

// Keccak-256("JobFunded(bytes32,address,address,uint256,uint256,uint64)")
export const ERC8183_JOB_FUNDED_TOPIC =
  "0xb4139c8fb8b80fb96893b89d51fb4b5e3481ee147369fb4b1080b9e3929a3d26";

// ERC-8021 Canonical Registry Format (Schema ID 0):
// [asciiCodes] || codesLength (1 byte) || schemaId (0x00, 1 byte) || ercMarker (16 bytes)
export const ERC8021_MARKER_HEX = "80218021802180218021802180218021";
export const ERC8021_SCHEMA_ID_CANONICAL_HEX = "00";

const BUILDER_CODE_REGEX = /^[a-zA-Z0-9_-]{2,64}$/;

/**
 * Parses and validates an array (or comma-separated string) of ERC-8021 Base Builder Codes.
 */
export function normalizeBuilderCodes(input) {
  const rawList = Array.isArray(input)
    ? input
    : typeof input === "string"
      ? input.split(",")
      : [];
  const unique = [];
  const seen = new Set();
  for (const item of rawList) {
    const clean = String(item || "").trim();
    if (!clean || !BUILDER_CODE_REGEX.test(clean)) continue;
    if (seen.has(clean)) continue;
    seen.add(clean);
    unique.push(clean);
  }
  return unique;
}

/**
 * Reads configured Base Builder Codes from environment (`BASE_BUILDER_CODE` / `BASE_BUILDER_CODES`).
 * Returns [] if unset so unregistered placeholder codes are never injected into live calldata.
 */
export function getConfiguredBaseBuilderCodes(env = process.env) {
  const raw = [env?.BASE_BUILDER_CODE || "", env?.BASE_BUILDER_CODES || ""]
    .filter(Boolean)
    .join(",");
  return normalizeBuilderCodes(raw);
}

/**
 * Encodes an ERC-8021 Schema ID 0 (canonical registry) data suffix (`0x...`).
 * Example: ["baseapp"] -> "0x62617365617070070080218021802180218021802180218021"
 */
export function encodeErc8021DataSuffix(codesInput) {
  const codes = normalizeBuilderCodes(codesInput);
  if (codes.length === 0) return "";
  const joined = codes.join(",");
  const asciiBytes = Buffer.from(joined, "ascii");
  if (asciiBytes.length === 0 || asciiBytes.length > 255) {
    throw new Error("ERC8021_CODES_LENGTH_OUT_OF_RANGE");
  }
  const codesHex = asciiBytes.toString("hex");
  const lenHex = asciiBytes.length.toString(16).padStart(2, "0");
  return `0x${codesHex}${lenHex}${ERC8021_SCHEMA_ID_CANONICAL_HEX}${ERC8021_MARKER_HEX}`;
}

/**
 * Reverse-decodes an ERC-8021 Schema ID 0 attribution suffix from any EVM calldata hex string.
 */
export function decodeErc8021DataSuffix(hexData) {
  const clean = String(hexData || "").trim().toLowerCase().replace(/^0x/, "");
  // Minimum: 16 bytes marker (32 hex) + 1 byte schemaId (2 hex) + 1 byte length (2 hex) + >= 1 byte code (2 hex)
  if (!/^[0-9a-f]+$/.test(clean) || clean.length < 38 || clean.length % 2 !== 0) {
    return { present: false, codes: [], schemaId: null };
  }
  if (!clean.endsWith(ERC8021_MARKER_HEX)) {
    return { present: false, codes: [], schemaId: null };
  }
  const beforeMarker = clean.slice(0, clean.length - ERC8021_MARKER_HEX.length);
  const schemaIdHex = beforeMarker.slice(-2);
  if (schemaIdHex !== ERC8021_SCHEMA_ID_CANONICAL_HEX) {
    return { present: true, supported: false, schemaId: Number.parseInt(schemaIdHex, 16), codes: [] };
  }
  const codesLenHex = beforeMarker.slice(-4, -2);
  const codesByteLen = Number.parseInt(codesLenHex, 16);
  const codesHexLen = codesByteLen * 2;
  const payloadBeforeMeta = beforeMarker.slice(0, beforeMarker.length - 4);
  if (!Number.isFinite(codesByteLen) || codesByteLen <= 0 || payloadBeforeMeta.length < codesHexLen) {
    return { present: false, codes: [], schemaId: null };
  }
  const codesHex = payloadBeforeMeta.slice(payloadBeforeMeta.length - codesHexLen);
  const rawAscii = Buffer.from(codesHex, "hex").toString("ascii");
  const codes = normalizeBuilderCodes(rawAscii);
  const baseCalldataHex = `0x${payloadBeforeMeta.slice(0, payloadBeforeMeta.length - codesHexLen)}`;
  const suffixHex = `0x${codesHex}${codesLenHex}${schemaIdHex}${ERC8021_MARKER_HEX}`;
  return {
    present: true,
    supported: true,
    schemaId: 0,
    codes,
    suffixHex,
    baseCalldataHex,
  };
}

/**
 * Appends an ERC-8021 dataSuffix to existing EVM calldata (`0x...`) if builder codes are provided.
 */
export function appendErc8021Suffix(calldataHex, codesInput = getConfiguredBaseBuilderCodes()) {
  const base = String(calldataHex || "").trim();
  if (!/^0x[0-9a-fA-F]*$/.test(base) || base.length % 2 !== 0) {
    throw new Error("INVALID_CALLDATA_HEX");
  }
  const suffix = encodeErc8021DataSuffix(codesInput);
  if (!suffix) return base;
  return `${base}${suffix.slice(2)}`;
}

/**
 * Returns Base Builder Codes attribution status metadata (safe for public JSON responses & UI).
 */
export function getBaseBuilderAttributionMeta(codesInput = getConfiguredBaseBuilderCodes()) {
  const codes = normalizeBuilderCodes(codesInput);
  const dataSuffix = codes.length > 0 ? encodeErc8021DataSuffix(codes) : null;
  return {
    standard: "ERC-8021",
    schemaId: 0,
    active: codes.length > 0,
    builderCodes: codes,
    dataSuffix,
    configureEnvVar: "BASE_BUILDER_CODE",
    registerAt: "https://base.dev",
  };
}

function normalizeEvmAddressWord(addr, errorCode = "INVALID_EVM_ADDRESS") {
  const clean = String(addr || "").trim().toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{40}$/.test(clean) || /^0{40}$/.test(clean)) {
    throw new Error(errorCode);
  }
  return clean.padStart(64, "0");
}

function normalizeUintWord(val, errorCode = "INVALID_UINT256", { allowZero = false } = {}) {
  const bi = BigInt(val);
  if (allowZero ? bi < 0n : bi <= 0n) {
    throw new Error(errorCode);
  }
  return bi.toString(16).padStart(64, "0");
}

function normalizeBytes32Word(val, errorCode = "INVALID_BYTES32") {
  const clean = String(val || "").trim().toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{64}$/.test(clean) || /^0{64}$/.test(clean)) {
    throw new Error(errorCode);
  }
  return clean;
}

/**
 * Pure ABI encoder for ERC-20 `transfer(address to, uint256 value)` + optional ERC-8021 suffix.
 */
export function encodeErc20TransferCalldata(
  toAddress,
  microUnits,
  builderCodes = getConfiguredBaseBuilderCodes()
) {
  const toWord = normalizeEvmAddressWord(toAddress, "INVALID_ERC20_RECIPIENT_ADDRESS");
  const amountWord = normalizeUintWord(microUnits, "INVALID_ERC20_AMOUNT");
  return appendErc8021Suffix(`${ERC8183_SELECTORS.erc20Transfer}${toWord}${amountWord}`, builderCodes);
}

/**
 * Pure ABI encoder for ERC-20 `approve(address spender, uint256 value)` + optional ERC-8021 suffix.
 */
export function encodeErc20ApproveCalldata(
  spenderAddress,
  microUnits,
  builderCodes = getConfiguredBaseBuilderCodes()
) {
  const spenderWord = normalizeEvmAddressWord(spenderAddress, "INVALID_ERC20_SPENDER_ADDRESS");
  const amountWord = normalizeUintWord(microUnits, "INVALID_ERC20_AMOUNT");
  return appendErc8021Suffix(`${ERC8183_SELECTORS.erc20Approve}${spenderWord}${amountWord}`, builderCodes);
}

/**
 * Pure ABI encoder for TrustGateEscrow8183 `openAndFundJob(bytes32,address,address,uint256,uint64)`
 * (`0xc886b163`) + optional ERC-8021 Base Builder Code suffix.
 */
export function encodeErc8183OpenAndFundJobCalldata(
  { jobId, buyer, provider, microUnits, timeoutSeconds = ERC8183_DEFAULT_TIMEOUT_SECONDS } = {},
  builderCodes = getConfiguredBaseBuilderCodes()
) {
  const jobWord = normalizeBytes32Word(jobId, "INVALID_ERC8183_JOB_ID");
  const buyerWord = normalizeEvmAddressWord(buyer, "INVALID_ERC8183_BUYER_ADDRESS");
  const providerWord = normalizeEvmAddressWord(provider, "INVALID_ERC8183_PROVIDER_ADDRESS");
  const amount = BigInt(microUnits);
  if (amount < BigInt(Math.round(ERC8183_MIN_ORDER_USDC * 1e6))) {
    throw new Error("ERC8183_BELOW_MIN_ORDER_0_50_USDC");
  }
  if (amount > BigInt(Math.round(ERC8183_MAX_ORDER_USDC * 1e6))) {
    throw new Error("ERC8183_ABOVE_MAX_CAP_500_USDC");
  }
  const timeout = BigInt(timeoutSeconds);
  if (timeout < BigInt(ERC8183_MIN_TIMEOUT_SECONDS)) {
    throw new Error("ERC8183_TIMEOUT_BELOW_60S");
  }
  const amountWord = amount.toString(16).padStart(64, "0");
  const timeoutWord = timeout.toString(16).padStart(64, "0");
  return appendErc8021Suffix(
    `${ERC8183_SELECTORS.openAndFundJob}${jobWord}${buyerWord}${providerWord}${amountWord}${timeoutWord}`,
    builderCodes
  );
}

/**
 * Pure ABI encoder for TrustGateEscrow8183 `claimTimeoutRefund(bytes32 jobId)` (`0x574531c7`).
 */
export function encodeErc8183ClaimTimeoutRefundCalldata(
  jobId,
  builderCodes = getConfiguredBaseBuilderCodes()
) {
  const jobWord = normalizeBytes32Word(jobId, "INVALID_ERC8183_JOB_ID");
  return appendErc8021Suffix(`${ERC8183_SELECTORS.claimTimeoutRefund}${jobWord}`, builderCodes);
}

/**
 * Derives a deterministic or fresh bytes32 ERC-8183 jobId.
 */
export function createErc8183JobId({ handle = "", productId = "", nonce = "" } = {}) {
  const entropy = nonce || `${Date.now()}:${crypto.randomBytes(12).toString("hex")}`;
  const hash = crypto
    .createHash("sha256")
    .update(`proofmarket:erc8183:${String(handle).toLowerCase()}:${String(productId)}:${entropy}`)
    .digest("hex");
  return `0x${hash}`;
}

/**
 * Computes the exact TrustGateEscrow8183 fee matching the live Solidity contract on Base Mainnet:
 *  - 1.50% (150 bps) below $10.00 USDC
 *  - 1.00% (100 bps) at >= $10.00 USDC
 *  - Minimum fee: $0.02 USDC (20,000 micro-USDC)
 */
export function calculateErc8183EscrowFeeMicro(microUnits) {
  const amount = BigInt(microUnits);
  const activeBps = amount >= 10_000_000n ? 100n : 150n;
  const rawFee = (amount * activeBps) / 10_000n;
  return rawFee < 20_000n ? 20_000n : rawFee;
}

/**
 * Builds a complete, ready-to-sign 2-transaction ERC-8183 Base Mainnet Escrow execution bundle
 * (Tx 1: USDC.approve -> Tx 2: TrustGateEscrow8183.openAndFundJob) with ERC-8021 attribution.
 */
export function buildErc8183EscrowOrderPlan({
  handle = "",
  productId = "",
  productTitle = "",
  provider,
  buyer = "",
  amountUsdc,
  timeoutSeconds = ERC8183_DEFAULT_TIMEOUT_SECONDS,
  jobId = "",
  builderCodes = getConfiguredBaseBuilderCodes(),
} = {}) {
  const cleanAmountUsdc = Math.round(Number(amountUsdc) * 1e6) / 1e6;
  if (!Number.isFinite(cleanAmountUsdc) || cleanAmountUsdc < ERC8183_MIN_ORDER_USDC) {
    return {
      ok: false,
      eligible: false,
      error: "ERC8183_MIN_TICKET_NOT_MET",
      minOrderUsdc: ERC8183_MIN_ORDER_USDC,
      reason: `TrustGateEscrow8183 requires >= $${ERC8183_MIN_ORDER_USDC.toFixed(2)} USDC. Use instant x402 direct USDC checkout for micropayments below $0.50.`,
    };
  }
  if (cleanAmountUsdc > ERC8183_MAX_ORDER_USDC) {
    return {
      ok: false,
      eligible: false,
      error: "ERC8183_MAX_CAP_EXCEEDED",
      maxOrderUsdc: ERC8183_MAX_ORDER_USDC,
      reason: `TrustGateEscrow8183 caps single jobs at $${ERC8183_MAX_ORDER_USDC.toFixed(2)} USDC.`,
    };
  }
  const cleanTimeout = Math.max(ERC8183_MIN_TIMEOUT_SECONDS, Math.floor(Number(timeoutSeconds) || ERC8183_DEFAULT_TIMEOUT_SECONDS));
  const microUnits = BigInt(Math.round(cleanAmountUsdc * 1e6));
  const feeMicro = calculateErc8183EscrowFeeMicro(microUnits);
  const providerPayoutMicro = microUnits - feeMicro;
  const resolvedJobId = /^0x[0-9a-fA-F]{64}$/.test(String(jobId || "").trim())
    ? String(jobId).trim().toLowerCase()
    : createErc8183JobId({ handle, productId });

  const attribution = getBaseBuilderAttributionMeta(builderCodes);
  const tx1ApproveUsdc = {
    step: 1,
    action: "ERC20_USDC_APPROVE",
    chainId: BASE_MAINNET_CHAIN_ID,
    to: BASE_MAINNET_USDC_CHECKSUM,
    value: "0x0",
    data: encodeErc20ApproveCalldata(ERC8183_ESCROW_CONTRACT_BASE, microUnits, attribution.builderCodes),
  };

  const hasValidBuyer = /^0x[0-9a-fA-F]{40}$/.test(String(buyer || "").trim()) && !/^0x0{40}$/i.test(String(buyer || "").trim());
  const tx2OpenAndFundJob = hasValidBuyer
    ? {
        step: 2,
        action: "ERC8183_OPEN_AND_FUND_JOB",
        chainId: BASE_MAINNET_CHAIN_ID,
        to: ERC8183_ESCROW_CONTRACT_BASE,
        value: "0x0",
        data: encodeErc8183OpenAndFundJobCalldata(
          {
            jobId: resolvedJobId,
            buyer,
            provider,
            microUnits,
            timeoutSeconds: cleanTimeout,
          },
          attribution.builderCodes
        ),
      }
    : {
        step: 2,
        action: "ERC8183_OPEN_AND_FUND_JOB",
        chainId: BASE_MAINNET_CHAIN_ID,
        to: ERC8183_ESCROW_CONTRACT_BASE,
        value: "0x0",
        buyerRequired: true,
        functionSignature: "openAndFundJob(bytes32,address,address,uint256,uint64)",
        selector: ERC8183_SELECTORS.openAndFundJob,
        argsTemplate: {
          jobId: resolvedJobId,
          buyer: "<CONNECTED_BUYER_WALLET_0X>",
          provider,
          usdcAmountMicroUnits: microUnits.toString(),
          timeoutSeconds: cleanTimeout,
        },
        hint: "Pass buyerWallet in POST /api/escrow/prepare (or connect a Web3 wallet in the UI) to receive ready-to-sign tx2 calldata.",
      };

  return {
    ok: true,
    eligible: true,
    standard: "ERC-8183",
    network: "Base Mainnet",
    chainId: BASE_MAINNET_CHAIN_ID,
    escrowContract: ERC8183_ESCROW_CONTRACT_BASE,
    usdcContract: BASE_MAINNET_USDC_CHECKSUM,
    jobId: resolvedJobId,
    storeHandle: handle,
    productId,
    productTitle,
    provider,
    buyer: hasValidBuyer ? String(buyer).trim().toLowerCase() : null,
    amountUsdc: cleanAmountUsdc,
    amountMicroUnits: microUnits.toString(),
    contractFeeUsdc: Number(feeMicro) / 1e6,
    providerNetPayoutUsdc: Number(providerPayoutMicro) / 1e6,
    timeoutSeconds: cleanTimeout,
    deadmanSwitchRefund: {
      contract: ERC8183_ESCROW_CONTRACT_BASE,
      functionSignature: "claimTimeoutRefund(bytes32)",
      to: ERC8183_ESCROW_CONTRACT_BASE,
      value: "0x0",
      data: encodeErc8183ClaimTimeoutRefundCalldata(resolvedJobId, attribution.builderCodes),
      guarantee: "After timeoutSeconds elapses without settlement, anyone can call claimTimeoutRefund(jobId) to return 100% of USDC to the buyer.",
    },
    erc8021Attribution: attribution,
    transactions: [tx1ApproveUsdc, tx2OpenAndFundJob],
  };
}
