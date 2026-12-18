/**
 * ProofMarket Cryptographic Macaroons (Multi-Hop Spend Attenuation)
 * & Ed25519-Signed FinOps Accounting Statements (JSON + CSV)
 *
 * Zero third-party dependencies (Node 20+ built-in `node:crypto` only).
 *
 * Macaroon Architecture:
 * - Root key material for HMAC chain = `passKeyHash` = `SHA-256(pm_pass_*)` hex.
 *   Because the server ALREADY stores `passKeyHash` (never raw `pm_pass_*`), AND any
 *   agent holding `pm_pass_*` can compute `SHA-256(pm_pass_*)` locally, agents can
 *   derive attenuated child tokens `pm_mac_*` 100% OFFLINE or via `POST /api/x402/attenuate`!
 * - Child tokens NEVER contain the raw `pm_pass_*` secret (only `rootKeyId` = first 16 hex
 *   chars of `passKeyHash`), so a compromised sub-agent CANNOT escalate or extract parent keys.
 * - Strict monotonic attenuation enforced across up to 5 hops:
 *   each hop can ONLY shrink `maxMicroUsdc`, narrow `allowedRoutes`, and shorten `expiresAtMs`.
 */

import crypto from "node:crypto";

export const MACAROON_PREFIX = "pm_mac_";
export const MAX_MACAROON_HOPS = 5;

export function sha256Hex(input) {
  return crypto.createHash("sha256").update(String(input ?? ""), "utf8").digest("hex");
}

export function canonicalJson(value) {
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(",")}]`;
  }
  if (value && typeof value === "object") {
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

function hmacHex(keyHex, message) {
  return crypto.createHmac("sha256", Buffer.from(String(keyHex), "utf8")).update(String(message), "utf8").digest("hex");
}

export function normalizeRoutePattern(raw) {
  const s = String(raw || "").trim().toLowerCase();
  if (!s || s === "*" || s === "all") return "*";
  return s.startsWith("/") ? s : `/${s}`;
}

export function routeMatchesPattern(requestedRoute, pattern) {
  const req = normalizeRoutePattern(requestedRoute);
  const pat = normalizeRoutePattern(pattern);
  if (pat === "*") return true;
  if (pat.endsWith("*")) {
    return req.startsWith(pat.slice(0, -1));
  }
  return req === pat || req.startsWith(`${pat}/`) || req.includes(pat.replace(/^\/+/, ""));
}

export function isRouteSubset(childRoutes, parentRoutes) {
  if (!Array.isArray(parentRoutes) || parentRoutes.length === 0 || parentRoutes.includes("*")) {
    return true;
  }
  if (!Array.isArray(childRoutes) || childRoutes.length === 0 || childRoutes.includes("*")) {
    return false;
  }
  return childRoutes.every((c) => parentRoutes.some((p) => routeMatchesPattern(c, p)));
}

export function parseMacaroonToken(token) {
  const raw = String(token || "").trim();
  if (!raw.startsWith(MACAROON_PREFIX)) {
    return { ok: false, error: "NOT_A_MACAROON_TOKEN" };
  }
  const rest = raw.slice(MACAROON_PREFIX.length);
  const dotIdx = rest.lastIndexOf(".");
  if (dotIdx <= 0 || dotIdx >= rest.length - 1) {
    return { ok: false, error: "MALFORMED_MACAROON_FORMAT" };
  }
  const payloadB64 = rest.slice(0, dotIdx);
  const sigHex = rest.slice(dotIdx + 1).toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(sigHex)) {
    return { ok: false, error: "INVALID_MACAROON_SIGNATURE_FORMAT" };
  }
  try {
    const payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8"));
    if (
      !payload ||
      typeof payload !== "object" ||
      typeof payload.rootKeyId !== "string" ||
      !/^[a-f0-9]{16}$/.test(payload.rootKeyId) ||
      !Array.isArray(payload.caveats) ||
      payload.caveats.length === 0
    ) {
      return { ok: false, error: "INVALID_MACAROON_PAYLOAD" };
    }
    return { ok: true, payload, sigHex, rawToken: raw, macaroonId: sha256Hex(raw).slice(0, 24) };
  } catch {
    return { ok: false, error: "CORRUPT_MACAROON_PAYLOAD" };
  }
}

/**
 * Derives an attenuated child Macaroon (`pm_mac_*`) from either:
 * - a root `pm_pass_*` key (hop 1), OR
 * - an existing `pm_mac_*` token (hop 2..MAX_MACAROON_HOPS).
 *
 * Works 100% offline or server-side.
 */
export function attenuateAccessPass({
  parentToken,
  maxMicroUsdc,
  allowedRoutes = ["*"],
  expiresAtMs,
  delegateLabel = "",
  nowMs = Date.now(),
} = {}) {
  const rawParent = String(parentToken || "").trim();
  const capMicro = Math.floor(Number(maxMicroUsdc));
  if (!Number.isFinite(capMicro) || capMicro <= 0) {
    return { ok: false, status: 400, error: "INVALID_MAX_MICRO_USDC", reason: "maxMicroUsdc must be a positive integer." };
  }
  const explicitExp = expiresAtMs !== undefined && expiresAtMs !== null ? Math.floor(Number(expiresAtMs)) : null;
  let cleanExp = explicitExp ?? (nowMs + 6 * 3600 * 1000);
  if (!Number.isFinite(cleanExp) || cleanExp <= nowMs) {
    return { ok: false, status: 400, error: "INVALID_EXPIRY", reason: "expiresAtMs must be in the future." };
  }
  const cleanRoutes = (Array.isArray(allowedRoutes) ? allowedRoutes : [allowedRoutes])
    .map(normalizeRoutePattern)
    .filter(Boolean);
  const routesFinal = cleanRoutes.length > 0 ? Array.from(new Set(cleanRoutes)) : ["*"];
  const label = String(delegateLabel || "").trim().slice(0, 48);

  let rootKeyId = "";
  let prevSig = "";
  let priorCaveats = [];

  if (rawParent.startsWith("pm_pass_")) {
    const rootHash = sha256Hex(rawParent);
    rootKeyId = rootHash.slice(0, 16);
    prevSig = hmacHex(rootHash, `proofmarket:macaroon:v1:${rootKeyId}`);
    priorCaveats = [];
  } else if (rawParent.startsWith(MACAROON_PREFIX)) {
    const parsed = parseMacaroonToken(rawParent);
    if (!parsed.ok) {
      return { ok: false, status: 400, error: parsed.error, reason: "Invalid parent macaroon token." };
    }
    if (parsed.payload.caveats.length >= MAX_MACAROON_HOPS) {
      return {
        ok: false,
        status: 400,
        error: "MAX_DELEGATION_HOPS_REACHED",
        reason: `Maximum delegation depth (${MAX_MACAROON_HOPS} hops) reached.`,
      };
    }
    const lastCav = parsed.payload.caveats[parsed.payload.caveats.length - 1];
    if (explicitExp === null) {
      cleanExp = Number(lastCav.expiresAtMs);
    }
    // Pre-check monotonic shrinking at mint time (also re-enforced strictly at verification time)
    if (capMicro > Number(lastCav.maxMicroUsdc)) {
      return {
        ok: false,
        status: 400,
        error: "CANNOT_WIDEN_BUDGET",
        reason: `Child maxMicroUsdc (${capMicro}) cannot exceed parent cap (${lastCav.maxMicroUsdc}).`,
      };
    }
    if (cleanExp > Number(lastCav.expiresAtMs)) {
      return {
        ok: false,
        status: 400,
        error: "CANNOT_EXTEND_EXPIRY",
        reason: "Child expiresAtMs cannot exceed parent expiry.",
      };
    }
    if (!isRouteSubset(routesFinal, lastCav.allowedRoutes)) {
      return {
        ok: false,
        status: 400,
        error: "CANNOT_WIDEN_ROUTES",
        reason: "Child allowedRoutes must be a subset of parent allowedRoutes.",
      };
    }
    rootKeyId = parsed.payload.rootKeyId;
    prevSig = parsed.sigHex;
    priorCaveats = parsed.payload.caveats;
  } else {
    return {
      ok: false,
      status: 400,
      error: "UNSUPPORTED_PARENT_TOKEN",
      reason: "Parent token must be a pm_pass_* root key or pm_mac_* attenuated macaroon.",
    };
  }

  const nextHop = priorCaveats.length + 1;
  const newCaveat = {
    hop: nextHop,
    maxMicroUsdc: capMicro,
    allowedRoutes: routesFinal,
    expiresAtMs: cleanExp,
    ...(label ? { delegate: label } : {}),
  };
  const nextSig = hmacHex(prevSig, canonicalJson(newCaveat));
  const payload = {
    v: 1,
    rootKeyId,
    caveats: [...priorCaveats, newCaveat],
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const macaroonToken = `${MACAROON_PREFIX}${payloadB64}.${nextSig}`;

  return {
    ok: true,
    macaroonToken,
    macaroonId: sha256Hex(macaroonToken).slice(0, 24),
    rootKeyId,
    hop: nextHop,
    maxHops: MAX_MACAROON_HOPS,
    effectiveLimits: {
      maxMicroUsdc: capMicro,
      maxUsdc: Number((capMicro / 1_000_000).toFixed(6)),
      allowedRoutes: routesFinal,
      expiresAtUtc: new Date(cleanExp).toISOString(),
    },
    caveats: payload.caveats,
  };
}

/**
 * Verifies the full cryptographic HMAC chain AND strict monotonic attenuation
 * of a `pm_mac_*` token against its parent pass's `passKeyHash`.
 */
export function verifyMacaroonChain({
  token,
  parentPassKeyHash,
  requestedRoute = "*",
  costMicroUsdc = 0,
  alreadySpentMicroUsdc = 0,
  nowMs = Date.now(),
} = {}) {
  const parsed = parseMacaroonToken(token);
  if (!parsed.ok) {
    return { ok: false, status: 401, error: parsed.error, reason: "Malformed macaroon token." };
  }
  const cleanRootHash = String(parentPassKeyHash || "").trim().toLowerCase();
  if (!cleanRootHash || cleanRootHash.slice(0, 16) !== parsed.payload.rootKeyId) {
    return { ok: false, status: 401, error: "MACAROON_ROOT_MISMATCH", reason: "Macaroon root key does not match." };
  }
  const caveats = parsed.payload.caveats;
  if (caveats.length > MAX_MACAROON_HOPS) {
    return { ok: false, status: 403, error: "MACAROON_MAX_HOPS_EXCEEDED", reason: "Delegation chain exceeds max hops." };
  }

  // 1. Recompute full HMAC chain from root passKeyHash
  let rollingSig = hmacHex(cleanRootHash, `proofmarket:macaroon:v1:${parsed.payload.rootKeyId}`);
  let prevMaxMicro = Infinity;
  let prevExp = Infinity;
  let prevRoutes = ["*"];

  for (let i = 0; i < caveats.length; i++) {
    const c = caveats[i];
    if (!c || typeof c !== "object" || Number(c.hop) !== i + 1) {
      return { ok: false, status: 401, error: "INVALID_MACAROON_HOP_ORDER", reason: "Invalid caveat hop sequence." };
    }
    const maxMicro = Number(c.maxMicroUsdc);
    const expMs = Number(c.expiresAtMs);
    const routes = Array.isArray(c.allowedRoutes) ? c.allowedRoutes.map(normalizeRoutePattern) : [];
    if (!Number.isFinite(maxMicro) || maxMicro <= 0 || !Number.isFinite(expMs) || routes.length === 0) {
      return { ok: false, status: 401, error: "INVALID_MACAROON_CAVEAT", reason: "Malformed caveat constraints." };
    }
    // 2. Enforce strict monotonic attenuation at EVERY hop
    if (maxMicro > prevMaxMicro) {
      return { ok: false, status: 403, error: "MACAROON_MONOTONIC_BUDGET_VIOLATION", reason: "Child hop attempted to widen budget." };
    }
    if (expMs > prevExp) {
      return { ok: false, status: 403, error: "MACAROON_MONOTONIC_EXPIRY_VIOLATION", reason: "Child hop attempted to extend expiry." };
    }
    if (!isRouteSubset(routes, prevRoutes)) {
      return { ok: false, status: 403, error: "MACAROON_MONOTONIC_ROUTE_VIOLATION", reason: "Child hop attempted to widen allowed routes." };
    }
    prevMaxMicro = maxMicro;
    prevExp = expMs;
    prevRoutes = routes;
    rollingSig = hmacHex(rollingSig, canonicalJson(c));
  }

  // Constant-time comparison of final chained HMAC
  const expectedBuf = Buffer.from(rollingSig, "hex");
  const actualBuf = Buffer.from(parsed.sigHex, "hex");
  if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
    return { ok: false, status: 401, error: "INVALID_MACAROON_SIGNATURE", reason: "Macaroon HMAC chain verification failed." };
  }

  // 3. Enforce effective expiry, route, and hop budget
  if (nowMs > prevExp) {
    return { ok: false, status: 401, error: "MACAROON_EXPIRED", reason: "Delegated macaroon token has expired." };
  }
  const reqRoute = normalizeRoutePattern(requestedRoute);
  if (reqRoute !== "*" && !prevRoutes.some((p) => routeMatchesPattern(reqRoute, p))) {
    return {
      ok: false,
      status: 403,
      error: "MACAROON_ROUTE_NOT_ALLOWED",
      reason: `Macaroon restricts access to [${prevRoutes.join(", ")}]; route '${reqRoute}' is blocked.`,
    };
  }
  const spend = Number(alreadySpentMicroUsdc || 0);
  const cost = Math.max(0, Math.floor(Number(costMicroUsdc || 0)));
  if (spend + cost > prevMaxMicro) {
    return {
      ok: false,
      status: 402,
      error: "MACAROON_BUDGET_EXHAUSTED",
      reason: `Delegated hop budget (${prevMaxMicro} micro-USDC) exceeded (spent=${spend}, requested=${cost}).`,
      remainingHopMicroUsdc: Math.max(0, prevMaxMicro - spend),
    };
  }

  return {
    ok: true,
    macaroonId: parsed.macaroonId,
    rootKeyId: parsed.payload.rootKeyId,
    hop: caveats.length,
    effectiveMaxMicroUsdc: prevMaxMicro,
    effectiveExpiresAtMs: prevExp,
    effectiveAllowedRoutes: prevRoutes,
    remainingHopMicroUsdc: Math.max(0, prevMaxMicro - spend - cost),
    caveats,
  };
}

// ---------------------------------------------------------------------------
// Ed25519 Signed FinOps Accounting Statements (JSON + CSV, FREE for buyers)
// ---------------------------------------------------------------------------

let cachedFinOpsKeyPair = null;

export function getOrCreateFinOpsSigningKeyPair(seedSecret = "") {
  const envPem = String(process.env.PROOFMARKET_FINOPS_ED25519_PEM || "").trim().replace(/\\n/g, "\n");
  if (envPem && envPem.includes("-----BEGIN")) {
    const privateKey = crypto.createPrivateKey({ key: envPem, format: "pem" });
    const publicKey = crypto.createPublicKey(privateKey);
    const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    return {
      privateKey,
      publicKey,
      publicKeyPem,
      keyId: `pm_finops_${sha256Hex(publicKeyPem).slice(0, 12)}`,
      source: "ENV_PEM",
    };
  }
  if (seedSecret) {
    // Deterministic PKCS8 Ed25519 key derived from vault secret (zero external deps, survives restarts)
    const seed32 = crypto.createHash("sha256").update(`proofmarket:finops:ed25519:v1:${seedSecret}`, "utf8").digest();
    const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
    const privateKey = crypto.createPrivateKey({ key: Buffer.concat([pkcs8Prefix, seed32]), format: "der", type: "pkcs8" });
    const publicKey = crypto.createPublicKey(privateKey);
    const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    return {
      privateKey,
      publicKey,
      publicKeyPem,
      keyId: `pm_finops_${sha256Hex(publicKeyPem).slice(0, 12)}`,
      source: "DERIVED_VAULT_KEY",
    };
  }
  if (!cachedFinOpsKeyPair) {
    const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
    const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    cachedFinOpsKeyPair = {
      privateKey,
      publicKey,
      publicKeyPem,
      keyId: `pm_finops_${sha256Hex(publicKeyPem).slice(0, 12)}`,
      source: "EPHEMERAL_RUNTIME",
    };
  }
  return cachedFinOpsKeyPair;
}

export function buildSignedFinOpsStatement({
  receipts = [],
  filter = {},
  seedSecret = "",
  generatedAtUtc = new Date().toISOString(),
} = {}) {
  const kp = getOrCreateFinOpsSigningKeyPair(seedSecret);
  const items = receipts.map((r, idx) => {
    const amountUsdc = Number(r.usdcPaid ?? r.amountUsdc ?? 0);
    const txHash = String(r.txHash || "").trim() || null;
    return {
      lineNumber: idx + 1,
      receiptId: String(r.receiptId || r.orderId || `rcpt_${idx + 1}`),
      timestampUtc: String(r.timestampUtc || r.fulfilledAtUtc || r.createdAtUtc || generatedAtUtc),
      settlementMode: String(r.settlementMode || r.tier || "X402_BASE_USDC"),
      storeHandle: String(r.storeHandle || "quantgap"),
      productId: String(r.productId || "quantgap-signal"),
      amountUsdc: Number(amountUsdc.toFixed(6)),
      amountMicroUsdc: Math.round(amountUsdc * 1_000_000),
      currency: "USDC",
      network: "base-mainnet (eip155:8453)",
      payerAddress: r.payerAddress || null,
      txHash,
      baseScanUrl: txHash && /^0x[a-f0-9]{64}$/i.test(txHash) ? `https://basescan.org/tx/${txHash}` : null,
      deliverableSha256: r.deliverableSha256 || null,
    };
  });

  const totalMicroUsdc = items.reduce((acc, it) => acc + it.amountMicroUsdc, 0);
  const statementBody = {
    schemaVersion: "proofmarket-finops-statement-v1.0",
    issuer: "ProofMarket (VERITAS-8183 Verified Settlement)",
    generatedAtUtc,
    filter,
    summary: {
      totalLineItems: items.length,
      totalMicroUsdc,
      totalUsdc: Number((totalMicroUsdc / 1_000_000).toFixed(6)),
      currency: "USDC",
      network: "Base Mainnet (Chain ID 8453)",
      includedFreeWithPurchase: true,
    },
    lineItems: items,
  };

  const canonical = canonicalJson(statementBody);
  const statementSha256 = sha256Hex(canonical);
  const sigBuf = crypto.sign(null, Buffer.from(canonical, "utf8"), kp.privateKey);

  return {
    ok: true,
    statement: statementBody,
    cryptographicProof: {
      algorithm: "Ed25519",
      keyId: kp.keyId,
      statementSha256,
      signatureBase64: sigBuf.toString("base64"),
      publicKeyPem: kp.publicKeyPem,
      verifyHint: "Verify Ed25519 signature over canonicalJson(statement) using publicKeyPem.",
    },
  };
}

export function verifyFinOpsStatementOffline(signedEnvelope) {
  try {
    const stmt = signedEnvelope?.statement;
    const proof = signedEnvelope?.cryptographicProof;
    if (!stmt || !proof?.signatureBase64 || !proof?.publicKeyPem) {
      return { ok: false, error: "MISSING_STATEMENT_OR_PROOF" };
    }
    const canonical = canonicalJson(stmt);
    const computedSha = sha256Hex(canonical);
    if (computedSha !== proof.statementSha256) {
      return { ok: false, error: "SHA256_MISMATCH" };
    }
    const pubKey = crypto.createPublicKey({ key: proof.publicKeyPem, format: "pem" });
    const valid = crypto.verify(
      null,
      Buffer.from(canonical, "utf8"),
      pubKey,
      Buffer.from(proof.signatureBase64, "base64")
    );
    return { ok: Boolean(valid), statementSha256: computedSha, keyId: proof.keyId };
  } catch (err) {
    return { ok: false, error: err?.message || "VERIFY_FAILED" };
  }
}

function csvCell(val) {
  const s = String(val ?? "");
  if (/[",\r\n]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

export function formatFinOpsStatementCsv(signedEnvelope) {
  const s = signedEnvelope?.statement || {};
  const p = signedEnvelope?.cryptographicProof || {};
  const lines = [
    `# ProofMarket Signed FinOps Accounting Statement (${s.schemaVersion || "v1.0"})`,
    `# GeneratedAtUTC: ${s.generatedAtUtc || ""}`,
    `# StatementSHA256: ${p.statementSha256 || ""}`,
    `# Ed25519KeyId: ${p.keyId || ""}`,
    `# Ed25519SignatureBase64: ${p.signatureBase64 || ""}`,
    "line_number,receipt_id,timestamp_utc,settlement_mode,store_handle,product_id,amount_usdc,currency,network,payer_address,tx_hash,basescan_url,deliverable_sha256",
  ];
  for (const it of s.lineItems || []) {
    lines.push(
      [
        it.lineNumber,
        it.receiptId,
        it.timestampUtc,
        it.settlementMode,
        it.storeHandle,
        it.productId,
        it.amountUsdc,
        it.currency,
        it.network,
        it.payerAddress || "",
        it.txHash || "",
        it.baseScanUrl || "",
        it.deliverableSha256 || "",
      ]
        .map(csvCell)
        .join(",")
    );
  }
  return `${lines.join("\n")}\n`;
}

// ---------------------------------------------------------------------------
// A2A Agent Card RFC 8785 (JCS) + RFC 7515 JWS (EdDSA / Ed25519) & JWKS
// ---------------------------------------------------------------------------

export function getAgentCardJwks(seedSecret = "") {
  const kp = getOrCreateFinOpsSigningKeyPair(seedSecret);
  const pubJwk = kp.publicKey.export({ format: "jwk" });
  return {
    keys: [
      {
        kty: pubJwk.kty || "OKP",
        crv: pubJwk.crv || "Ed25519",
        x: pubJwk.x,
        use: "sig",
        alg: "EdDSA",
        kid: kp.keyId,
      },
    ],
  };
}

/**
 * Signs an A2A Agent Card according to A2A v0.3/v1.0 RFC 8785 JCS + JWS (EdDSA).
 * Excludes any existing `signatures` field, canonicalizes via RFC 8785 JCS,
 * and signs `<base64url(protected)>.<base64url(jcsPayload)>` using Ed25519.
 */
export function signAgentCardRfc8785Jws(cardObj, { baseUrl = "", seedSecret = "" } = {}) {
  const kp = getOrCreateFinOpsSigningKeyPair(seedSecret);
  const cleanCard = { ...(cardObj || {}) };
  delete cleanCard.signatures;

  const jcsCanonical = canonicalJson(cleanCard);
  const protectedHeader = {
    alg: "EdDSA",
    kid: kp.keyId,
    typ: "JOSE",
    ...(baseUrl ? { jku: `${String(baseUrl).replace(/\/+$/, "")}/.well-known/jwks.json` } : {}),
  };
  const protectedB64 = Buffer.from(canonicalJson(protectedHeader), "utf8").toString("base64url");
  const payloadB64 = Buffer.from(jcsCanonical, "utf8").toString("base64url");
  const signingInput = `${protectedB64}.${payloadB64}`;
  const sigB64 = crypto.sign(null, Buffer.from(signingInput, "utf8"), kp.privateKey).toString("base64url");

  return {
    ...cleanCard,
    signatures: [
      {
        protected: protectedB64,
        signature: sigB64,
        header: {
          alg: "EdDSA",
          kid: kp.keyId,
          canonicalization: "RFC8785",
          jku: protectedHeader.jku || null,
        },
      },
    ],
  };
}

export function verifyAgentCardRfc8785Jws(signedCard, jwksDoc) {
  try {
    const sigEntry = Array.isArray(signedCard?.signatures) ? signedCard.signatures[0] : null;
    if (!sigEntry?.protected || !sigEntry?.signature) {
      return { ok: false, error: "MISSING_JWS_SIGNATURE" };
    }
    const header = JSON.parse(Buffer.from(sigEntry.protected, "base64url").toString("utf8"));
    const keys = Array.isArray(jwksDoc?.keys) ? jwksDoc.keys : [];
    const jwk = keys.find((k) => k.kid === header.kid) || keys[0];
    if (!jwk) return { ok: false, error: "JWK_NOT_FOUND" };

    const cleanCard = { ...signedCard };
    delete cleanCard.signatures;
    const payloadB64 = Buffer.from(canonicalJson(cleanCard), "utf8").toString("base64url");
    const signingInput = `${sigEntry.protected}.${payloadB64}`;
    const pubKey = crypto.createPublicKey({ key: jwk, format: "jwk" });
    const valid = crypto.verify(
      null,
      Buffer.from(signingInput, "utf8"),
      pubKey,
      Buffer.from(sigEntry.signature, "base64url")
    );
    return { ok: Boolean(valid), kid: header.kid, alg: header.alg };
  } catch (err) {
    return { ok: false, error: err?.message || "JWS_VERIFY_FAILED" };
  }
}

