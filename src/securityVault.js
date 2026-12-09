/**
 * ProofMarket Cryptographic Security Vault & HTTP Hardening (Zero Dependencies · Node 20+)
 *
 * Post-Quantum Readiness & Defense-in-Depth:
 * - Confidentiality at rest: AES-256-GCM (NIST Grover-resistant, 2^128 effective PQ strength)
 *   with scrypt key derivation and SHA-256 envelope integrity binding.
 * - Store Ownership Auth: Per-store `pm_live_*` CSPRNG API keys stored strictly as SHA-256 hashes
 *   and verified in constant time (`crypto.timingSafeEqual`).
 * - HTTP Hardening: HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy.
 * - Abuse Control: Bounded-RAM per-IP sliding-window rate limiter.
 */

import crypto from "node:crypto";

export const CRYPTO_PROFILE_ID = "AES-256-GCM-SHA256-PQ-READY-V1";

export const SECURITY_HEADERS = Object.freeze({
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "X-ProofMarket-Crypto": CRYPTO_PROFILE_ID,
});

const EPHEMERAL_FALLBACK_SECRET = crypto.randomBytes(32).toString("hex");
const derivedKeyCache = new Map();

export function resolveVaultSecret(explicitSecret = null) {
  const s = String(
    explicitSecret ||
      process.env.PROOFMARKET_VAULT_KEY ||
      process.env.UPSTASH_REDIS_REST_TOKEN ||
      EPHEMERAL_FALLBACK_SECRET
  ).trim();
  return s || EPHEMERAL_FALLBACK_SECRET;
}

export function getVaultKeyStatus() {
  const dedicated = Boolean(String(process.env.PROOFMARKET_VAULT_KEY || "").trim());
  const redisFallback = !dedicated && Boolean(String(process.env.UPSTASH_REDIS_REST_TOKEN || "").trim());
  return {
    dedicatedKeyConfigured: dedicated,
    source: dedicated
      ? "PROOFMARKET_VAULT_KEY"
      : redisFallback
        ? "UPSTASH_REDIS_REST_TOKEN_FALLBACK"
        : "EPHEMERAL_FALLBACK",
    rotationSafe: dedicated,
  };
}

function deriveAes256Key(secret) {
  const s = resolveVaultSecret(secret);
  if (derivedKeyCache.has(s)) return derivedKeyCache.get(s);
  const key = crypto.scryptSync(s, "proofmarket-pq-aes256gcm-v1", 32);
  if (derivedKeyCache.size > 8) derivedKeyCache.clear();
  derivedKeyCache.set(s, key);
  return key;
}

export function encryptVaultPayload(data, { secret = null } = {}) {
  const key = deriveAes256Key(secret);
  const iv = crypto.randomBytes(12);
  const plaintext = Buffer.from(JSON.stringify(data), "utf8");
  const plaintextSha256 = crypto.createHash("sha256").update(plaintext).digest("hex");

  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    v: CRYPTO_PROFILE_ID,
    alg: "aes-256-gcm",
    ivHex: iv.toString("hex"),
    tagHex: tag.toString("hex"),
    ciphertextBase64: encrypted.toString("base64"),
    plaintextSha256,
  };
}

export function isEncryptedVaultEnvelope(obj) {
  return Boolean(
    obj &&
      typeof obj === "object" &&
      obj.alg === "aes-256-gcm" &&
      typeof obj.ivHex === "string" &&
      typeof obj.tagHex === "string" &&
      typeof obj.ciphertextBase64 === "string"
  );
}

export function decryptVaultPayload(envelope, { secret = null, fallbackSecrets = null } = {}) {
  if (!isEncryptedVaultEnvelope(envelope)) {
    throw new Error("INVALID_VAULT_ENVELOPE");
  }
  const iv = Buffer.from(envelope.ivHex, "hex");
  const tag = Buffer.from(envelope.tagHex, "hex");
  const ciphertext = Buffer.from(envelope.ciphertextBase64, "base64");

  const candidates = [];
  if (secret) {
    candidates.push(String(secret));
  } else {
    candidates.push(resolveVaultSecret());
    for (const alt of [
      process.env.PROOFMARKET_VAULT_PREVIOUS_KEY,
      process.env.UPSTASH_REDIS_REST_TOKEN,
    ]) {
      const clean = String(alt || "").trim();
      if (clean && !candidates.includes(clean)) candidates.push(clean);
    }
  }
  if (Array.isArray(fallbackSecrets)) {
    for (const f of fallbackSecrets) {
      const clean = String(f || "").trim();
      if (clean && !candidates.includes(clean)) candidates.push(clean);
    }
  }

  let decrypted = null;
  let lastErr = null;
  for (const cand of candidates) {
    try {
      const key = deriveAes256Key(cand);
      const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
      decipher.setAuthTag(tag);
      decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      break;
    } catch (err) {
      lastErr = err;
    }
  }
  if (!decrypted) {
    throw lastErr || new Error("VAULT_DECRYPT_FAILED");
  }

  const actualSha = crypto.createHash("sha256").update(decrypted).digest("hex");
  if (envelope.plaintextSha256 && actualSha !== envelope.plaintextSha256) {
    throw new Error("VAULT_SHA256_INTEGRITY_MISMATCH");
  }
  return JSON.parse(decrypted.toString("utf8"));
}

export function hashSecretSha256(raw) {
  return crypto.createHash("sha256").update(String(raw || ""), "utf8").digest("hex");
}

export function hashStoreOwnerKey(rawKey, saltHex = crypto.randomBytes(16).toString("hex")) {
  const key = String(rawKey || "").trim();
  const salt = String(saltHex || "").trim();
  const derived = crypto.scryptSync(key, salt, 32).toString("hex");
  return `scrypt$v1$${salt}$${derived}`;
}

export function generateStoreOwnerKey() {
  const rawKey = `pm_live_${crypto.randomBytes(24).toString("hex")}`;
  return { rawKey, keyHash: hashStoreOwnerKey(rawKey) };
}

export function verifyStoreOwnerKey(candidateKey, expectedHash) {
  const cand = String(candidateKey || "").trim();
  const exp = String(expectedHash || "").trim();
  if (!cand || !exp) return false;
  if (exp.startsWith("scrypt$v1$")) {
    const parts = exp.split("$");
    if (parts.length !== 4) return false;
    const [, , saltHex, expectedHex] = parts;
    if (!saltHex || !expectedHex) return false;
    const derivedBuf = crypto.scryptSync(cand, saltHex, 32);
    const expectedBuf = Buffer.from(expectedHex, "hex");
    if (derivedBuf.length !== expectedBuf.length) return false;
    return crypto.timingSafeEqual(derivedBuf, expectedBuf);
  }
  return false;
}

export function verifyLegacyTokenDigest(rawToken, expectedHexDigest) {
  const tok = String(rawToken || "").trim();
  const exp = String(expectedHexDigest || "").trim().toLowerCase();
  if (!tok || !/^[0-9a-f]{64}$/.test(exp)) return false;
  const computed = crypto.createHash("sha256").update(tok, "utf8").digest();
  const expected = Buffer.from(exp, "hex");
  return computed.length === expected.length && crypto.timingSafeEqual(computed, expected);
}

export class IpRateLimiter {
  constructor({ maxTrackedKeys = 2000 } = {}) {
    this.buckets = new Map();
    this.maxTrackedKeys = maxTrackedKeys;
  }

  check(bucketKey, { limit = 30, windowMs = 60_000, nowMs = Date.now() } = {}) {
    const key = String(bucketKey || "unknown");
    const entry = this.buckets.get(key) || [];
    const cutoff = nowMs - windowMs;
    const recent = entry.filter((ts) => ts > cutoff);
    if (recent.length >= limit) {
      const oldestInWindow = recent[0] || nowMs;
      const retryAfterSec = Math.max(1, Math.ceil((oldestInWindow + windowMs - nowMs) / 1000));
      this.buckets.set(key, recent);
      return { allowed: false, remaining: 0, retryAfterSec };
    }
    recent.push(nowMs);
    this.buckets.set(key, recent);
    if (this.buckets.size > this.maxTrackedKeys) {
      const firstKey = this.buckets.keys().next().value;
      if (firstKey !== undefined) this.buckets.delete(firstKey);
    }
    return { allowed: true, remaining: Math.max(0, limit - recent.length), retryAfterSec: 0 };
  }
}

export function extractClientIp(req) {
  const xff = String(req?.headers?.["x-forwarded-for"] || "").split(",")[0].trim();
  return xff || req?.socket?.remoteAddress || "unknown";
}
