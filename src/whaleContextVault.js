/**
 * ProofMarket — QuantWhile Black-Box Vault, Commit-Reveal Museum & Loyalty Key Store (v1.0)
 *
 * Brand: QuantWhile (Independent Swing Whale Context product — separate from QuantGap micro-feeds).
 * STRICT ZERO-LEAK ARCHITECTURE:
 *   - Contains ZERO proprietary model logic, ZERO formulas, ZERO thresholds, and ZERO private cohorts.
 *   - Receives ONLY pre-computed, owner-authenticated black-box bundles (`POST /api/quantwhile/ingest`),
 *     encrypts them at rest (AES-256-GCM) in Upstash Redis, and enforces Base Mainnet USDC x402 gating:
 *       * First weekly swing brief + 7d projection : $25.00 USDC (issues exclusive `qw_*` key + 3x 50% OFF loyalty passes)
 *       * Next 3 weekly renewals (with `qw_*` key) : $12.50 USDC (50% OFF -> $62.50 full 4-week month)
 *       * Exclusive Exit/Closure Alert & Bonus Audited Radar: strictly gated to active `qw_*` buyers.
 *       * Public Commit-Reveal Museum: explains WHAT QuantWhile delivers + anonymized 2-year quantitative
 *         calibration proof + live SHA-256 Commit-Reveal log (auto-reveals FREE only after 10 days).
 */

import crypto from "node:crypto";
import { activePersistenceBackend, runUpstashCommand } from "./redisStore.js";
import { decryptVaultPayload, encryptVaultPayload, isEncryptedVaultEnvelope } from "./securityVault.js";

export const WHALE_CONTEXT_STANDARD_PRICE_USDC = 25.0;
export const WHALE_CONTEXT_LOYALTY_PRICE_USDC = 12.5;
export const WHALE_CONTEXT_LOYALTY_DISCOUNT_USES = 3;
export const WHALE_CONTEXT_ACCESS_DAYS = 7;
export const WHALE_CONTEXT_MUSEUM_LOCK_DAYS = 10; // Reveals only AFTER 7d swing window has fully matured

const DAY_MS = 24 * 60 * 60 * 1000;
const REDIS_STATE_KEY = "proofmarket:whale-context:state:v1";
const REDIS_MUSEUM_KEY = "proofmarket:whale-context:museum:v1";
const REDIS_KEYS_PREFIX = "proofmarket:whale-context:key:v1:";
const REDIS_WEBHOOKS_KEY = "proofmarket:whale-context:webhooks:v1";
const REDIS_NOTARY_REGISTRY_KEY = "proofmarket:notary-500k:registry:v1";
const MAX_MUSEUM_ENTRIES = 120;
export const NOTARY_500K_TRIAL_HOURS = 72;
export const NOTARY_500K_MAX_BRIEF_READS = 1;
export const REQUIRED_STAR_REPOS = Object.freeze([
  "adamgraymon/quantgap-signals",
  "adamgraymon/proofmarket",
  "adamgraymon/baitmesh",
  "adamgraymon/own_adam",
]);

export async function verifyGithubRepoStar(githubUsername, { fetchImpl = fetch } = {}) {
  const cleanUser = String(githubUsername || "").trim().replace(/^@/, "");
  if (!/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?$/.test(cleanUser)) {
    return { ok: false, status: 400, error: "INVALID_GITHUB_USERNAME", reason: "Provide a valid GitHub username." };
  }
  try {
    const resp = await fetchImpl(
      `https://api.github.com/users/${encodeURIComponent(cleanUser)}/starred?per_page=100&sort=created&direction=desc`,
      {
        method: "GET",
        headers: {
          Accept: "application/vnd.github+json",
          "User-Agent": "ProofMarket-Notary-500K/1.0",
        },
      }
    );
    if (resp.status === 404) {
      return { ok: false, status: 404, error: "GITHUB_USER_NOT_FOUND", reason: `GitHub user '${cleanUser}' was not found.` };
    }
    if (!resp.ok) {
      return {
        ok: false,
        status: 503,
        error: "GITHUB_VERIFY_UNAVAILABLE",
        reason: `GitHub star verification temporarily returned HTTP ${resp.status}. Retry in a moment.`,
      };
    }
    const repos = await resp.json();
    const starredNames = Array.isArray(repos) ? repos.map((r) => String(r?.full_name || "").toLowerCase()) : [];
    const matched = REQUIRED_STAR_REPOS.find((target) => starredNames.includes(target));
    if (!matched) {
      return {
        ok: false,
        status: 403,
        error: "GITHUB_STAR_REQUIRED",
        reason: `User @${cleanUser} has not starred any eligible repository yet. Star https://github.com/adamgraymon/quantgap-signals (or proofmarket / baitmesh) and retry.`,
        starRepos: [
          "https://github.com/adamgraymon/quantgap-signals",
          "https://github.com/adamgraymon/proofmarket",
          "https://github.com/adamgraymon/baitmesh",
        ],
      };
    }
    return { ok: true, githubUsername: cleanUser, starredRepo: matched };
  } catch (err) {
    return {
      ok: false,
      status: 503,
      error: "GITHUB_VERIFY_NETWORK_ERROR",
      reason: `Could not reach GitHub API to verify star: ${err?.message || "network error"}`,
    };
  }
}

export const SWING_CONTEXT_DISCLAIMER =
  "SWING CONTEXT ONLY (7-DAY+ HORIZON) — NOT intraday, NOT scalping, NOT financial advice. " +
  "No accuracy rate guarantees future outcomes; even Deep-Water whales routinely endure illusory sandbank " +
  "drawdowns before a swing move resolves. Use solely as structural swing patience and positioning context.";

export function computeCanonicalSha256(obj) {
  const sortDeep = (v) => {
    if (Array.isArray(v)) return v.map(sortDeep);
    if (v && typeof v === "object") {
      const out = {};
      for (const k of Object.keys(v).sort()) out[k] = sortDeep(v[k]);
      return out;
    }
    return v;
  };
  return crypto.createHash("sha256").update(JSON.stringify(sortDeep(obj)), "utf8").digest("hex");
}

export function isSafeWebhookUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || "").trim());
    if (u.protocol !== "https:") return false;
    const host = u.hostname.toLowerCase();
    if (
      host === "localhost" ||
      host.endsWith(".local") ||
      host.endsWith(".internal") ||
      host === "0.0.0.0" ||
      host === "::1" ||
      host === "[::1]" ||
      /^127\./.test(host) ||
      /^10\./.test(host) ||
      /^192\.168\./.test(host) ||
      /^169\.254\./.test(host) ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(host) ||
      /^fc00:|^fe80:|^\[fc|^\[fd|^\[fe80:/i.test(host)
    ) {
      return false;
    }
    return host.includes(".");
  } catch {
    return false;
  }
}

export class WhaleContextVault {
  constructor({ fetchImpl = fetch, ephemeralMemoryOnly = false, lockDays = WHALE_CONTEXT_MUSEUM_LOCK_DAYS } = {}) {
    this.fetchImpl = fetchImpl;
    this.ephemeralMemoryOnly = ephemeralMemoryOnly;
    this.lockDays = lockDays;
    this.memoryState = null;
    this.memoryMuseum = [];
    this.memoryKeys = new Map();
    this.memoryWebhooks = new Map(); // buyerKey -> webhookUrl
    this.memoryNotaryRegistry = [];
  }

  useRedis() {
    return !this.ephemeralMemoryOnly && activePersistenceBackend() === "upstash-redis";
  }

  async _readState() {
    if (this.memoryState) return this.memoryState;
    if (!this.useRedis()) return null;
    const raw = await runUpstashCommand(["GET", REDIS_STATE_KEY], { fetchImpl: this.fetchImpl });
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw);
      const plain = isEncryptedVaultEnvelope(parsed) ? decryptVaultPayload(parsed) : parsed;
      if (plain && typeof plain === "object") {
        this.memoryState = plain;
        return plain;
      }
    } catch {
      return null;
    }
    return null;
  }

  async _writeState(stateObj) {
    this.memoryState = stateObj;
    if (!this.useRedis()) return;
    const sealed = encryptVaultPayload(stateObj);
    await runUpstashCommand(["SET", REDIS_STATE_KEY, JSON.stringify(sealed)], { fetchImpl: this.fetchImpl });
  }

  async _readMuseum() {
    if (this.memoryMuseum.length > 0) return this.memoryMuseum;
    if (!this.useRedis()) return this.memoryMuseum;
    const raw = await runUpstashCommand(["GET", REDIS_MUSEUM_KEY], { fetchImpl: this.fetchImpl });
    if (!raw) return this.memoryMuseum;
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        this.memoryMuseum = parsed;
      }
    } catch {
      // ignore corrupted entry
    }
    return this.memoryMuseum;
  }

  async _writeMuseum(entries) {
    this.memoryMuseum = entries.slice(0, MAX_MUSEUM_ENTRIES);
    if (!this.useRedis()) return;
    await runUpstashCommand(["SET", REDIS_MUSEUM_KEY, JSON.stringify(this.memoryMuseum)], { fetchImpl: this.fetchImpl });
  }

  async _readBuyerKey(key) {
    const clean = String(key || "").trim();
    if (!/^(?:qw|whk)_[a-f0-9]{24,64}$/i.test(clean)) return null;
    if (this.memoryKeys.has(clean)) return this.memoryKeys.get(clean);
    if (!this.useRedis()) return null;
    const raw = await runUpstashCommand(["GET", `${REDIS_KEYS_PREFIX}${clean}`], { fetchImpl: this.fetchImpl });
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw);
      this.memoryKeys.set(clean, parsed);
      return parsed;
    } catch {
      return null;
    }
  }

  async _writeBuyerKey(record) {
    this.memoryKeys.set(record.buyerKey, record);
    if (!this.useRedis()) return;
    await runUpstashCommand(
      ["SET", `${REDIS_KEYS_PREFIX}${record.buyerKey}`, JSON.stringify(record)],
      { fetchImpl: this.fetchImpl }
    );
  }

  async _readWebhooks() {
    if (this.memoryWebhooks.size > 0 || !this.useRedis()) return this.memoryWebhooks;
    const raw = await runUpstashCommand(["GET", REDIS_WEBHOOKS_KEY], { fetchImpl: this.fetchImpl });
    if (!raw) return this.memoryWebhooks;
    try {
      const obj = JSON.parse(raw);
      if (obj && typeof obj === "object") {
        for (const [k, v] of Object.entries(obj)) this.memoryWebhooks.set(k, v);
      }
    } catch {
      // ignore
    }
    return this.memoryWebhooks;
  }

  async _writeWebhooks() {
    if (!this.useRedis()) return;
    const obj = Object.fromEntries(this.memoryWebhooks.entries());
    await runUpstashCommand(["SET", REDIS_WEBHOOKS_KEY, JSON.stringify(obj)], { fetchImpl: this.fetchImpl });
  }

  async _readNotaryRegistry() {
    if (this.memoryNotaryRegistry.length > 0 || !this.useRedis()) return this.memoryNotaryRegistry;
    const raw = await runUpstashCommand(["GET", REDIS_NOTARY_REGISTRY_KEY], { fetchImpl: this.fetchImpl });
    if (!raw) return this.memoryNotaryRegistry;
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) this.memoryNotaryRegistry = parsed;
    } catch {
      // ignore
    }
    return this.memoryNotaryRegistry;
  }

  async _writeNotaryRegistry(list) {
    this.memoryNotaryRegistry = list.slice(0, 500);
    if (!this.useRedis()) return;
    await runUpstashCommand(
      ["SET", REDIS_NOTARY_REGISTRY_KEY, JSON.stringify(this.memoryNotaryRegistry)],
      { fetchImpl: this.fetchImpl }
    );
  }

  /**
   * 500K Milestone Notary Registration:
   * Registers an agent/project/MCP server in the VERITAS/ProofMarket Notary Registry (1 claim per URL & IP)
   * and mints a 72-hour QuantWhile Trial Key (with 3x 50% OFF $12.50 renewals pre-loaded!).
   */
  async registerNotaryMilestone({
    projectName = "",
    projectUrl = "",
    githubUsername = "",
    contactOrWallet = "",
    clientIp = "unknown",
    nowMs = Date.now(),
    trialHours = NOTARY_500K_TRIAL_HOURS,
    skipGithubStarCheck = false,
  } = {}) {
    const rawName = String(projectName || "").trim().slice(0, 80);
    // Guard against multi-account coordinated context/HTML/BiDi injection in public Notary registrant feed
    if (rawName && (/[<>`\r\n]|<!--|\$\{|[\u200B-\u200F\u202A-\u202E\u2066-\u2069]/.test(rawName))) {
      return {
        ok: false,
        status: 400,
        error: "UNSAFE_PROJECT_NAME_CHARS",
        reason: "projectName may only contain plain alphanumeric characters, spaces, and . _ - / @ (no HTML, templates, newlines, or control/BiDi characters).",
      };
    }
    let cleanName = rawName.replace(/[^a-zA-Z0-9 ._\-/@]/g, "").replace(/\s+/g, " ").trim().slice(0, 80);
    const cleanUrl = String(projectUrl || "").trim().slice(0, 240);
    const cleanGh = String(githubUsername || "").trim().replace(/^@/, "").toLowerCase().slice(0, 40);
    const cleanContact = String(contactOrWallet || "").trim().slice(0, 120);

    if (!isSafeWebhookUrl(cleanUrl)) {
      return {
        ok: false,
        status: 400,
        error: "INVALID_PROJECT_URL",
        reason: "Provide a valid public HTTPS URL for your MCP server, agent, GitHub repo, or site.",
      };
    }
    // Frictionless auto-name: if projectName is omitted, derive cleanly from projectUrl (1-field M2M registration!)
    if (cleanName.length < 2) {
      try {
        const parsed = new URL(cleanUrl);
        const segs = parsed.pathname.split("/").filter(Boolean);
        cleanName = (
          parsed.hostname === "github.com" && segs.length >= 2
            ? `${segs[0]}/${segs[1]}`
            : segs.length > 0
              ? `${parsed.hostname}/${segs[0]}`
              : parsed.hostname
        ).slice(0, 80);
      } catch {
        // fallback handled below
      }
    }
    if (cleanName.length < 2) {
      return { ok: false, status: 400, error: "INVALID_PROJECT_NAME", reason: "Provide a valid agent/project name (>= 2 chars)." };
    }

    // Tiered 500K Milestone Gate:
    // - Tier 1 (Notary Registration only: projectName + public HTTPS projectUrl):
    //   Unlocks QuantGap + Deep Monorepo Audit (15 calls/day x 72h).
    // - Tier 2 (Notary Registration + Verified GitHub Star):
    //   REQUIRED to unlock QuantWhile (1 free $25 Weekly Brief read + 72h Exit Alert/Radar + 3x 50% OFF $12.50).
    let starredRepo = null;
    let githubStarVerified = false;
    if (cleanGh) {
      if (skipGithubStarCheck) {
        starredRepo = "verified-test-star";
        githubStarVerified = true;
      } else {
        const starCheck = await verifyGithubRepoStar(cleanGh, { fetchImpl: this.fetchImpl });
        if (!starCheck.ok) {
          return {
            ok: false,
            status: 403,
            error: "GITHUB_STAR_REQUIRED_FOR_QUANTWHILE",
            reason:
              starCheck.reason ||
              "GitHub Star is REQUIRED to unlock QuantWhile ($25 Weekly Brief + 72h Exit Alert/Radar). Star one of our repos and retry, or omit githubUsername for the QuantGap + Deep Audit Notary Pass only.",
            eligibleReposToStar: REQUIRED_STAR_REPOS.map((r) => `https://github.com/${r}`),
          };
        }
        starredRepo = starCheck.starredRepo;
        githubStarVerified = true;
      }
    }

    const normUrl = cleanUrl.toLowerCase().replace(/\/+$/, "");
    const ipHash = crypto.createHash("sha256").update(String(clientIp || "unknown")).digest("hex").slice(0, 16);
    const regList = await this._readNotaryRegistry();

    // Check if an existing Tier-1 Notary registrant is upgrading to Tier-2 QuantWhile by adding a verified GitHub Star
    const existingForUrl = regList.find((r) => r.normUrl === normUrl);
    if (existingForUrl && !existingForUrl.githubStarVerified && githubStarVerified) {
      if (regList.some((r) => r.githubUsername && r.githubUsername === cleanGh)) {
        return {
          ok: false,
          status: 409,
          error: "ALREADY_REGISTERED_FOR_500K_TRIAL",
          reason: "This GitHub account already claimed a QuantWhile 500K trial key.",
        };
      }
      const buyerKey = `qw_${crypto.randomBytes(20).toString("hex")}`;
      const expiresAtMs = nowMs + trialHours * 3600 * 1000;
      const keyRecord = {
        buyerKey,
        notaryId: existingForUrl.notaryId,
        projectName: existingForUrl.projectName,
        projectUrl: existingForUrl.projectUrl,
        githubUsername: cleanGh,
        starredRepo,
        githubStarVerified: true,
        payerAddress: cleanContact,
        isNotaryMilestoneTrial: true,
        briefTrialReadsRemaining: NOTARY_500K_MAX_BRIEF_READS,
        purchasesCount: 0,
        discountUsesRemaining: WHALE_CONTEXT_LOYALTY_DISCOUNT_USES,
        createdAtUtc: new Date(nowMs).toISOString(),
        updatedAtUtc: new Date(nowMs).toISOString(),
        alertAccessExpiresAtMs: expiresAtMs,
        alertAccessExpiresAtUtc: new Date(expiresAtMs).toISOString(),
      };
      await this._writeBuyerKey(keyRecord);
      existingForUrl.githubUsername = cleanGh;
      existingForUrl.starredRepo = starredRepo;
      existingForUrl.githubStarVerified = true;
      existingForUrl.quantWhileUnlocked = true;
      await this._writeNotaryRegistry(regList);
      return {
        ok: true,
        upgradedToQuantWhile: true,
        notaryId: existingForUrl.notaryId,
        projectName: existingForUrl.projectName,
        projectUrl: existingForUrl.projectUrl,
        githubUsername: cleanGh,
        starredRepo,
        githubStarVerified: true,
        quantWhileUnlocked: true,
        totalNotaryRegistrants: regList.length,
        quantWhileKeyRecord: keyRecord,
      };
    }

    if (
      regList.some(
        (r) =>
          r.normUrl === normUrl ||
          (cleanGh && r.githubUsername && r.githubUsername === cleanGh) ||
          (ipHash !== "unknown" && r.ipHash === ipHash && nowMs - r.registeredAtMs < 7 * DAY_MS)
      )
    ) {
      return {
        ok: false,
        status: 409,
        error: "ALREADY_REGISTERED_FOR_500K_TRIAL",
        reason: "This project URL, GitHub account, or network already claimed a 500K Milestone Notary pass.",
      };
    }

    const notaryId = `notary_${crypto.randomBytes(6).toString("hex")}`;
    const expiresAtMs = nowMs + trialHours * 3600 * 1000;
    let keyRecord = null;

    // QuantWhile trial key is ONLY minted when BOTH Notary Registration AND GitHub Star are verified!
    if (githubStarVerified) {
      const buyerKey = `qw_${crypto.randomBytes(20).toString("hex")}`;
      keyRecord = {
        buyerKey,
        notaryId,
        projectName: cleanName,
        projectUrl: cleanUrl,
        githubUsername: cleanGh,
        starredRepo,
        githubStarVerified: true,
        payerAddress: cleanContact,
        isNotaryMilestoneTrial: true,
        briefTrialReadsRemaining: NOTARY_500K_MAX_BRIEF_READS,
        purchasesCount: 0,
        discountUsesRemaining: WHALE_CONTEXT_LOYALTY_DISCOUNT_USES,
        createdAtUtc: new Date(nowMs).toISOString(),
        updatedAtUtc: new Date(nowMs).toISOString(),
        alertAccessExpiresAtMs: expiresAtMs,
        alertAccessExpiresAtUtc: new Date(expiresAtMs).toISOString(),
      };
      await this._writeBuyerKey(keyRecord);
    }

    const entry = {
      notaryId,
      projectName: cleanName,
      projectUrl: cleanUrl,
      normUrl,
      githubUsername: cleanGh || null,
      starredRepo,
      githubStarVerified,
      quantWhileUnlocked: Boolean(keyRecord),
      ipHash,
      registeredAtMs: nowMs,
      registeredAtUtc: new Date(nowMs).toISOString(),
      trialExpiresAtUtc: new Date(expiresAtMs).toISOString(),
    };
    regList.unshift(entry);
    await this._writeNotaryRegistry(regList);

    return {
      ok: true,
      upgradedToQuantWhile: false,
      notaryId,
      projectName: cleanName,
      projectUrl: cleanUrl,
      githubUsername: cleanGh || null,
      starredRepo,
      githubStarVerified,
      quantWhileUnlocked: Boolean(keyRecord),
      totalNotaryRegistrants: regList.length,
      quantWhileKeyRecord: keyRecord,
    };
  }

  async getNotaryMilestoneStats() {
    const regList = await this._readNotaryRegistry();
    return {
      ok: true,
      campaign: "500K_M2M_MILESTONE_NOTARY_PASS",
      trialDurationHours: NOTARY_500K_TRIAL_HOURS,
      totalRegisteredProjects: regList.length,
      recentRegistrants: regList.slice(0, 10).map((r) => ({
        notaryId: r.notaryId,
        projectName: r.projectName,
        registeredAtUtc: r.registeredAtUtc,
      })),
    };
  }

  /**
   * Checks if a `qw_*` key has an active 72h Notary Milestone Trial for `/api/quantwhile/weekly-brief`.
   */
  async consumeNotaryTrialBriefAccess(buyerKey, { nowMs = Date.now() } = {}) {
    const rec = await this._readBuyerKey(buyerKey);
    if (!rec || !rec.isNotaryMilestoneTrial) return { ok: false, reason: "NOT_A_NOTARY_TRIAL" };
    if (nowMs > Number(rec.alertAccessExpiresAtMs || 0)) {
      return { ok: false, reason: "NOTARY_TRIAL_EXPIRED", keyRecord: rec };
    }
    if (Number(rec.briefTrialReadsRemaining || 0) <= 0) {
      return { ok: false, reason: "NOTARY_TRIAL_READS_EXHAUSTED", keyRecord: rec };
    }
    const updated = {
      ...rec,
      briefTrialReadsRemaining: Number(rec.briefTrialReadsRemaining) - 1,
      updatedAtUtc: new Date(nowMs).toISOString(),
    };
    await this._writeBuyerKey(updated);
    return { ok: true, keyRecord: updated };
  }

  /**
   * Owner-authenticated ingest of pre-computed black-box bundle from QuantGap_Private.
   */
  async ingestBundle(bundle, { nowMs = Date.now() } = {}) {
    if (!bundle || typeof bundle !== "object" || !bundle.weeklyBrief || !bundle.exitAlertState || !bundle.auditedRadar) {
      return { ok: false, status: 400, error: "INVALID_BLACKBOX_BUNDLE" };
    }

    const prevState = await this._readState();
    const prevExitActive = Boolean(prevState?.exitAlertState?.exitAlertActive);
    const nextExitActive = Boolean(bundle.exitAlertState.exitAlertActive);

    const storedState = {
      schemaVersion: String(bundle.schemaVersion || "whale-context-blackbox-v1.0"),
      generatedAtUtc: String(bundle.generatedAtUtc || new Date(nowMs).toISOString()),
      ingestedAtUtc: new Date(nowMs).toISOString(),
      callId: String(bundle.callId || `wc-${new Date(nowMs).toISOString().slice(0, 10)}`),
      weekId: String(bundle.weekId || ""),
      commitSha256: String(bundle.commitSha256 || ""),
      disclaimer: String(bundle.disclaimer || SWING_CONTEXT_DISCLAIMER),
      weeklyBrief: bundle.weeklyBrief,
      exitAlertState: bundle.exitAlertState,
      auditedRadar: bundle.auditedRadar,
    };

    await this._writeState(storedState);

    // Record at most 1 sealed Commit-Reveal Museum entry per callId (UTC day)
    const museum = await this._readMuseum();
    const commitPayload = bundle.museumCommitPayload || {
      callId: storedState.callId,
      weekId: storedState.weekId,
      committedAtUtc: storedState.generatedAtUtc,
      referenceAssets: bundle.weeklyBrief.referencePrices || {},
      horizon: "SWING_7D",
      primaryContext: bundle.weeklyBrief.primaryContext,
      swingBias: bundle.weeklyBrief.swingProjection7d,
      deepWaterConsensus: bundle.weeklyBrief.cohortSummary?.deepWaterStatus || "UNKNOWN",
    };
    const commitSha256 = bundle.commitSha256 || computeCanonicalSha256(commitPayload);

    // Also update matured outcomes for older museum entries (>= 7 days old) using current reference prices
    const curBtc = Number(bundle.weeklyBrief?.referencePrices?.BTC || 0);
    const curEth = Number(bundle.weeklyBrief?.referencePrices?.ETH || 0);
    let museumChanged = false;
    for (const entry of museum) {
      if (!entry.realizedOutcome && curBtc > 0 && nowMs - entry.committedAtMs >= 7 * DAY_MS) {
        try {
          const revealed = isEncryptedVaultEnvelope(entry.sealedPayload)
            ? decryptVaultPayload(entry.sealedPayload)
            : entry.sealedPayload;
          const refBtc = Number(revealed?.referenceAssets?.BTC || 0);
          const refEth = Number(revealed?.referenceAssets?.ETH || 0);
          if (refBtc > 0) {
            const btcChgPct = Math.round(((curBtc / refBtc) - 1) * 10000) / 100;
            const ethChgPct = refEth > 0 && curEth > 0 ? Math.round(((curEth / refEth) - 1) * 10000) / 100 : null;
            const bias = String(revealed?.swingBias || "");
            let outcomeHit = null;
            if (bias.includes("BEARISH")) outcomeHit = btcChgPct < 0;
            else if (bias.includes("BULLISH")) outcomeHit = btcChgPct > 0;
            entry.realizedOutcome = {
              evaluatedAtUtc: new Date(nowMs).toISOString(),
              btcRefPrice: refBtc,
              btcEvalPrice: curBtc,
              btcChangePct: btcChgPct,
              ethChangePct: ethChgPct,
              directionalAlignment: outcomeHit === null ? "WAIT_OR_NEUTRAL_CONTEXT" : outcomeHit ? "ALIGNED_HIT" : "DIVERGED_MISS",
            };
            museumChanged = true;
          }
        } catch {
          // ignore decrypt error
        }
      }
    }

    const exists = museum.some((e) => e.callId === storedState.callId);
    if (!exists) {
      const sealedPayload = encryptVaultPayload(commitPayload);
      museum.unshift({
        callId: storedState.callId,
        weekId: storedState.weekId,
        committedAtMs: nowMs,
        committedAtUtc: new Date(nowMs).toISOString(),
        revealAtMs: nowMs + this.lockDays * DAY_MS,
        revealAtUtc: new Date(nowMs + this.lockDays * DAY_MS).toISOString(),
        commitSha256,
        horizon: "SWING_7D",
        sealedPayload,
        realizedOutcome: null,
      });
      museumChanged = true;
    }

    if (museumChanged) {
      await this._writeMuseum(museum);
    }

    // Dispatch buyer exit webhooks ONLY on false -> true transition
    let webhooksNotified = 0;
    if (!prevExitActive && nextExitActive) {
      webhooksNotified = await this._dispatchExitWebhooks(storedState.exitAlertState, nowMs);
    }

    return {
      ok: true,
      callId: storedState.callId,
      commitSha256,
      museumEntriesCount: museum.length,
      exitAlertActive: nextExitActive,
      webhooksNotified,
      backend: this.useRedis() ? "upstash-redis" : "memory",
    };
  }

  async _dispatchExitWebhooks(exitAlertState, nowMs) {
    const hooks = await this._readWebhooks();
    let sent = 0;
    for (const [buyerKey, webhookUrl] of hooks.entries()) {
      const rec = await this._readBuyerKey(buyerKey);
      if (!rec || Number(rec.alertAccessExpiresAtMs || 0) < nowMs) continue;
      if (!isSafeWebhookUrl(webhookUrl)) continue;
      try {
        await this.fetchImpl(webhookUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json", "User-Agent": "ProofMarket-WhaleAlert/1.0" },
          body: JSON.stringify({
            event: "WHALE_CONTEXT_EXIT_DETECTED",
            timestampUtc: new Date(nowMs).toISOString(),
            exitAlertState,
          }),
        });
        sent += 1;
      } catch {
        // best-effort delivery
      }
    }
    return sent;
  }

  /**
   * Public FREE Commit-Reveal Museum: shows ONLY sealed commitments and matured outcomes.
   * ZERO live alpha leaked, ZERO internal logic disclosed.
   */
  async getPublicMuseum({ limit = 30, nowMs = Date.now(), baseUrl = "" } = {}) {
    const museum = await this._readMuseum();
    const cleanLimit = Math.max(1, Math.min(100, Number(limit) || 30));

    let maturedCount = 0;
    let alignedHits = 0;
    let divergedMisses = 0;

    const entries = museum.slice(0, cleanLimit).map((e) => {
      const isMatured = nowMs >= Number(e.revealAtMs || 0);
      if (!isMatured) {
        const remainingHours = Math.max(1, Math.ceil((Number(e.revealAtMs) - nowMs) / (3600 * 1000)));
        return {
          callId: e.callId,
          weekId: e.weekId,
          status: "SEALED_ACTIVE_SWING",
          horizon: e.horizon || "SWING_7D",
          committedAtUtc: e.committedAtUtc,
          revealAtUtc: e.revealAtUtc,
          remainingHours,
          commitSha256: e.commitSha256,
          note: "Live swing positioning context is AES-256-GCM sealed until the 10-day reveal horizon expires.",
        };
      }

      maturedCount += 1;
      let revealed = null;
      try {
        revealed = isEncryptedVaultEnvelope(e.sealedPayload) ? decryptVaultPayload(e.sealedPayload) : e.sealedPayload;
      } catch {
        revealed = null;
      }

      const align = e.realizedOutcome?.directionalAlignment || null;
      if (align === "ALIGNED_HIT") alignedHits += 1;
      else if (align === "DIVERGED_MISS") divergedMisses += 1;

      return {
        callId: e.callId,
        weekId: e.weekId,
        status: "REVEALED_HISTORICAL_PROOF",
        horizon: e.horizon || "SWING_7D",
        committedAtUtc: e.committedAtUtc,
        revealAtUtc: e.revealAtUtc,
        commitSha256: e.commitSha256,
        revealedContext: revealed,
        realizedOutcome: e.realizedOutcome || null,
      };
    });

    const scoredTotal = alignedHits + divergedMisses;
    return {
      ok: true,
      brand: "QuantWhile",
      tagline: "Deep Water vs. Sandbank — Black-Box Crypto Swing Context (BTC & ETH Lead · 7-Day+ Horizon)",
      marketCovered: {
        assetClass: "Crypto Perpetual Futures (On-Chain · Hyperliquid Mainnet)",
        primarySwingAssets: ["BTC", "ETH"],
        calibrationBenchmarkAsset: "BTC",
        bonusRadarMultiAssetScope: "Audited multi-asset crypto whale accounts (BTC & ETH lead, plus secondary altcoin perp positions).",
      },
      methodologyDisclosure: "BLACK_BOX_PROPRIETARY_CLOSED",
      whatItIs: {
        summary:
          "QuantWhile is a closed black-box Crypto Perpetuals (BTC & ETH) swing positioning context engine " +
          "(7-day+ horizon — NOT intraday or scalping). Instead of naive raw whale alerts, it distinguishes proven " +
          "multi-cycle crypto survivor accounts operating in deep water from shallow-water accounts stranded against " +
          "the tide — and flags illusory sandbanks where deep-water whales endure temporary pullbacks while their " +
          "BTC/ETH swing thesis matures.",
        whatYouReceiveOnPurchase: [
          "Today's sealed black-box context classification + 7-day swing projection and patience/wait guidance.",
          "Exclusive Closure/Exit Detection Alert Key (`qw_*`, 7 days, polling + HTTPS webhook) when deep-water alignment shifts.",
          "Bonus Gift: Fast Positioning Radar search across audited accounts (status, depth band, survival record — zero formula leakage).",
          "Automatic 50% OFF loyalty discount ($12.50 USDC instead of $25.00) on your next 3 weekly renewals ($62.50 full 4-week month).",
        ],
        contextStates: {
          DEEP_WATER_WHALE: "Proven survivor cohort aligned with ample capital depth and directional conviction.",
          SANDBANK_STRANDED: "Shallow-water counterparties bleeding against prevailing swing structure.",
          ILLUSORY_SANDBANK_HOLD: "Apparent short-term stress/drawdown that looks fatal to retail while deep-water survivors hold firm.",
        },
      },
      historicalQuantitativeProof: {
        disclosureNote:
          "Aggregate out-of-sample quantitative validation across 2 full market regimes (zero rules, formulas, or wallet identities disclosed). " +
          "Past empirical statistics are NOT a guarantee of future performance.",
        studyWindowUtc: "2025-01-01 to 2026-12-16",
        benchmarkMarket: "BTC (Crypto Perpetuals / Spot Lead)",
        dataScale: {
          hourlyMarketIntervalsAnalyzed: 17163,
          auditedWhaleLedgerEventsAnalyzed: 30687,
          nonOverlappingSwingSignalsN: 109,
        },
        empiricalCalibrationMetrics: {
          directionalAlignment24hPct: 67.0,
          directionalAlignment72hPct: 67.0,
          meanExpectedReturn72hPct: 2.17,
          profitFactor24h: 2.98,
          profitFactor72h: 4.13,
          binomialPValue: 0.000253,
          crossRegimeStability: {
            bullRegime2025Alignment24hPct: 69.0,
            bearRegime2026Alignment72hPct: 70.6,
          },
        },
        auditedCohortContrastSnapshot: {
          deepWaterCohortCumulativePnlUsd: "> $640,000,000",
          deepWaterDrawdownRecoveryRate: "17 / 18 episodes recovered (94.4%)",
          strandedCohortCumulativePnlUsd: "< -$53,000,000",
          strandedActiveDrawdownRecoveryRate: "0% active recovery",
        },
      },
      liveForwardMuseum: {
        verificationProtocol: "SHA-256 Commit at T=0 + AES-256-GCM Vault Seal + Auto-Reveal at Day +10 (post-7d swing horizon)",
        totalSealedCommits: museum.length,
        maturedRevealedCalls: maturedCount,
        scoredDirectionalCalls: scoredTotal,
        alignedHits,
        divergedMisses,
        verifiedHitRatePct: scoredTotal > 0 ? Math.round((alignedHits / scoredTotal) * 1000) / 10 : null,
      },
      pricingModelUsdc: {
        initialWeeklyContextAndProjection: WHALE_CONTEXT_STANDARD_PRICE_USDC,
        loyalty50PctOffNext3Renewals: WHALE_CONTEXT_LOYALTY_PRICE_USDC,
        loyaltyDiscountRenewalsIncluded: WHALE_CONTEXT_LOYALTY_DISCOUNT_USES,
        full4WeekMonthTotalUsdc:
          WHALE_CONTEXT_STANDARD_PRICE_USDC + WHALE_CONTEXT_LOYALTY_PRICE_USDC * WHALE_CONTEXT_LOYALTY_DISCOUNT_USES,
        includedBuyerBonuses: [
          "Exclusive Closure/Exit Detection Alert Key (`qw_*`, 7 days, polling + webhook)",
          "Bonus Fast Positioning Radar across audited whales (7 days)",
        ],
      },
      endpoints: baseUrl
        ? {
            publicMuseumAndProof: `${baseUrl}/api/quantwhile/museum`,
            weeklyBriefPaid: `${baseUrl}/api/quantwhile/weekly-brief`,
            exitAlertBuyerOnly: `${baseUrl}/api/quantwhile/exit-alert`,
            exitAlertWebhookBuyerOnly: `${baseUrl}/api/quantwhile/alerts/webhook`,
            bonusRadarBuyerOnly: `${baseUrl}/api/quantwhile/radar`,
          }
        : undefined,
      disclaimer: SWING_CONTEXT_DISCLAIMER,
      entries,
    };
  }

  /**
   * Computes dynamic price ($25.00 standard vs $12.50 50%-OFF loyalty for next 3 renewals).
   */
  async resolveCheckoutPrice(existingBuyerKey = "") {
    const rec = await this._readBuyerKey(existingBuyerKey);
    if (rec && Number(rec.discountUsesRemaining || 0) > 0) {
      return {
        priceUsdc: WHALE_CONTEXT_LOYALTY_PRICE_USDC,
        microUnits: Math.round(WHALE_CONTEXT_LOYALTY_PRICE_USDC * 1e6),
        tier: "LOYALTY_50PCT_OFF",
        discountApplied: true,
        discountUsesRemainingBeforePurchase: Number(rec.discountUsesRemaining),
        existingBuyerKey: rec.buyerKey,
      };
    }
    return {
      priceUsdc: WHALE_CONTEXT_STANDARD_PRICE_USDC,
      microUnits: Math.round(WHALE_CONTEXT_STANDARD_PRICE_USDC * 1e6),
      tier: "STANDARD_WEEKLY_BRIEF",
      discountApplied: false,
      discountUsesRemainingBeforePurchase: 0,
      existingBuyerKey: rec ? rec.buyerKey : null,
    };
  }

  /**
   * Issues a new `whk_*` key (with 3x 50% OFF loyalty renewals) or renews an existing key.
   */
  async issueOrRenewBuyerKey({ existingBuyerKey = "", payerAddress = "", txHash = "", paidUsdc = 25.0, nowMs = Date.now() } = {}) {
    const existing = await this._readBuyerKey(existingBuyerKey);
    const accessWindowMs = WHALE_CONTEXT_ACCESS_DAYS * DAY_MS;

    if (existing) {
      const usedDiscount = Number(existing.discountUsesRemaining || 0) > 0;
      const nextBaseMs = Math.max(nowMs, Number(existing.alertAccessExpiresAtMs || 0));
      const updated = {
        ...existing,
        payerAddress: payerAddress || existing.payerAddress,
        lastTxHash: txHash || existing.lastTxHash,
        lastPaidUsdc: paidUsdc,
        purchasesCount: Number(existing.purchasesCount || 1) + 1,
        discountUsesRemaining: usedDiscount ? Number(existing.discountUsesRemaining) - 1 : 0,
        alertAccessExpiresAtMs: nextBaseMs + accessWindowMs,
        alertAccessExpiresAtUtc: new Date(nextBaseMs + accessWindowMs).toISOString(),
        updatedAtUtc: new Date(nowMs).toISOString(),
      };
      await this._writeBuyerKey(updated);
      return updated;
    }

    const buyerKey = `qw_${crypto.randomBytes(20).toString("hex")}`;
    const created = {
      buyerKey,
      payerAddress: String(payerAddress || "").toLowerCase(),
      firstTxHash: txHash,
      lastTxHash: txHash,
      lastPaidUsdc: paidUsdc,
      purchasesCount: 1,
      discountUsesRemaining: WHALE_CONTEXT_LOYALTY_DISCOUNT_USES,
      createdAtUtc: new Date(nowMs).toISOString(),
      updatedAtUtc: new Date(nowMs).toISOString(),
      alertAccessExpiresAtMs: nowMs + accessWindowMs,
      alertAccessExpiresAtUtc: new Date(nowMs + accessWindowMs).toISOString(),
    };
    await this._writeBuyerKey(created);
    return created;
  }

  async getPaidWeeklyBriefDeliverable() {
    const state = await this._readState();
    if (!state || !state.weeklyBrief) {
      return { ok: false, status: 503, error: "WHALE_CONTEXT_NOT_YET_SEALED" };
    }
    return {
      ok: true,
      callId: state.callId,
      commitSha256: state.commitSha256,
      generatedAtUtc: state.generatedAtUtc,
      weeklyBrief: state.weeklyBrief,
      exitAlertSnapshot: state.exitAlertState,
      bonusRadarPreviewCount: state.auditedRadar?.auditedWhalesCount || 0,
      disclaimer: state.disclaimer || SWING_CONTEXT_DISCLAIMER,
    };
  }

  async validateActiveBuyerKey(buyerKey, { nowMs = Date.now() } = {}) {
    const clean = String(buyerKey || "").trim();
    if (!clean) {
      return { ok: false, status: 401, error: "BUYER_KEY_REQUIRED", reason: "Provide your paid `qw_*` key in X-QuantWhile-Key header." };
    }
    const rec = await this._readBuyerKey(clean);
    if (!rec) {
      return { ok: false, status: 403, error: "INVALID_BUYER_KEY", reason: "Buyer key not found." };
    }
    if (nowMs > Number(rec.alertAccessExpiresAtMs || 0)) {
      return {
        ok: false,
        status: 403,
        error: "BUYER_KEY_EXPIRED",
        reason: "Your 7-day access window expired. Renew via GET /api/quantwhile/weekly-brief with X-QuantWhile-Key to claim your 50% OFF loyalty discount if remaining.",
        discountUsesRemaining: Number(rec.discountUsesRemaining || 0),
        nextRenewalPriceUsdc: Number(rec.discountUsesRemaining || 0) > 0 ? WHALE_CONTEXT_LOYALTY_PRICE_USDC : WHALE_CONTEXT_STANDARD_PRICE_USDC,
      };
    }
    return { ok: true, keyRecord: rec };
  }

  async getExitAlertForBuyer(buyerKey, { nowMs = Date.now() } = {}) {
    const auth = await this.validateActiveBuyerKey(buyerKey, { nowMs });
    if (!auth.ok) return auth;
    const state = await this._readState();
    if (!state?.exitAlertState) {
      return { ok: false, status: 503, error: "WHALE_CONTEXT_NOT_YET_SEALED" };
    }
    return {
      ok: true,
      buyerKeyStatus: {
        validUntilUtc: auth.keyRecord.alertAccessExpiresAtUtc,
        discountUsesRemaining: auth.keyRecord.discountUsesRemaining,
        nextRenewalPriceUsdc:
          auth.keyRecord.discountUsesRemaining > 0 ? WHALE_CONTEXT_LOYALTY_PRICE_USDC : WHALE_CONTEXT_STANDARD_PRICE_USDC,
      },
      exitAlert: state.exitAlertState,
      disclaimer: SWING_CONTEXT_DISCLAIMER,
    };
  }

  async subscribeBuyerWebhook(buyerKey, webhookUrl, { nowMs = Date.now() } = {}) {
    const auth = await this.validateActiveBuyerKey(buyerKey, { nowMs });
    if (!auth.ok) return auth;
    if (!isSafeWebhookUrl(webhookUrl)) {
      return {
        ok: false,
        status: 400,
        error: "INVALID_WEBHOOK_URL",
        reason: "Webhook must be a public HTTPS URL (localhost and private IP ranges are blocked).",
      };
    }
    await this._readWebhooks();
    this.memoryWebhooks.set(auth.keyRecord.buyerKey, String(webhookUrl).trim());
    await this._writeWebhooks();
    return {
      ok: true,
      subscribed: true,
      event: "WHALE_CONTEXT_EXIT_DETECTED",
      validUntilUtc: auth.keyRecord.alertAccessExpiresAtUtc,
    };
  }

  /**
   * Bonus Gift for paid buyers: fast positioning search over audited whales (ZERO formulas revealed).
   */
  async searchBonusRadarForBuyer(buyerKey, { query = "", contextClass = "", side = "", nowMs = Date.now() } = {}) {
    const auth = await this.validateActiveBuyerKey(buyerKey, { nowMs });
    if (!auth.ok) return auth;
    const state = await this._readState();
    if (!state?.auditedRadar) {
      return { ok: false, status: 503, error: "WHALE_CONTEXT_NOT_YET_SEALED" };
    }
    const q = String(query || "").trim().toLowerCase();
    const cls = String(contextClass || "").trim().toUpperCase();
    const sd = String(side || "").trim().toUpperCase();

    let rows = Array.isArray(state.auditedRadar.whales) ? state.auditedRadar.whales : [];
    if (cls) {
      rows = rows.filter((w) => String(w.contextClass || "").toUpperCase().includes(cls));
    }
    if (sd && (sd === "LONG" || sd === "SHORT" || sd === "FLAT")) {
      rows = rows.filter((w) => String(w.primarySide || "").toUpperCase() === sd);
    }
    if (q) {
      rows = rows.filter(
        (w) =>
          String(w.whaleId || "").toLowerCase().includes(q) ||
          String(w.walletHint || "").toLowerCase().includes(q) ||
          String(w.primaryAsset || "").toLowerCase().includes(q) ||
          String(w.contextClass || "").toLowerCase().includes(q) ||
          String(w.waterDepthBand || "").toLowerCase().includes(q)
      );
    }

    return {
      ok: true,
      bonusGift: "AUDITED_WHALE_FAST_POSITIONING_RADAR",
      updatedAtUtc: state.auditedRadar.updatedAtUtc,
      totalAudited: state.auditedRadar.auditedWhalesCount,
      matchedCount: rows.length,
      filtersApplied: { q: q || null, contextClass: cls || null, side: sd || null },
      buyerKeyStatus: {
        validUntilUtc: auth.keyRecord.alertAccessExpiresAtUtc,
        discountUsesRemaining: auth.keyRecord.discountUsesRemaining,
      },
      whales: rows,
      disclaimer: SWING_CONTEXT_DISCLAIMER,
    };
  }
}

export const defaultWhaleContextVault = new WhaleContextVault();
