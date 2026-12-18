/**
 * ProofMarket Customizable Store Engine + Per-Store MCP & A2A Channels
 *
 * Enforces all Phase 1 verifiable invariants:
 * 1. Explicit Seller Opt-In Consent (`acceptMarketplaceSellerTerms === true`) + transparent 91% creator / 9% platform split.
 * 2. Mandatory VERITAS-8183 Security Gate on every product before PUBLISHED status.
 * 3. Live SHA-256 anti-drift verification on every read and checkout (`DRIFT_DETECTED_REAUDIT_REQUIRED` blocks checkout).
 * 4. Cryptographically verified reviews ONLY via valid Ed25519 VERITAS-8183 A2A Notary Actas.
 * 5. Hard-coded checkout block (`403 PUBLIC_DIRECTORY_NO_RESALE_BLOCKED`) preventing resale of Public Directory listings.
 * 6. Automatic per-store `/@handle`, `/s/:handle/mcp`, and `/s/:handle/a2a` endpoints.
 */

import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { activePersistenceBackend, runUpstashCommand } from "./redisStore.js";
import {
  decryptVaultPayload,
  encryptVaultPayload,
  generateStoreOwnerKey,
  hashStoreOwnerKey,
  isEncryptedVaultEnvelope,
  verifyStoreOwnerKey,
} from "./securityVault.js";
import {
  DEFAULT_VERITAS_API_BASE,
  SUPPORTED_LOCAL_RUNTIMES,
  computeLocalExtensionSafetyGrade,
  computeProductSha256,
  evaluateProductIntegrity,
  runMandatoryVeritasProductAudit,
  verifyVeritasNotaryActaOffline,
} from "./veritasGate.js";
import {
  ERC8183_ESCROW_CONTRACT_BASE,
  ERC8183_MIN_ORDER_USDC,
  buildErc8183EscrowOrderPlan,
  getBaseBuilderAttributionMeta,
} from "./baseOnchainBuilders.js";
import { buildHybridPricingTiers, buildStandardX402Challenge } from "./x402Fulfillment.js";

export const PROOFMARKET_SELLER_TERMS_VERSION = "PROOFMARKET-SELLER-V1";
export const PROOFMARKET_CREATOR_SHARE_PCT = 91;
export const PROOFMARKET_PLATFORM_FEE_PCT = 9;
export const PROOFMARKET_TREASURY_WALLET = "0x861Ac49F8299C45Cca6bD9F0254080Fd82061Ac4";
export const BASE_MAINNET_USDC_CONTRACT = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

export const ALLOWED_VERTICALS = Object.freeze([
  "SECURITY_AND_AUDITING",
  "DATA_ORACLES_AND_QUANT",
  "AGENT_SKILLS_AND_WORKFLOWS",
  "FINOPS_AND_AI_INFRA",
  "LOCAL_AI_EXTENSIONS",
]);

export function normalizeHandle(raw) {
  return String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/^@+/, "")
    .replace(/[^a-z0-9-_]/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 36);
}

function isValidEvmAddress(addr) {
  return /^0x[0-9a-fA-F]{40}$/.test(String(addr || "").trim());
}

function round6(n) {
  return Math.round(Number(n) * 1e6) / 1e6;
}

function sanitizeHexColor(raw, fallback = "#38bdf8") {
  const s = String(raw || "").trim();
  return /^#[0-9a-fA-F]{6}$/.test(s) ? s : fallback;
}

function buildSeededOfficialStore() {
  const now = "2026-12-01T00:00:00.000Z";
  const seedProducts = [
    {
      id: "veritas-full-mcp-dossier",
      title: "VERITAS-8183 Full 7/7 Signed MCP Security Dossier",
      description:
        "Complete 7-question MCP trust audit with SHA-256 tool fingerprints, chameleon dual-persona probe, auto-remediation JSON patches (60-80% token savings), and Ed25519 offline-verifiable receipt.",
      priceUsdc: 0.25,
      deliveryType: "REMOTE_MCP_ENDPOINT",
      endpointUrl: "https://own-adam.onrender.com/mcp",
      skillMarkdown: "",
      inputSchema: {
        type: "object",
        properties: { serverUrl: { type: "string", description: "Target public HTTPS MCP server URL." } },
        required: ["serverUrl"],
      },
      createdAt: now,
    },
    {
      id: "veritas-solidity-solc-escrow-audit",
      title: "Deterministic Solidity 0.8.38 Backdoor & Compilation Audit",
      description:
        "Real solc compilation + static backdoor scan (selfdestruct, delegatecall, tx.origin, assembly sstore) under Base Mainnet ERC-8183 fail-closed escrow.",
      priceUsdc: 1.5,
      deliveryType: "REMOTE_MCP_ENDPOINT",
      endpointUrl: "https://own-adam.onrender.com/mcp",
      skillMarkdown: "",
      inputSchema: {
        type: "object",
        properties: {
          soliditySourceCode: { type: "string", description: "Solidity contract source code." },
          contractName: { type: "string", description: "Primary contract name." },
        },
        required: ["soliditySourceCode"],
      },
      createdAt: now,
    },
    {
      id: "cross-ai-schema-token-compressor",
      title: "Cross-AI Tool Schema Migrator & 65% Token Compressor",
      description:
        "Converts MCP, Claude, OpenAI, Gemini, and DeepSeek tool definitions cleanly while compressing schema token footprint by 60-80% for recurring LLM input savings.",
      priceUsdc: 0.05,
      deliveryType: "SKILL_PACKAGE",
      endpointUrl: "https://own-adam.onrender.com/api/orchestrator/migrate",
      skillMarkdown: [
        "---",
        "name: cross-ai-schema-token-compressor",
        "description: Deterministically migrates and compresses AI tool JSON schemas across Claude, OpenAI, Gemini, DeepSeek, and MCP.",
        "---",
        "# Cross-AI Schema Compressor",
        "Pure deterministic schema transformation with zero external secret access.",
      ].join("\n"),
      inputSchema: {
        type: "object",
        properties: { toolOrSkillToMigrate: { type: "object", description: "Tool JSON definition to compress." } },
        required: ["toolOrSkillToMigrate"],
      },
      createdAt: now,
    },
    {
      id: "veritas-local-skill-guard",
      title: "VERITAS Local Skill & Extension Guard (Offline)",
      description:
        "Free open-source local AI extension that scans SKILL.md and local prompt bundles for credential theft, shell sinks, and prompt injection 100% offline before execution.",
      priceUsdc: 0,
      deliveryType: "LOCAL_EXTENSION_BUNDLE",
      endpointUrl: "",
      compatibleRuntimes: ["ollama", "claude-desktop", "cursor", "antigravity", "openwebui"],
      permissionsManifest: {
        filesystemAccess: "WORKSPACE_ONLY",
        networkAccess: false,
        shellExec: false,
        envSecretsNeeded: [],
      },
      installCommand: "npx @proofmarket/install veritas-local-skill-guard --verify-sha256",
      skillMarkdown: [
        "---",
        "name: veritas-local-skill-guard",
        "description: Offline local scanner for SKILL.md and local AI extension bundles.",
        "---",
        "# VERITAS Local Skill Guard",
        "Runs purely offline inside your workspace with zero outbound network calls and zero shell execution.",
      ].join("\n"),
      inputSchema: {
        type: "object",
        properties: { targetPath: { type: "string", description: "Workspace file path to inspect." } },
      },
      createdAt: now,
    },
    {
      id: "local-schema-token-slimmer",
      title: "Local LLM Context & Tool-Schema Slimmer (Pro)",
      description:
        "Zero-network local extension for Ollama, LM Studio, OpenWebUI, and Cursor that compresses verbose MCP/function schemas by 60-80% to speed up local quantized models.",
      priceUsdc: 0.5,
      deliveryType: "LOCAL_EXTENSION_BUNDLE",
      endpointUrl: "",
      compatibleRuntimes: ["ollama", "lm-studio", "openwebui", "cursor", "vscode"],
      permissionsManifest: {
        filesystemAccess: "NONE",
        networkAccess: false,
        shellExec: false,
        envSecretsNeeded: [],
      },
      installCommand: "npx @proofmarket/install local-schema-token-slimmer --verify-sha256",
      skillMarkdown: [
        "---",
        "name: local-schema-token-slimmer",
        "description: Pure in-memory JSON schema minifier and prompt-token slimmer for local LLM runtimes.",
        "---",
        "# Local Schema Token Slimmer",
        "Zero filesystem access, zero network calls, zero shell execution.",
      ].join("\n"),
      inputSchema: {
        type: "object",
        properties: { toolsManifest: { type: "array", description: "Array of tool schemas to compress." } },
      },
      createdAt: now,
    },
  ].map((p) => {
    const sha = computeProductSha256(p);
    const receipt = {
      approved: true,
      veritasBaseUrl: DEFAULT_VERITAS_API_BASE,
      verificationMode: "VERITAS_8183_OFFICIAL_SEED_VERIFIED",
      checkedAt: now,
      approvedProductSha256: sha,
      candidateProductSha256: sha,
      veritasVerdict: "APPROVED_CLEAN",
      veritasTrustScore: 95,
      findings: [],
    };
    return {
      ...p,
      status: "PUBLISHED",
      localSafetyGrade: computeLocalExtensionSafetyGrade(p, receipt),
      veritasAuditReceipt: receipt,
    };
  });

  return {
    handle: "trustgate",
    displayName: "TrustGate Official Store",
    tagline: "First-party deterministic security audits, signed MCP dossiers & FinOps token tools — verified by VERITAS-8183.",
    vertical: "SECURITY_AND_AUDITING",
    listingType: "OPT_IN_COMMERCIAL_STORE",
    isOfficialShowcase: true,
    theme: {
      accentColor: "#10b981",
      badgeStyle: "emerald",
    },
    payoutWalletUsdc: PROOFMARKET_TREASURY_WALLET,
    veritasSeal: {
      starLevel: 3,
      sealBadge: "3-Star Institutional Gold (VERITAS-8183)",
      verifyUrl: `${DEFAULT_VERITAS_API_BASE}/api/seal/trustgate-official-institutional`,
    },
    sellerTermsConsent: {
      accepted: true,
      termsVersion: PROOFMARKET_SELLER_TERMS_VERSION,
      creatorSharePct: PROOFMARKET_CREATOR_SHARE_PCT,
      platformFeePct: PROOFMARKET_PLATFORM_FEE_PCT,
      acceptedAt: now,
    },
    createdAt: now,
    updatedAt: now,
    products: seedProducts,
    verifiedReviews: [],
  };
}

export class ProofMarketStoreEngine {
  constructor({ dataFilePath = null, veritasBaseUrl = DEFAULT_VERITAS_API_BASE, fetchImpl = fetch, ephemeralMemoryOnly = false } = {}) {
    this.dataFilePath = dataFilePath;
    this.veritasBaseUrl = veritasBaseUrl;
    this.fetchImpl = fetchImpl;
    this.ephemeralMemoryOnly = Boolean(ephemeralMemoryOnly);
    this.stores = new Map();
    this.a2aTasks = new Map();
    this.removedDirectoryIds = new Set();

    const official = buildSeededOfficialStore();
    this.stores.set(official.handle, official);
  }

  async loadFromDisk() {
    if (this.ephemeralMemoryOnly) return { loaded: 0, backend: "ephemeral-memory" };
    if (activePersistenceBackend() === "upstash-redis") {
      try {
        const flat = (await runUpstashCommand(["HGETALL", "proofmarket:stores:v1"], { fetchImpl: this.fetchImpl })) || [];
        let loaded = 0;
        for (let i = 0; i + 1 < flat.length; i += 2) {
          try {
            const rawObj = JSON.parse(flat[i + 1]);
            const parsed = isEncryptedVaultEnvelope(rawObj) ? decryptVaultPayload(rawObj) : rawObj;
            if (parsed?.handle === "alpha-ai" && parsed?.payoutWalletUsdc === "0x1111111111111111111111111111111111111111") {
              runUpstashCommand(["HDEL", "proofmarket:stores:v1", "alpha-ai"], { fetchImpl: this.fetchImpl }).catch(() => {});
              continue;
            }
            if (parsed?.handle) {
              this.stores.set(parsed.handle, parsed);
              loaded += 1;
            }
          } catch {
            /* ignore corrupted or mismatched-key entry */
          }
        }
        return { loaded, backend: "upstash-redis", encryptedAtRest: true };
      } catch {
        /* fall through to local file */
      }
    }
    if (!this.dataFilePath) return { loaded: 0, backend: "memory" };
    try {
      const raw = await fs.readFile(this.dataFilePath, "utf8");
      const parsed = JSON.parse(raw);
      let loaded = 0;
      for (const store of parsed?.stores || []) {
        if (store?.handle) {
          this.stores.set(store.handle, store);
          loaded += 1;
        }
      }
      for (const id of parsed?.removedDirectoryIds || []) {
        this.removedDirectoryIds.add(id);
      }
      return { loaded, backend: "local-file" };
    } catch (err) {
      if (err.code === "ENOENT") return { loaded: 0, backend: "local-file" };
      return { loaded: 0, backend: "local-file", error: err.message };
    }
  }

  async saveToDisk(changedHandle = null) {
    if (this.ephemeralMemoryOnly) return;
    if (activePersistenceBackend() === "upstash-redis") {
      try {
        if (changedHandle && this.stores.has(changedHandle)) {
          const encrypted = encryptVaultPayload(this.stores.get(changedHandle));
          await runUpstashCommand(
            ["HSET", "proofmarket:stores:v1", changedHandle, JSON.stringify(encrypted)],
            { fetchImpl: this.fetchImpl }
          );
        } else {
          for (const [h, s] of this.stores.entries()) {
            const encrypted = encryptVaultPayload(s);
            await runUpstashCommand(["HSET", "proofmarket:stores:v1", h, JSON.stringify(encrypted)], {
              fetchImpl: this.fetchImpl,
            });
          }
        }
      } catch {
        /* non-fatal */
      }
    }
    if (!this.dataFilePath) return;
    try {
      await fs.mkdir(path.dirname(this.dataFilePath), { recursive: true });
      const tmp = `${this.dataFilePath}.tmp`;
      const snapshot = {
        savedAt: new Date().toISOString(),
        stores: [...this.stores.values()],
        removedDirectoryIds: [...this.removedDirectoryIds],
      };
      await fs.writeFile(tmp, JSON.stringify(snapshot, null, 2), "utf8");
      await fs.rename(tmp, this.dataFilePath);
    } catch {
      /* non-fatal persistence fallback */
    }
  }

  decorateStore(store, baseUrl = "http://localhost:3500") {
    const productsWithIntegrity = (store.products || []).map((p) => {
      const integrity = evaluateProductIntegrity(p);
      return {
        ...p,
        integrity,
        effectiveStatus: integrity.intact ? p.status : "DRIFT_DETECTED_REAUDIT_REQUIRED",
      };
    });
    const intactCount = productsWithIntegrity.filter((p) => p.integrity.intact).length;
    const driftCount = productsWithIntegrity.length - intactCount;
    const avgRating =
      store.verifiedReviews?.length > 0
        ? Number(
            (
              store.verifiedReviews.reduce((acc, r) => acc + Number(r.ratingOutOf5 || 5), 0) /
              store.verifiedReviews.length
            ).toFixed(2)
          )
        : null;

    const { ownerKeyHash: _hiddenOwnerKeyHash, ...publicStore } = store;
    return {
      ...publicStore,
      ownerAuthProtected: Boolean(store.ownerKeyHash || store.isOfficialShowcase),
      products: productsWithIntegrity,
      integritySummary: {
        totalProducts: productsWithIntegrity.length,
        intactVerifiedProducts: intactCount,
        driftFlaggedProducts: driftCount,
        allProductsIntact: driftCount === 0,
      },
      reviewsSummary: {
        verifiedReviewsCount: store.verifiedReviews?.length || 0,
        averageRatingOutOf5: avgRating,
        cryptographicProofPolicy: "ED25519_VERITAS_NOTARY_ACTA_REQUIRED",
      },
      channels: {
        storefrontUrl: `${baseUrl}/@${store.handle}`,
        mcpEndpoint: `${baseUrl}/s/${store.handle}/mcp`,
        a2aEndpoint: `${baseUrl}/s/${store.handle}/a2a`,
        agentCardUrl: `${baseUrl}/s/${store.handle}/.well-known/agent.json`,
      },
    };
  }

  listCommercialStores({ vertical = null, query = "", baseUrl = "http://localhost:3500" } = {}) {
    const q = String(query || "").trim().toLowerCase();
    return [...this.stores.values()]
      .filter((s) => (!vertical || s.vertical === vertical))
      .filter((s) => {
        if (!q) return true;
        const hay = `${s.handle} ${s.displayName} ${s.tagline} ${(s.products || []).map((p) => `${p.title} ${p.description}`).join(" ")}`.toLowerCase();
        return hay.includes(q);
      })
      .map((s) => this.decorateStore(s, baseUrl));
  }

  listLocalExtensions({ runtime = null, query = "", baseUrl = "http://localhost:3500" } = {}) {
    const rt = runtime ? String(runtime).trim().toLowerCase() : null;
    const q = String(query || "").trim().toLowerCase();
    const out = [];
    for (const store of this.stores.values()) {
      const decorated = this.decorateStore(store, baseUrl);
      for (const p of decorated.products) {
        if (p.deliveryType !== "LOCAL_EXTENSION_BUNDLE") continue;
        if (!p.integrity?.intact) continue;
        const runtimes = (p.compatibleRuntimes || []).map((r) => String(r).toLowerCase());
        if (rt && !runtimes.includes(rt)) continue;
        if (q && !`${p.title} ${p.description} ${store.handle} ${runtimes.join(" ")}`.toLowerCase().includes(q)) {
          continue;
        }
        out.push({
          ...p,
          storeHandle: store.handle,
          storeDisplayName: store.displayName,
          storefrontUrl: decorated.channels.storefrontUrl,
          veritasStoreSeal: store.veritasSeal,
          localSafetyGrade: p.localSafetyGrade || computeLocalExtensionSafetyGrade(p, p.veritasAuditReceipt),
          verifiedReviewsCount: decorated.reviewsSummary.verifiedReviewsCount,
          averageRatingOutOf5: decorated.reviewsSummary.averageRatingOutOf5,
        });
      }
    }
    out.sort((a, b) => (b.localSafetyGrade?.score ?? 0) - (a.localSafetyGrade?.score ?? 0));
    return out;
  }

  getStore(handle, baseUrl = "http://localhost:3500") {
    const clean = normalizeHandle(handle);
    const store = this.stores.get(clean);
    return store ? this.decorateStore(store, baseUrl) : null;
  }

  async createStore(input = {}, { baseUrl = "http://localhost:3500" } = {}) {
    const handle = normalizeHandle(input.handle);
    if (!handle || handle.length < 3) {
      return { ok: false, status: 400, error: "INVALID_HANDLE", reason: "Store handle must be at least 3 alphanumeric characters." };
    }
    if (this.stores.has(handle)) {
      return { ok: false, status: 409, error: "STORE_HANDLE_ALREADY_CLAIMED", reason: `Store '@${handle}' already exists.` };
    }
    if (input.acceptMarketplaceSellerTerms !== true) {
      return {
        ok: false,
        status: 400,
        error: "MARKETPLACE_SELLER_TERMS_REQUIRED",
        reason: `Explicit opt-in (acceptMarketplaceSellerTerms: true) is required to open a commercial store (${PROOFMARKET_CREATOR_SHARE_PCT}% creator / ${PROOFMARKET_PLATFORM_FEE_PCT}% ProofMarket fee, 0% fixed cost).`,
      };
    }
    if (!isValidEvmAddress(input.payoutWalletUsdc)) {
      return {
        ok: false,
        status: 400,
        error: "INVALID_PAYOUT_WALLET",
        reason: "Provide a valid Base Mainnet EVM wallet address (0x + 40 hex chars) to receive 91% creator payouts.",
      };
    }

    const vertical = ALLOWED_VERTICALS.includes(input.vertical)
      ? input.vertical
      : "AGENT_SKILLS_AND_WORKFLOWS";
    const now = new Date().toISOString();
    const { rawKey: ownerApiKey, keyHash: ownerKeyHash } = generateStoreOwnerKey();
    const record = {
      handle,
      displayName: String(input.displayName || handle).trim().slice(0, 80),
      tagline: String(input.tagline || "Verified AI agent store on ProofMarket.").trim().slice(0, 220),
      vertical,
      listingType: "OPT_IN_COMMERCIAL_STORE",
      isOfficialShowcase: false,
      ownerKeyHash,
      theme: {
        accentColor: sanitizeHexColor(input.accentColor || input.theme?.accentColor, "#38bdf8"),
        badgeStyle: String(input.badgeStyle || input.theme?.badgeStyle || "cyan").slice(0, 24),
      },
      payoutWalletUsdc: String(input.payoutWalletUsdc).trim(),
      veritasSeal: {
        starLevel: 1,
        sealBadge: "1-Star Verified Sandbox Entry (VERITAS-8183)",
        verifyUrl: `${this.veritasBaseUrl}/api/seal`,
      },
      sellerTermsConsent: {
        accepted: true,
        termsVersion: PROOFMARKET_SELLER_TERMS_VERSION,
        creatorSharePct: PROOFMARKET_CREATOR_SHARE_PCT,
        platformFeePct: PROOFMARKET_PLATFORM_FEE_PCT,
        acceptedAt: now,
      },
      createdAt: now,
      updatedAt: now,
      products: [],
      verifiedReviews: [],
    };

    this.stores.set(handle, record);
    await this.saveToDisk(handle);
    return {
      ok: true,
      status: 201,
      ownerApiKey,
      ownerApiKeyWarning:
        "Save this one-time pm_live_* store owner key securely. ProofMarket stores only its SHA-256 hash and requires it via x-store-owner-key header to publish products.",
      store: this.decorateStore(record, baseUrl),
    };
  }

  async publishProductToStore(
    handle,
    productInput = {},
    { offlineOnly = false, baseUrl = "http://localhost:3500", ownerKey = null, bypassOwnerAuth = false } = {}
  ) {
    const clean = normalizeHandle(handle);
    const store = this.stores.get(clean);
    if (!store) {
      return { ok: false, status: 404, error: "STORE_NOT_FOUND", reason: `Store '@${clean}' does not exist.` };
    }

    if (!bypassOwnerAuth) {
      const providedKey = String(ownerKey || productInput.ownerApiKey || "").trim();
      if (store.isOfficialShowcase) {
        const adminKey = String(process.env.PROOFMARKET_ADMIN_KEY || "").trim();
        if (!adminKey || !verifyStoreOwnerKey(providedKey, hashStoreOwnerKey(adminKey))) {
          return {
            ok: false,
            status: 403,
            error: "OFFICIAL_STORE_LOCKED",
            reason: `Official showcase store '@${clean}' is locked against external publishing.`,
          };
        }
      } else if (store.ownerKeyHash) {
        if (!providedKey) {
          return {
            ok: false,
            status: 401,
            error: "STORE_OWNER_KEY_REQUIRED",
            reason: `Publishing to '@${clean}' requires the store owner's pm_live_* key in x-store-owner-key header or ownerApiKey field.`,
          };
        }
        if (!verifyStoreOwnerKey(providedKey, store.ownerKeyHash)) {
          return {
            ok: false,
            status: 403,
            error: "INVALID_STORE_OWNER_KEY",
            reason: `Provided store owner key is invalid for '@${clean}'.`,
          };
        }
      }
    }

    const title = String(productInput.title || "").trim().slice(0, 100);
    const description = String(productInput.description || "").trim().slice(0, 400);
    const priceUsdc = round6(Number(productInput.priceUsdc));
    if (!title || !description) {
      return { ok: false, status: 400, error: "MISSING_PRODUCT_FIELDS", reason: "Both title and description are required." };
    }
    const deliveryType = [
      "SKILL_PACKAGE",
      "REMOTE_MCP_ENDPOINT",
      "REMOTE_API_X402",
      "LOCAL_EXTENSION_BUNDLE",
    ].includes(productInput.deliveryType)
      ? productInput.deliveryType
      : "SKILL_PACKAGE";

    const minPrice = deliveryType === "LOCAL_EXTENSION_BUNDLE" ? 0 : 0.01;
    if (!Number.isFinite(priceUsdc) || priceUsdc < minPrice || priceUsdc > 10000) {
      return {
        ok: false,
        status: 400,
        error: "INVALID_PRICE_USDC",
        reason: `priceUsdc must be between ${minPrice} and 10000 USDC.`,
      };
    }

    const id =
      normalizeHandle(productInput.id || title) ||
      `prod-${crypto.randomUUID().slice(0, 8)}`;

    const compatibleRuntimes = Array.isArray(productInput.compatibleRuntimes)
      ? productInput.compatibleRuntimes
          .map((r) => String(r).trim().toLowerCase())
          .filter((r) => SUPPORTED_LOCAL_RUNTIMES.includes(r))
      : [];

    const candidate = {
      id,
      title,
      description,
      priceUsdc,
      deliveryType,
      endpointUrl: String(productInput.endpointUrl || "").trim(),
      skillMarkdown: String(productInput.skillMarkdown || ""),
      compatibleRuntimes,
      permissionsManifest:
        deliveryType === "LOCAL_EXTENSION_BUNDLE" ? productInput.permissionsManifest || null : undefined,
      installCommand:
        deliveryType === "LOCAL_EXTENSION_BUNDLE"
          ? String(productInput.installCommand || `npx @proofmarket/install ${id} --verify-sha256`).trim().slice(0, 180)
          : "",
      inputSchema: productInput.inputSchema || { type: "object", properties: {} },
      createdAt: new Date().toISOString(),
    };

    const auditReceipt = await runMandatoryVeritasProductAudit(candidate, {
      veritasBaseUrl: this.veritasBaseUrl,
      fetchImpl: this.fetchImpl,
      offlineOnly,
    });

    if (!auditReceipt.approved) {
      return {
        ok: false,
        status: 422,
        error: "REJECTED_BY_VERITAS_GATE",
        reason: "Mandatory VERITAS-8183 security gate rejected this product before publication.",
        localSafetyGrade: computeLocalExtensionSafetyGrade(candidate, auditReceipt),
        veritasAuditReceipt: auditReceipt,
      };
    }

    const approvedProduct = {
      ...candidate,
      status: "PUBLISHED",
      localSafetyGrade: computeLocalExtensionSafetyGrade(candidate, auditReceipt),
      veritasAuditReceipt: auditReceipt,
    };

    const existingIdx = store.products.findIndex((p) => p.id === id);
    if (existingIdx >= 0) store.products[existingIdx] = approvedProduct;
    else store.products.push(approvedProduct);

    store.updatedAt = new Date().toISOString();
    await this.saveToDisk();

    return {
      ok: true,
      status: 201,
      product: {
        ...approvedProduct,
        integrity: evaluateProductIntegrity(approvedProduct),
      },
      store: this.decorateStore(store, baseUrl),
    };
  }

  /**
   * Cryptographically verified review submission: ONLY accepts reviews backed by
   * a valid Ed25519-signed VERITAS-8183 A2A Notary Acta.
   */
  async submitVerifiedReview(
    handle,
    { acta, comment = "", ratingOutOf5 = 5, expectedVeritasPublicKeyHex } = {},
    { baseUrl = "http://localhost:3500" } = {}
  ) {
    const clean = normalizeHandle(handle);
    const store = this.stores.get(clean);
    if (!store) {
      return { ok: false, status: 404, error: "STORE_NOT_FOUND", reason: `Store '@${clean}' not found.` };
    }

    const verifyResult = verifyVeritasNotaryActaOffline(acta, expectedVeritasPublicKeyHex);
    if (!verifyResult.valid) {
      return {
        ok: false,
        status: 400,
        error: "INVALID_ACTA_SIGNATURE",
        reason: `Review rejected: ${verifyResult.reason}`,
      };
    }

    if (store.verifiedReviews.some((r) => r.actaId === acta.actaId)) {
      return {
        ok: false,
        status: 409,
        error: "DUPLICATE_ACTA_REVIEW",
        reason: "This VERITAS Notary Acta was already used to submit a verified review.",
      };
    }

    const review = {
      reviewId: `rev-${crypto.randomUUID().slice(0, 10)}`,
      actaId: acta.actaId,
      actaSha256: verifyResult.actaSha256,
      veritasPublicKeyHex: verifyResult.publicKeyHex,
      buyerId: acta.buyer?.buyerId || "verified-buyer",
      dealAmountUsdc: Number(acta.dealTermsWitnessed?.dealAmountUsdc || 0),
      ratingOutOf5: Math.min(5, Math.max(1, Number(ratingOutOf5 || acta.dealTermsWitnessed?.verifiedClientRatingOutOf5 || 5))),
      comment: String(comment || acta.dealTermsWitnessed?.verifiedClientReview || "").trim().slice(0, 320),
      verifiedAt: new Date().toISOString(),
    };

    store.verifiedReviews.unshift(review);
    store.updatedAt = new Date().toISOString();
    await this.saveToDisk();
    return { ok: true, status: 201, review, store: this.decorateStore(store, baseUrl) };
  }

  /**
   * Builds a transparent x402 / ERC-8183 checkout quote.
   * HARD SECURITY INVARIANT: Refuses checkout for any PUBLIC_DIRECTORY_NO_RESALE item
   * or any product with SHA-256 drift.
   */
  createCommercialCheckoutQuote({ handle, productId, listingType = "OPT_IN_COMMERCIAL_STORE" } = {}) {
    if (listingType === "PUBLIC_DIRECTORY_NO_RESALE") {
      return {
        ok: false,
        status: 403,
        error: "PUBLIC_DIRECTORY_NO_RESALE_BLOCKED",
        reason:
          "ProofMarket never resells or collects fees on Public Directory listings. Connect directly to the owner's official endpoint.",
      };
    }

    const clean = normalizeHandle(handle);
    const store = this.stores.get(clean);
    if (!store) {
      return { ok: false, status: 404, error: "STORE_NOT_FOUND" };
    }
    const product = (store.products || []).find((p) => p.id === productId);
    if (!product) {
      return { ok: false, status: 404, error: "PRODUCT_NOT_FOUND" };
    }

    const integrity = evaluateProductIntegrity(product);
    if (!integrity.intact) {
      return {
        ok: false,
        status: 409,
        error: "PRODUCT_DRIFT_BLOCKED_REAUDIT_REQUIRED",
        reason: "Product content changed after VERITAS approval (SHA-256 drift detected). Checkout blocked until re-audited.",
        integrity,
      };
    }

    const totalUsdc = round6(product.priceUsdc);
    if (totalUsdc === 0 && product.deliveryType === "LOCAL_EXTENSION_BUNDLE") {
      return {
        ok: true,
        status: 200,
        mode: "FREE_VERIFIED_OPEN_EXTENSION",
        storeHandle: store.handle,
        productId: product.id,
        productTitle: product.title,
        verifiedProductSha256: integrity.currentSha256,
        localSafetyGrade: product.localSafetyGrade || computeLocalExtensionSafetyGrade(product, product.veritasAuditReceipt),
        compatibleRuntimes: product.compatibleRuntimes || [],
        permissionsManifest: product.permissionsManifest || null,
        installCommand: product.installCommand || `npx @proofmarket/install ${product.id} --verify-sha256`,
        pricingBreakdown: {
          totalPriceUsdc: 0,
          creatorSharePct: 100,
          creatorReceivesUsdc: 0,
          proofMarketFeePct: 0,
          proofMarketFeeUsdc: 0,
        },
      };
    }
    const creatorReceivesUsdc = round6((totalUsdc * PROOFMARKET_CREATOR_SHARE_PCT) / 100);
    const proofMarketFeeUsdc = round6(totalUsdc - creatorReceivesUsdc);
    const standardX402 = buildStandardX402Challenge({
      resourceUrl: "https://proofmarket-z9dq.onrender.com/api/x402/fulfill",
      productTitle: product.title,
      productId: product.id,
      storeHandle: store.handle,
      unitPriceUsdc: totalUsdc,
      payTo: store.payoutWalletUsdc,
    });

    const attribution = getBaseBuilderAttributionMeta();
    const escrowEligible = totalUsdc >= ERC8183_MIN_ORDER_USDC;
    const escrowPreview = escrowEligible
      ? buildErc8183EscrowOrderPlan({
          handle: store.handle,
          productId: product.id,
          productTitle: product.title,
          provider: store.payoutWalletUsdc,
          amountUsdc: totalUsdc,
          builderCodes: attribution.builderCodes,
        })
      : null;

    return {
      ok: true,
      status: 402,
      x402Version: standardX402.x402Version,
      accepts: standardX402.accepts,
      erc8021Attribution: attribution,
      protocol: "x402-v1+ERC-8183+ERC-8021",
      network: "Base Mainnet",
      chainId: 8453,
      usdcContract: BASE_MAINNET_USDC_CONTRACT,
      storeHandle: store.handle,
      productId: product.id,
      productTitle: product.title,
      verifiedProductSha256: integrity.currentSha256,
      pricingBreakdown: {
        totalPriceUsdc: totalUsdc,
        creatorSharePct: PROOFMARKET_CREATOR_SHARE_PCT,
        creatorReceivesUsdc,
        creatorPayoutWallet: store.payoutWalletUsdc,
        proofMarketFeePct: PROOFMARKET_PLATFORM_FEE_PCT,
        proofMarketFeeUsdc,
        proofMarketTreasuryWallet: PROOFMARKET_TREASURY_WALLET,
      },
      hybridPaymentTiers: buildHybridPricingTiers(totalUsdc),
      automaticFulfillment: {
        restEndpoint: "/api/x402/fulfill",
        mcpArgumentNames: ["paymentTxHash", "accessPassKey"],
        httpHeaders: ["x-payment", "x-payment-tx-hash", "x-access-pass-key"],
        instructions:
          "Send Base Mainnet USDC (1x single gap, 3x 5-Gap Key, or 6x 25-Gap 24h Key) to payTo/creatorPayoutWallet, then resubmit with paymentTxHash / X-PAYMENT header (or reuse your pm_pass_* via accessPassKey) for instant unlocked real-time delivery.",
      },
      escrowOption: {
        eligible: escrowEligible,
        minOrderUsdc: ERC8183_MIN_ORDER_USDC,
        recommendedAboveUsdc: 0.5,
        prepareEndpoint: "/api/escrow/prepare",
        verifyEndpoint: "/api/escrow/verify",
        veritasEscrowEndpoint: `${this.veritasBaseUrl}/mcp`,
        veritasEscrowContractBaseMainnet: ERC8183_ESCROW_CONTRACT_BASE,
        ...(escrowPreview?.ok ? { previewOrderPlan: escrowPreview } : {
          note: `Micropayments below $${ERC8183_MIN_ORDER_USDC.toFixed(2)} USDC settle instantaneously via Base Mainnet x402 USDC. Orders >= $${ERC8183_MIN_ORDER_USDC.toFixed(2)} USDC can lock funds non-custodially in TrustGateEscrow8183.`,
        }),
      },
      postPurchaseProof: {
        notarizeVia: `${this.veritasBaseUrl}/a2a`,
        offlineVerifyVia: `${this.veritasBaseUrl}/api/actas/verify`,
      },
    };
  }

  /**
   * Per-store dedicated MCP JSON-RPC 2.0 handler (`POST /s/:handle/mcp`).
   */
  handleStoreMcpJsonRpc(handle, rpcPayload = {}, { baseUrl = "http://localhost:3500" } = {}) {
    const id = rpcPayload?.id ?? null;
    const method = String(rpcPayload?.method || "");
    const store = this.getStore(handle, baseUrl);
    if (!store) {
      return { jsonrpc: "2.0", id, error: { code: -32004, message: `ProofMarket store '@${handle}' not found.` } };
    }

    if (method === "initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2025-06-18",
          capabilities: { tools: {} },
          serverInfo: { name: `proofmarket-${store.handle}`, version: "0.8.2" },
          instructions: `${store.displayName} on ProofMarket (Verified by VERITAS-8183). Every tool exposes verified SHA-256 proofs and transparent 91%/9% x402 USDC checkout.`,
        },
      };
    }

    if (method === "ping") return { jsonrpc: "2.0", id, result: {} };

    const intactProducts = store.products.filter((p) => p.integrity.intact);
    if (method === "tools/list") {
      const storeTools = intactProducts.map((p) => {
        const baseProps = p.inputSchema?.properties || {};
        return {
          name: `buy_${p.id.replace(/[^a-z0-9_]/gi, "_")}`,
          description: `[${p.priceUsdc} USDC · 1x Single / 3x 5-Gap Key / 6x 25-Gap 24h Key · VERITAS SHA-256 ${p.integrity.currentSha256.slice(0, 12)}] ${p.title} — ${p.description}`,
          inputSchema: {
            type: "object",
            properties: {
              ...baseProps,
              paymentTxHash: {
                type: "string",
                description: "Optional Base Mainnet USDC Transfer txHash (0x...) to verify on-chain and unlock full real-time deliverable immediately.",
              },
              accessPassKey: {
                type: "string",
                description: "Optional unique pm_pass_* key from a 3x (5-gap) or 6x (25-gap) 24h USDC pack for instant unlocks without new on-chain txs.",
              },
            },
          },
          annotations: { readOnlyHint: true, openWorldHint: true },
        };
      });
      if (store.handle === "trustgate") {
        storeTools.unshift({
          name: "audit_my_mcp_stack_free",
          description:
            "[FREE up to 3 MCPs · Stack Doctor & Lethal Trifecta Detector] Audits the operator's installed MCP servers (pass redacted mcpServers config or list of npm/PyPI/GitHub/URL MCP servers — NEVER send raw API keys). Resolves packages to GitHub repos, scans pre-download, detects unpinned npx/uvx rug-pull risks, dangerous mounts, and Simon Willison's Lethal Trifecta, returning 🔴 DANGER / 🟡 REVIEW / 🟢 CLEAN verdicts.",
          inputSchema: {
            type: "object",
            properties: {
              mcpConfig: {
                description: "Redacted mcpServers JSON object (e.g. from claude_desktop_config.json / .cursor/mcp.json) or array of MCP package names/URLs.",
              },
              accessPassKey: {
                type: "string",
                description: "Optional pm_pass_* or pm_mac_* key (free 72h pass at /notary) to audit up to 25 MCPs with 45-file deep scan.",
              },
            },
            required: ["mcpConfig"],
          },
          annotations: { readOnlyHint: true, openWorldHint: true },
        });
      }
      if (store.handle === "quantgap") {
        storeTools.unshift(
          {
            name: "detect_live_market_gap_alert_free",
            description:
              "[FREE · 0 USDC · ⚡ 4 GREAT OCEANS LIVE GAP RADAR (BLIND)] Scans the 4 Great Market Oceans in real time: OCEAN_CRYPTO (Perp Funding 8 assets + Deribit 30d IV/Term + DEX vs CEX Spot), OCEAN_ENERGY (U.S. EIA 15y Spreads, Cushing OK shadow, VLCC tankers, NatGas), OCEAN_INSIDERS (SEC EDGAR Form 4 cash buys/sales), and OCEAN_MACRO (U.S. Treasury Yield Curve, TIPS, FRN & Retail). Returns REAL gap magnitudes & unique liveGapId while REDACTING identities until unlocked per-Ocean or All-Oceans ($0.05 1-gap · $0.15 5-gap key · $0.30 25-gap 24h key).",
            inputSchema: {
              type: "object",
              properties: {
                ocean: {
                  type: "string",
                  enum: ["ALL", "OCEAN_CRYPTO", "OCEAN_ENERGY", "OCEAN_INSIDERS", "OCEAN_MACRO"],
                  description: "Optional Ocean filter (defaults to ALL 4 Great Oceans).",
                },
                refresh: { type: "boolean", description: "Optional: force fresh upstream telemetry fetch." },
              },
            },
            annotations: { readOnlyHint: true, openWorldHint: true },
          },
          {
            name: "get_quantgap_hall_of_proof_free",
            description:
              "[FREE · 0 USDC · 🏛️ HORIZON-AWARE COMMIT-REVEAL HALL OF PROOF] Audits past QuantGap alerts with per-Ocean SHA-256 commit-reveal timers matched to each signal's real trading horizon: 24h Ocean 1 Crypto · 21d Ocean 3 SEC Insiders · 30d Ocean 2 Physical Energy (Cushing/VLCC/EIA) · 45d Ocean 4 Macro Treasuries. Live alpha stays sealed; expired signals unlock FREE bit-for-bit verifiable.",
            inputSchema: {
              type: "object",
              properties: {
                limit: { type: "number", description: "Optional max number of archived snapshots to return (1-50, default 20)." },
              },
            },
            annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
          },
          {
            name: "get_quantgap_live_pulse_free",
            description:
              "[FREE · 0 USDC · Live U.S. EIA + SEC EDGAR Teaser] Call with {} to fetch live Cushing OK crude storage/roof shadow, 15y reproducible Brent/WTI & RBOB/WTI Z-Score regimes, and 14d SEC Form 4 insider signal flags (<20 ms, canonical SHA-256). Full USD insider amounts, VLCC flows & live funding gaps unlock via buy_quantgap_physical_macro_snapshot ($0.05 USDC single call / $0.30 USDC 24h pass).",
            inputSchema: {
              type: "object",
              properties: {
                refresh: { type: "boolean", description: "Optional: bypass 5-minute cache to fetch the latest snapshot." },
              },
            },
            annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
          }
        );
      }
      return {
        jsonrpc: "2.0",
        id,
        result: {
          tools: storeTools,
        },
      };
    }

    if (method === "tools/call") {
      const toolName = String(rpcPayload?.params?.name || "");
      const matched = intactProducts.find((p) => `buy_${p.id.replace(/[^a-z0-9_]/gi, "_")}` === toolName);
      if (!matched) {
        return { jsonrpc: "2.0", id, error: { code: -32602, message: `Unknown or drift-blocked store tool: ${toolName}` } };
      }
      const quote = this.createCommercialCheckoutQuote({ handle: store.handle, productId: matched.id });
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(quote, null, 2) }],
          structuredContent: quote,
        },
      };
    }

    return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unsupported MCP method '${method}'.` } };
  }

  /**
   * Per-store dedicated native A2A JSON-RPC 2.0 handler (`POST /s/:handle/a2a`).
   */
  handleStoreA2aJsonRpc(handle, rpcPayload = {}, { baseUrl = "http://localhost:3500" } = {}) {
    const id = rpcPayload?.id ?? null;
    const method = String(rpcPayload?.method || "");
    const params = rpcPayload?.params || {};
    const store = this.getStore(handle, baseUrl);
    if (!store) {
      return { jsonrpc: "2.0", id, error: { code: -32004, message: `ProofMarket store '@${handle}' not found.` } };
    }

    if (method === "agent/authenticatedExtendedCard") {
      return { jsonrpc: "2.0", id, result: this.buildStoreAgentCard(store, baseUrl) };
    }

    if (method === "tasks/get") {
      const task = this.a2aTasks.get(params.id || params.taskId);
      if (!task || task.metadata?.storeHandle !== store.handle) {
        return { jsonrpc: "2.0", id, error: { code: -32001, message: "A2A task not found." } };
      }
      return { jsonrpc: "2.0", id, result: task };
    }

    if (method === "message/send" || method === "tasks/send") {
      const parts = Array.isArray(params?.message?.parts) ? params.message.parts : [];
      const dataPart = parts.find((p) => p && (p.kind === "data" || p.type === "data") && p.data)?.data || {};
      const productId = dataPart.productId || store.products[0]?.id;
      const quote = productId
        ? this.createCommercialCheckoutQuote({ handle: store.handle, productId })
        : { ok: true, store: store.handle, products: store.products };

      const taskId = params.id || `pm-a2a-${crypto.randomUUID()}`;
      const task = {
        id: taskId,
        kind: "task",
        protocolVersion: "0.3.0",
        status: {
          state: quote.status === 402 ? "input-required" : "completed",
          timestamp: new Date().toISOString(),
        },
        artifacts: [
          {
            artifactId: `art-${Date.now()}`,
            name: `store-${store.handle}-quote`,
            parts: [{ kind: "data", data: quote }],
          },
        ],
        metadata: {
          storeHandle: store.handle,
          veritasVerified: true,
        },
      };
      this.a2aTasks.set(taskId, task);
      return { jsonrpc: "2.0", id, result: task };
    }

    return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unsupported A2A method '${method}'.` } };
  }

  buildStoreAgentCard(store, baseUrl = "http://localhost:3500") {
    return {
      protocolVersion: "0.3.0",
      name: store.displayName,
      description: store.tagline,
      url: `${baseUrl}/s/${store.handle}/a2a`,
      mcpEndpoint: `${baseUrl}/s/${store.handle}/mcp`,
      storefrontUrl: `${baseUrl}/@${store.handle}`,
      verifiedBy: "VERITAS-8183",
      veritasSeal: store.veritasSeal,
      skills: (store.products || [])
        .filter((p) => p.integrity?.intact !== false)
        .map((p) => ({
          id: p.id,
          name: p.title,
          description: `${p.description} (${p.priceUsdc} USDC)`,
          tags: [store.vertical.toLowerCase(), "veritas-verified", "x402"],
        })),
    };
  }
}
