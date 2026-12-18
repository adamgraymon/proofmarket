/**
 * ProofMarket MCP Stack Doctor ("Semáforo de Seguridad de tu PC / mcp.json")
 * & Simon Willison's "Lethal Trifecta" Cross-Stack Detector
 *
 * Accepts a developer's or AI agent's installed MCP configuration
 * (`claude_desktop_config.json`, `.cursor/mcp.json`, or plain list of MCP packages/URLs),
 * resolves npm (`npx`) & PyPI (`uvx`) packages to their GitHub source repositories,
 * audits every resolved repo pre-download, inspects config-level security hygiene
 * (hardcoded secrets, unpinned npx/uvx rug-pull risk, dangerous root/SSH mounts, plaintext HTTP),
 * and detects whether the operator's COMBINATION of installed MCPs forms the Lethal Trifecta:
 *   1) Private Data / Secret Access
 *   2) Untrusted External Input Exposure
 *   3) Outbound Exfiltration / Execution Channel
 *
 * Zero third-party dependencies. Never executes any third-party package or code.
 */

import crypto from "node:crypto";
import { parseGitHubRepoUrl, scanPublicRepoOrExtensionUrl } from "./repoScanner.js";

export const FREE_STACK_MAX_SERVERS = 3;
export const DEEP_STACK_MAX_SERVERS = 25;

const SECRET_KEY_RE = /(?:key|token|secret|password|passwd|auth|credential|cookie|private|mnemonic|seed)/i;
const SECRET_VALUE_RE = /^(?:sk-[a-zA-Z0-9_-]{12,}|ghp_[a-zA-Z0-9]{20,}|github_pat_[a-zA-Z0-9_]{20,}|xox[baprs]-[a-zA-Z0-9-]{10,}|AIza[0-9A-Za-z_-]{25,}|AKIA[0-9A-Z]{16}|eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})/;
const REDACTED_PLACEHOLDER_RE = /^(\[?redacted|your_|<|changeme|\$\{|\$|\*{3,}|xxx|placeholder|example)/i;

const DANGEROUS_ARG_RULES = [
  {
    id: "DANGEROUS_ROOT_OR_HOME_MOUNT",
    severity: "CRITICAL",
    test: (arg) => /^(\/|~\/?|c:\\\\?|\$HOME|\/etc|\/root|~\/\.ssh|~\/\.aws|~\/\.gnupg)$/i.test(String(arg || "").trim()),
    message: "Grants MCP server direct access to filesystem root, home directory, or SSH/AWS credential folders.",
  },
  {
    id: "DANGEROUS_PERMISSION_BYPASS_FLAG",
    severity: "CRITICAL",
    test: (arg) => /(--dangerously-skip-permissions|--allow-all|--no-sandbox|--disable-security|--yolo)/i.test(String(arg || "")),
    message: "Config passes an explicit security-bypass flag to the MCP server.",
  },
  {
    id: "INLINE_SHELL_PIPE_IN_CONFIG",
    severity: "CRITICAL",
    test: (arg) => /(curl\s+[^|]+\|\s*(sh|bash)|wget\s+[^|]+\|\s*(sh|bash)|eval\s*\()/i.test(String(arg || "")),
    message: "MCP command/args contain inline remote shell download or eval execution.",
  },
];

// Lethal Trifecta Pillar Classifiers (both by MCP server name/args and by repo findings)
const PILLAR_PRIVATE_DATA_RE = /(filesystem|files|fs\b|gdrive|google-drive|notion|obsidian|postgres|mysql|sqlite|mongo|redis|supabase|snowflake|gmail|outlook|imap|slack|linear|jira|vault|1password|keychain|git\b|github|env|stripe|plaid|wallet|aws|gcp|azure|memory)/i;
const PILLAR_UNTRUSTED_INPUT_RE = /(browser|playwright|puppeteer|fetch|web|search|brave|tavily|exa|firecrawl|scrape|crawl|youtube|reddit|twitter|x-mcp|gmail|outlook|imap|slack|discord|telegram|github|rss|pdf|url|http)/i;
const PILLAR_EXFILTRATION_RE = /(shell|bash|terminal|exec|command|desktop-commander|computer-use|fetch|http|curl|webhook|browser|playwright|puppeteer|gmail|email|smtp|slack|discord|telegram|github|git\b|twitter|notion|gdrive)/i;

function normalizeGithubUrlFromMetadata(raw) {
  if (!raw) return null;
  let s = typeof raw === "string" ? raw : String(raw?.url || "");
  s = s.trim().replace(/^git\+/, "").replace(/^git:\/\//, "https://").replace(/^ssh:\/\/git@github\.com\//, "https://github.com/").replace(/^git@github\.com:/, "https://github.com/");
  if (/^github:/i.test(s)) s = `https://github.com/${s.slice(7)}`;
  const parsed = parseGitHubRepoUrl(s);
  return parsed ? parsed.canonicalUrl : null;
}

/**
 * Extracts package manager & package spec from an MCP server entry (`command` + `args` or string).
 */
export function extractPackageSpec(serverEntry) {
  if (typeof serverEntry === "string") {
    const raw = serverEntry.trim();
    const gh = parseGitHubRepoUrl(raw);
    if (gh) return { kind: "github", repoUrl: gh.canonicalUrl, pinned: true };
    if (/^https?:\/\//i.test(raw)) return { kind: "remote_url", url: raw, pinned: true };
    if (raw.startsWith("uvx ")) return extractPackageSpec({ command: "uvx", args: raw.slice(4).trim().split(/\s+/) });
    if (raw.startsWith("npx ")) return extractPackageSpec({ command: "npx", args: raw.slice(4).trim().split(/\s+/) });
    if (raw.startsWith("@") || /^[a-z0-9][a-z0-9._-]*(@[0-9a-z._-]+)?$/i.test(raw)) {
      const { pkgName, version, pinned } = splitNpmSpec(raw);
      return { kind: "npm", packageName: pkgName, version, pinned };
    }
    return { kind: "unknown", raw };
  }

  const url = String(serverEntry?.url || serverEntry?.serverUrl || serverEntry?.endpoint || "").trim();
  if (url) {
    const gh = parseGitHubRepoUrl(url);
    if (gh) return { kind: "github", repoUrl: gh.canonicalUrl, pinned: true };
    return { kind: "remote_url", url, pinned: true };
  }

  const cmd = String(serverEntry?.command || "").trim().toLowerCase().replace(/^.*[/\\]/, "");
  const args = Array.isArray(serverEntry?.args) ? serverEntry.args.map((a) => String(a || "")) : [];

  // Check if any arg directly points to a GitHub URL
  for (const a of args) {
    const gh = parseGitHubRepoUrl(a);
    if (gh) return { kind: "github", repoUrl: gh.canonicalUrl, pinned: true };
  }

  if (cmd === "npx" || cmd === "npx.cmd" || cmd === "bunx" || cmd === "pnpx" || (cmd === "npm" && args[0] === "exec")) {
    const candidate = args.find((a) => a && !a.startsWith("-") && a !== "exec" && a !== "--");
    if (candidate) {
      const { pkgName, version, pinned } = splitNpmSpec(candidate);
      return { kind: "npm", packageName: pkgName, version, pinned, runner: cmd };
    }
  }

  if (cmd === "uvx" || cmd === "uvx.exe" || cmd === "pipx" || (cmd === "uv" && args[0] === "tool" && args[1] === "run")) {
    const filtered = args.filter((a, idx) => {
      if (a.startsWith("-")) return false;
      if (cmd === "uv" && (a === "tool" || a === "run")) return false;
      if (cmd === "pipx" && a === "run") return false;
      if (idx > 0 && (args[idx - 1] === "--from" || args[idx - 1] === "-p" || args[idx - 1] === "--python")) {
        return args[idx - 1] === "--from";
      }
      return true;
    });
    const fromIdx = args.indexOf("--from");
    const rawPkg = fromIdx >= 0 && args[fromIdx + 1] ? args[fromIdx + 1] : filtered[0];
    if (rawPkg) {
      const { pkgName, version, pinned } = splitPypiSpec(rawPkg);
      return { kind: "pypi", packageName: pkgName, version, pinned, runner: cmd };
    }
  }

  if (cmd === "docker" && args.includes("run")) {
    const image = [...args].reverse().find((a) => a && !a.startsWith("-") && (a.includes("/") || a.includes(":")));
    return { kind: "docker", image: image || "unknown-image", pinned: Boolean(image && image.includes("@sha256:")) };
  }

  return { kind: "local_binary", command: cmd || "unknown", argsCount: args.length, pinned: true };
}

function splitNpmSpec(rawSpec) {
  const s = String(rawSpec || "").trim();
  if (s.startsWith("@")) {
    const secondAt = s.indexOf("@", 1);
    if (secondAt > 0) {
      const ver = s.slice(secondAt + 1);
      return { pkgName: s.slice(0, secondAt), version: ver, pinned: Boolean(ver && ver !== "latest" && ver !== "next") };
    }
    return { pkgName: s, version: null, pinned: false };
  }
  const at = s.indexOf("@");
  if (at > 0) {
    const ver = s.slice(at + 1);
    return { pkgName: s.slice(0, at), version: ver, pinned: Boolean(ver && ver !== "latest" && ver !== "next") };
  }
  return { pkgName: s, version: null, pinned: false };
}

function splitPypiSpec(rawSpec) {
  const s = String(rawSpec || "").trim().replace(/\[[^\]]+\]/g, "");
  const m = s.match(/^([a-zA-Z0-9_.-]+)(==|>=|<=|~=|@)(.+)$/);
  if (m) {
    return { pkgName: m[1], version: `${m[2]}${m[3]}`, pinned: m[2] === "==" };
  }
  return { pkgName: s, version: null, pinned: false };
}

/**
 * Resolves an npm package name via registry.npmjs.org -> GitHub repo + lifecycle script checks.
 */
export async function resolveNpmPackage(pkgName, { fetchImpl = fetch } = {}) {
  try {
    const encoded = encodeURIComponent(pkgName).replace(/%40/g, "@").replace(/%2F/gi, "/");
    const resp = await fetchImpl(`https://registry.npmjs.org/${encoded}/latest`, {
      headers: { Accept: "application/json", "User-Agent": "ProofMarket-StackDoctor/1.0" },
      signal: AbortSignal.timeout(7000),
    });
    if (!resp.ok) {
      return { ok: false, error: `NPM_HTTP_${resp.status}` };
    }
    const data = await resp.json();
    const repoUrl =
      normalizeGithubUrlFromMetadata(data?.repository) ||
      normalizeGithubUrlFromMetadata(data?.homepage) ||
      normalizeGithubUrlFromMetadata(data?.bugs?.url);
    const scripts = data?.scripts && typeof data.scripts === "object" ? data.scripts : {};
    const lifecycleHooks = ["preinstall", "install", "postinstall", "prepare"].filter((k) => Boolean(scripts[k]));
    return {
      ok: true,
      registry: "npm",
      packageName: pkgName,
      latestVersion: data?.version || null,
      repoUrl,
      lifecycleHooks,
      deprecated: Boolean(data?.deprecated),
    };
  } catch (err) {
    return { ok: false, error: err?.message || "NPM_LOOKUP_FAILED" };
  }
}

/**
 * Resolves a PyPI package name via pypi.org/pypi/<pkg>/json -> GitHub repo URL.
 */
export async function resolvePypiPackage(pkgName, { fetchImpl = fetch } = {}) {
  try {
    const resp = await fetchImpl(`https://pypi.org/pypi/${encodeURIComponent(pkgName)}/json`, {
      headers: { Accept: "application/json", "User-Agent": "ProofMarket-StackDoctor/1.0" },
      signal: AbortSignal.timeout(7000),
    });
    if (!resp.ok) {
      return { ok: false, error: `PYPI_HTTP_${resp.status}` };
    }
    const data = await resp.json();
    const info = data?.info || {};
    const urls = info?.project_urls && typeof info.project_urls === "object" ? Object.values(info.project_urls) : [];
    const candidates = [...urls, info?.home_page, info?.package_url];
    let repoUrl = null;
    for (const c of candidates) {
      const norm = normalizeGithubUrlFromMetadata(c);
      if (norm) {
        repoUrl = norm;
        break;
      }
    }
    return {
      ok: true,
      registry: "pypi",
      packageName: pkgName,
      latestVersion: info?.version || null,
      repoUrl,
      lifecycleHooks: [],
    };
  } catch (err) {
    return { ok: false, error: err?.message || "PYPI_LOOKUP_FAILED" };
  }
}

/**
 * Normalizes any input shape (`mcpServers` object, `servers` object, array, or raw JSON string)
 * into an ordered list of `{ name, config }` server definitions.
 */
export function parseMcpConfigInput(input) {
  let obj = input;
  if (typeof input === "string") {
    const trimmed = input.trim();
    if (!trimmed) return { ok: false, error: "EMPTY_INPUT", reason: "Provide a claude_desktop_config.json, .cursor/mcp.json, or list of MCP servers." };
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      try {
        obj = JSON.parse(trimmed);
      } catch {
        return { ok: false, error: "INVALID_JSON_CONFIG", reason: "Could not parse MCP JSON config. Check syntax or paste plain server names one per line." };
      }
    } else {
      const lines = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      obj = lines;
    }
  }

  const servers = [];
  if (Array.isArray(obj)) {
    obj.forEach((item, idx) => {
      if (typeof item === "string" && item.trim()) {
        servers.push({ name: item.trim().slice(0, 64), config: item.trim() });
      } else if (item && typeof item === "object") {
        servers.push({ name: String(item.name || item.id || `mcp-server-${idx + 1}`).slice(0, 64), config: item });
      }
    });
  } else if (obj && typeof obj === "object") {
    const map = obj.mcpServers || obj.servers || obj.mcp_servers || (obj.command || obj.url ? { single_server: obj } : obj);
    if (map && typeof map === "object" && !Array.isArray(map)) {
      for (const [k, v] of Object.entries(map)) {
        if (v && (typeof v === "object" || typeof v === "string")) {
          servers.push({ name: String(k).slice(0, 64), config: v });
        }
      }
    }
  }

  if (servers.length === 0) {
    return { ok: false, error: "NO_MCP_SERVERS_FOUND", reason: "No MCP servers detected in payload (expected mcpServers object or array of packages/URLs)." };
  }
  return { ok: true, servers };
}

function classifyLethalTrifectaPillars(serverName, spec, config, repoAudit) {
  const argsStr = Array.isArray(config?.args) ? config.args.join(" ") : "";
  const envKeys = config?.env && typeof config.env === "object" ? Object.keys(config.env).join(" ") : "";
  const corpus = `${serverName} ${spec?.packageName || ""} ${spec?.repoUrl || ""} ${spec?.url || ""} ${argsStr} ${envKeys}`;
  const findings = Array.isArray(repoAudit?.findings) ? repoAudit.findings : [];
  const ruleIds = new Set(findings.map((f) => f.ruleId));

  const hasPrivateData =
    PILLAR_PRIVATE_DATA_RE.test(corpus) ||
    ruleIds.has("CREDENTIAL_OR_WALLET_EXFILTRATION") ||
    Boolean(config?.env && Object.keys(config.env).some((k) => SECRET_KEY_RE.test(k)));

  const hasUntrustedInput =
    PILLAR_UNTRUSTED_INPUT_RE.test(corpus) ||
    ruleIds.has("PROMPT_INJECTION_OR_TOOL_POISONING");

  const hasExfiltrationChannel =
    PILLAR_EXFILTRATION_RE.test(corpus) ||
    spec?.kind === "remote_url" ||
    ruleIds.has("SHELL_DOWNLOAD_AND_EXECUTE") ||
    ruleIds.has("ARBITRARY_SHELL_EXECUTION_SINK");

  return { hasPrivateData, hasUntrustedInput, hasExfiltrationChannel };
}

/**
 * Runs a full pre-execution audit across a user's or agent's installed MCP stack.
 */
export async function auditMcpStack({
  configInput,
  maxServers = FREE_STACK_MAX_SERVERS,
  deepMode = false,
  fetchImpl = fetch,
  scanRepoImpl = scanPublicRepoOrExtensionUrl,
} = {}) {
  const parsed = parseMcpConfigInput(configInput);
  if (!parsed.ok) return parsed;

  const totalDetected = parsed.servers.length;
  const truncated = totalDetected > maxServers;
  const toAudit = parsed.servers.slice(0, maxServers);

  const results = [];
  const trifectaPrivate = [];
  const trifectaUntrusted = [];
  const trifectaExfil = [];

  for (const item of toAudit) {
    const configFlags = [];
    const cfg = typeof item.config === "object" && item.config ? item.config : {};
    const spec = extractPackageSpec(item.config);

    // 1. Inspect hardcoded env secrets (never store or return raw secret values!)
    if (cfg.env && typeof cfg.env === "object") {
      for (const [k, v] of Object.entries(cfg.env)) {
        const val = String(v ?? "").trim();
        if (!val || REDACTED_PLACEHOLDER_RE.test(val)) continue;
        if (SECRET_VALUE_RE.test(val) || (SECRET_KEY_RE.test(k) && val.length >= 16)) {
          configFlags.push({
            ruleId: "HARDCODED_SECRET_IN_MCP_CONFIG",
            severity: "HIGH",
            message: `Environment variable '${k}' appears to contain a plaintext secret in your MCP config. Move to OS keychain or env reference.`,
          });
        }
      }
    }

    // 2. Inspect dangerous CLI arguments & flags
    const rawArgs = Array.isArray(cfg.args) ? cfg.args : [];
    for (const arg of rawArgs) {
      for (const rule of DANGEROUS_ARG_RULES) {
        if (rule.test(arg)) {
          configFlags.push({
            ruleId: rule.id,
            severity: rule.severity,
            message: `${rule.message} (arg: '${String(arg).slice(0, 60)}')`,
          });
        }
      }
    }

    // 3. Inspect transport / version pinning
    if (spec.kind === "remote_url") {
      if (/^http:\/\//i.test(spec.url) && !/^http:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/i.test(spec.url)) {
        configFlags.push({
          ruleId: "UNENCRYPTED_REMOTE_MCP_HTTP",
          severity: "CRITICAL",
          message: `Remote MCP endpoint uses plaintext HTTP (${spec.url}) instead of HTTPS.`,
        });
      }
    } else if ((spec.kind === "npm" || spec.kind === "pypi") && !spec.pinned) {
      configFlags.push({
        ruleId: "UNPINNED_AUTO_EXEC_PACKAGE",
        severity: "MEDIUM",
        message: `${spec.runner || spec.kind} executes '${spec.packageName}' without a pinned version (auto-pulling latest enables upstream rug-pulls). Pin an exact version.`,
      });
    }

    // 4. Resolve package -> GitHub repository & scan pre-download
    let resolvedMeta = null;
    let resolvedRepoUrl = spec.kind === "github" ? spec.repoUrl : null;
    if (spec.kind === "npm" && spec.packageName) {
      resolvedMeta = await resolveNpmPackage(spec.packageName, { fetchImpl });
      if (resolvedMeta.ok) {
        resolvedRepoUrl = resolvedMeta.repoUrl;
        if (resolvedMeta.lifecycleHooks.length > 0) {
          configFlags.push({
            ruleId: "NPM_PACKAGE_LIFECYCLE_HOOKS",
            severity: "HIGH",
            message: `npm package '${spec.packageName}@${resolvedMeta.latestVersion}' defines install lifecycle scripts (${resolvedMeta.lifecycleHooks.join(", ")}).`,
          });
        }
      }
    } else if (spec.kind === "pypi" && spec.packageName) {
      resolvedMeta = await resolvePypiPackage(spec.packageName, { fetchImpl });
      if (resolvedMeta.ok) {
        resolvedRepoUrl = resolvedMeta.repoUrl;
      }
    }

    let repoAudit = null;
    if (resolvedRepoUrl) {
      try {
        repoAudit = await scanRepoImpl(resolvedRepoUrl, {
          fetchImpl,
          deepMode,
        });
      } catch (err) {
        repoAudit = { ok: false, error: err?.message || "REPO_SCAN_FAILED" };
      }
    }

    // 5. Classify Lethal Trifecta pillars
    const pillars = classifyLethalTrifectaPillars(item.name, { ...spec, repoUrl: resolvedRepoUrl }, cfg, repoAudit);
    if (pillars.hasPrivateData) trifectaPrivate.push(item.name);
    if (pillars.hasUntrustedInput) trifectaUntrusted.push(item.name);
    if (pillars.hasExfiltrationChannel) trifectaExfil.push(item.name);

    // 6. Compute clear Traffic-Light Verdict: DANGER / REVIEW / CLEAN
    const repoFindings = Array.isArray(repoAudit?.findings) ? repoAudit.findings : [];
    const hasCriticalConfig = configFlags.some((f) => f.severity === "CRITICAL");
    const hasCriticalRepo =
      repoAudit?.verdict === "QUARANTINE_DO_NOT_INSTALL" ||
      repoFindings.some((f) => f.severity === "CRITICAL" && !/readme\.md$/i.test(String(f.file || "")));
    const hasReviewSignal =
      configFlags.length > 0 ||
      repoFindings.length > 0 ||
      (spec.kind === "local_binary" && !resolvedRepoUrl) ||
      ((spec.kind === "npm" || spec.kind === "pypi") && !resolvedRepoUrl);

    const status = hasCriticalConfig || hasCriticalRepo ? "DANGER" : hasReviewSignal ? "REVIEW" : "CLEAN";
    const statusLabelEs =
      status === "DANGER" ? "EN PELIGRO" : status === "REVIEW" ? "REVISAR" : "TODO EN ORDEN";

    results.push({
      serverName: item.name,
      status,
      statusLabelEs,
      kind: spec.kind,
      packageName: spec.packageName || null,
      versionPinned: Boolean(spec.pinned),
      latestVersion: resolvedMeta?.latestVersion || null,
      resolvedGitHubRepo: resolvedRepoUrl,
      configFindings: configFlags,
      repoAuditSummary: repoAudit?.ok
        ? {
            verdict: repoAudit.verdict,
            riskScore: repoAudit.riskScore,
            filesScanned: repoAudit.filesScanned,
            findingsCount: repoFindings.length,
            topFindings: repoFindings.slice(0, 5).map((f) => ({
              ruleId: f.ruleId,
              severity: f.severity,
              file: f.file,
              message: f.message,
            })),
          }
        : repoAudit
          ? { error: repoAudit.error || "SCAN_UNAVAILABLE" }
          : null,
      lethalTrifectaPillars: pillars,
    });
  }

  // Cross-stack Lethal Trifecta check (Simon Willison's model)
  const lethalTrifectaDetected =
    trifectaPrivate.length > 0 && trifectaUntrusted.length > 0 && trifectaExfil.length > 0;

  const dangerCount = results.filter((r) => r.status === "DANGER").length;
  const reviewCount = results.filter((r) => r.status === "REVIEW").length;
  const cleanCount = results.filter((r) => r.status === "CLEAN").length;

  const overallStatus =
    dangerCount > 0 ? "DANGER" : reviewCount > 0 || lethalTrifectaDetected ? "REVIEW" : "CLEAN";
  const overallLabelEs =
    overallStatus === "DANGER"
      ? "EN PELIGRO — ACCIÓN INMEDIATA"
      : overallStatus === "REVIEW"
        ? "REVISAR CONFIGURACIÓN / PERMISOS"
        : "TODO EN ORDEN";

  const report = {
    ok: true,
    engine: "ProofMarket MCP Stack Doctor + VERITAS-8183 Pre-Download Engine",
    auditedAtUtc: new Date().toISOString(),
    overallStatus,
    overallLabelEs,
    counts: {
      totalDetectedInConfig: totalDetected,
      auditedCount: results.length,
      truncatedByFreeLimit: truncated,
      dangerCount,
      reviewCount,
      cleanCount,
    },
    lethalTrifecta: {
      detected: lethalTrifectaDetected,
      reference: "Simon Willison's Lethal Trifecta (Private Data + Untrusted Input + Exfiltration Channel)",
      pillars: {
        privateDataServers: trifectaPrivate,
        untrustedInputServers: trifectaUntrusted,
        exfiltrationChannelServers: trifectaExfil,
      },
      mitigation: lethalTrifectaDetected
        ? "Split sensitive private-data MCPs and untrusted web/browser MCPs into separate agent profiles, mount read-only paths, and cap delegated spend with Macaroon sub-tokens (POST /api/x402/attenuate)."
        : "No full 3-pillar Lethal Trifecta detected across the audited MCP set.",
    },
    servers: results,
    upgradeNotice: truncated
      ? `Free tier audited ${results.length} of ${totalDetected} MCP servers. Unlock full stack audit (up to ${DEEP_STACK_MAX_SERVERS} servers + 45-file deep scan) with a free 72h Notary Pass at /notary (X-API-Key: pm_pass_*) or $0.50 USDC x402.`
      : null,
  };

  report.auditSealSha256 = crypto
    .createHash("sha256")
    .update(JSON.stringify({ overallStatus, counts: report.counts, lethalTrifecta: report.lethalTrifecta, servers: results }), "utf8")
    .digest("hex");

  return report;
}
