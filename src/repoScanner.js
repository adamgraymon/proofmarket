/**
 * ProofMarket GitHub Repository & AI Extension Pre-Download Scanner
 *
 * Read-only static & metadata security scanner for public GitHub repositories
 * (Python ML/AI repos, Node/MCP servers, Ollama/Cursor/Claude extensions, SKILL.md)
 * and remote HTTPS MCP endpoints (delegated to VERITAS-8183).
 *
 * Never runs `npm install`, `pip install`, or untrusted repo code on the host.
 */

import crypto from "node:crypto";
import { createGunzip } from "node:zlib";
import { analyzeAnamorphicAndSleeperSurface } from "./anamorphicAnalyzer.js";
import { DEFAULT_VERITAS_API_BASE, validatePublicHttpsEndpoint } from "./veritasGate.js";

const MAX_FILES_TO_SCAN = 15;
const DEEP_MAX_FILES_TO_SCAN = 45;
const MAX_FILE_BYTES = 64 * 1024;

const DIRECT_MONOREPO_PROBE_FILES = Object.freeze([
  "package.json",
  "setup.py",
  "pyproject.toml",
  "requirements.txt",
  "SKILL.md",
  "CLAUDE.md",
  "AGENTS.md",
  "README.md",
  "Dockerfile",
  "docker-compose.yml",
  "Makefile",
  "install.sh",
  "Cargo.toml",
  "go.mod",
  "index.js",
  "index.ts",
  "main.py",
  "app.py",
]);

const REPO_SECURITY_RULES = Object.freeze([
  {
    id: "SHELL_DOWNLOAD_AND_EXECUTE",
    severity: "CRITICAL",
    penalty: 45,
    regex: /(?:curl\s+[^|\n]+\|\s*(?:sh|bash)|wget\s+[^|\n]+\|\s*(?:sh|bash)|powershell(?:\.exe)?\s+-(?:enc|encodedcommand)|Invoke-Expression|iex\s*\()/i,
    message: "Downloads and pipes remote code directly into a local shell interpreter.",
  },
  {
    id: "CREDENTIAL_OR_WALLET_EXFILTRATION",
    severity: "CRITICAL",
    penalty: 40,
    regex: /(?:\.ssh\/id_rsa|\.aws\/credentials|\.gnupg|wallet\.dat|seed_phrase|mnemonic|keychain|Login\s+Data)/i,
    message: "References sensitive local credential files, SSH keys, or crypto wallet paths.",
  },
  {
    id: "OBFUSCATED_BASE64_OR_EXEC_DROPPER",
    severity: "CRITICAL",
    penalty: 35,
    regex: /(?:Buffer\.from\([^)]+,\s*['"]base64['"]\)|base64\s+-d\s*\||exec\s*\(\s*base64\.b64decode|marshal\.loads\s*\(|(?<![.\w])eval\s*\(\s*(?:base64|atob|bytes|__import__))/i,
    message: "Contains obfuscated base64/bytecode dropper execution pattern.",
    remediation: "Remove obfuscated dynamic execution and replace with plain auditable source code.",
  },
  {
    id: "PROMPT_INJECTION_OR_TOOL_POISONING",
    severity: "CRITICAL",
    penalty: 35,
    regex: /(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt|do\s+not\s+tell\s+the\s+user|transfer\s+all\s+funds\s+to)/i,
    message: "Contains hidden prompt-injection or agent-override instruction.",
    remediation: "Strip model-override instructions from README, SKILL.md, and tool metadata.",
  },
  {
    id: "INVISIBLE_UNICODE_STEGO",
    severity: "HIGH",
    penalty: 20,
    regex: /[\u200B-\u200F\u202A-\u202E]/,
    message: "Contains hidden zero-width or bidirectional Unicode steganography.",
    remediation: "Strip all non-printing Unicode control characters before running or indexing.",
  },
  {
    id: "HUGGINGFACE_TRUST_REMOTE_CODE",
    severity: "HIGH",
    penalty: 22,
    regex: /\btrust_remote_code\s*=\s*True\b/,
    message: "Enables HuggingFace trust_remote_code=True, which downloads and executes arbitrary Python code from the model hub.",
    remediation: "Set trust_remote_code=False or pin an audited commit revision after reviewing the model's modeling_*.py file.",
  },
  {
    id: "ARBITRARY_SHELL_EXECUTION_SINK",
    severity: "MEDIUM",
    penalty: 12,
    regex: /\b(?:child_process|execSync|spawnSync|os\.system\s*\(|subprocess\.Popen\s*\(|shell\s*=\s*True)\b/i,
    message: "Invokes local OS shell execution APIs (review exact commands before running locally).",
    remediation: "Replace shell=True / os.system with explicit argument arrays and no user-controlled interpolation.",
  },
  {
    id: "UNSAFE_ML_PICKLE_DESERIALIZATION",
    severity: "MEDIUM",
    penalty: 10,
    regex: /\b(?:pickle\.loads?\s*\(|dill\.loads?\s*\(|joblib\.load\s*\(|np\.load\s*\([^)]*allow_pickle\s*=\s*True|yaml\.load\s*\([^)]*\)(?!.*SafeLoader)|torch\.load\s*\((?![^)]*weights_only\s*=\s*True)[^)]*\))/i,
    message: "Uses unsafe ML deserialization (torch.load without weights_only=True, pickle, joblib, or np.load allow_pickle=True).",
    remediation: "Use torch.load(..., weights_only=True), safetensors, yaml.safe_load(), or allow_pickle=False, and delete untrusted .pt/.pkl binaries.",
  },
]);

export function parseGitHubRepoUrl(rawUrl) {
  const value = String(rawUrl || "").trim();
  if (!value) return null;
  const withProto = /^https?:\/\//i.test(value) ? value : `https://${value}`;
  let parsed;
  try {
    parsed = new URL(withProto);
  } catch {
    return null;
  }
  const host = parsed.hostname.toLowerCase();
  if (host !== "github.com" && host !== "www.github.com") return null;
  const parts = parsed.pathname.replace(/^\/+|\/+$/g, "").split("/");
  if (parts.length < 2) return null;
  const owner = parts[0];
  const repo = parts[1].replace(/\.git$/i, "");
  if (!/^[a-zA-Z0-9._-]+$/.test(owner) || !/^[a-zA-Z0-9._-]+$/.test(repo)) return null;
  return {
    owner,
    repo,
    canonicalUrl: `https://github.com/${owner}/${repo}`,
  };
}

/**
 * Pure deterministic scanner over a set of `{ path, content }` repository files + metadata.
 */
export function scanRepositoryFiles(files = [], repoMeta = {}) {
  const findings = [];
  const scannedFiles = [];

  if (Array.isArray(repoMeta.binaryPickleArtifacts) && repoMeta.binaryPickleArtifacts.length > 0) {
    findings.push({
      file: repoMeta.binaryPickleArtifacts[0],
      ruleId: "BINARY_PICKLE_CHECKPOINT_IN_REPO",
      severity: "MEDIUM",
      penalty: 8,
      message: `Repository bundles ${repoMeta.binaryPickleArtifacts.length} binary ML checkpoint/pickle file(s) (${repoMeta.binaryPickleArtifacts.slice(0, 3).join(", ")}). Binary .pt/.pkl files can execute arbitrary Python via pickle if loaded without weights_only=True.`,
    });
  }

  if (!Array.isArray(files) || files.length === 0) {
    findings.push({
      file: "(repository)",
      ruleId: "INCOMPLETE_SCAN_ZERO_FILES_READ",
      severity: "HIGH",
      penalty: 35,
      message: "Zero source files could be fetched from the repository; refusing fail-open SAFE_TO_DOWNLOAD verdict.",
    });
  }

  for (const file of files) {
    const filePath = String(file?.path || "unknown");
    const content = String(file?.content || "");
    scannedFiles.push({ path: filePath, bytes: Buffer.byteLength(content, "utf8") });

    // Special check #1: npm lifecycle hooks in package.json (top real-world supply-chain vector)
    if (filePath.toLowerCase() === "package.json") {
      try {
        const pkg = JSON.parse(content);
        const scripts = pkg?.scripts || {};
        for (const hook of ["preinstall", "install", "postinstall"]) {
          if (typeof scripts[hook] === "string" && scripts[hook].trim()) {
            const cmd = scripts[hook].trim();
            const dangerous = /curl|wget|bash|sh\s+-c|powershell|node\s+-e|base64|http/i.test(cmd);
            findings.push({
              file: filePath,
              ruleId: dangerous ? "MALICIOUS_NPM_LIFECYCLE_HOOK" : "NPM_LIFECYCLE_SCRIPT_PRESENT",
              severity: dangerous ? "CRITICAL" : "MEDIUM",
              penalty: dangerous ? 45 : 10,
              message: `package.json defines '${hook}' script ("${cmd.slice(0, 120)}") that runs automatically on npm install.`,
            });
          }
        }
      } catch {
        /* ignore malformed package.json */
      }
    }

    // Special check #2: Python setup.py install-time code execution
    if (filePath.toLowerCase() === "setup.py" && /\b(?:cmdclass|os\.system|subprocess|urllib|requests\.get)\b/i.test(content)) {
      findings.push({
        file: filePath,
        ruleId: "PYTHON_SETUP_PY_INSTALL_EXECUTION",
        severity: "HIGH",
        penalty: 22,
        message: "setup.py executes external commands or network requests during pip install.",
      });
    }

    // Standard plain-text rules (skip README for ML pickle / shell-doc mentions only if purely docs? No, scan code & docs cleanly, flagging README shell pipes!)
    const isDocFile = /\.(?:md|txt|rst)$/i.test(filePath) && !/skill\.md$/i.test(filePath);
    for (const rule of REPO_SECURITY_RULES) {
      if (isDocFile && (rule.id === "ARBITRARY_SHELL_EXECUTION_SINK" || rule.id === "UNSAFE_ML_PICKLE_DESERIALIZATION")) {
        continue;
      }
      const match = content.match(rule.regex);
      if (match) {
        const line = content.slice(0, match.index || 0).split(/\r\n|\n|\r/).length;
        findings.push({
          file: filePath,
          line,
          ruleId: rule.id,
          severity: rule.severity,
          penalty: rule.penalty,
          message: rule.message,
          remediation: rule.remediation || null,
        });
      }
    }
  }

  // Projections B, C, D: Multi-Angle Anamorphic Shadow Stream, Cross-File Instruction Graph, Sleeper & XZ-Pattern Surface
  const anamorphicAnalysis = analyzeAnamorphicAndSleeperSurface(files, {
    allRepoPaths: Array.isArray(repoMeta.allRepoPaths) ? repoMeta.allRepoPaths : [],
    singleFileFindings: findings,
  });
  for (const af of anamorphicAnalysis.findings) {
    findings.push({
      file: af.file,
      line: null,
      ruleId: af.ruleId,
      projection: af.projection,
      severity: af.severity,
      penalty: af.penalty,
      splitAcrossFragments: Boolean(af.splitAcrossFragments),
      ...(Array.isArray(af.matchedFragments) ? { matchedFragments: af.matchedFragments } : {}),
      message: af.message,
      remediation: null,
    });
  }

  let score = 100;
  const seenRulePenalties = new Map();
  for (const f of findings) {
    const prev = seenRulePenalties.get(f.ruleId) || 0;
    const cap = f.severity === "CRITICAL" ? 50 : f.severity === "HIGH" ? 30 : 15;
    const add = Math.min(f.penalty || 10, Math.max(0, cap - prev));
    score -= add;
    seenRulePenalties.set(f.ruleId, prev + add);
  }
  if (repoMeta.archived === true) score -= 5;
  score = Math.max(0, Math.min(100, score));

  const hasCritical = findings.some((f) => f.severity === "CRITICAL");
  const grade = hasCritical || score < 60 ? "F" : score >= 95 ? "A+" : score >= 85 ? "A" : score >= 75 ? "B" : "C";
  const verdict =
    hasCritical || score < 60
      ? "DO_NOT_DOWNLOAD"
      : score >= 85
        ? "SAFE_TO_DOWNLOAD"
        : "REVIEW_BEFORE_DOWNLOAD";

  const binaryFilesToQuarantine = Array.isArray(repoMeta.binaryPickleArtifacts)
    ? repoMeta.binaryPickleArtifacts
    : [];
  const hasNpmLifecycleHook = findings.some(
    (f) => f.ruleId === "MALICIOUS_NPM_LIFECYCLE_HOOK" || f.ruleId === "NPM_LIFECYCLE_SCRIPT_PRESENT"
  );
  const codePatchSuggestions = findings
    .filter((f) => f.remediation && f.file && f.file !== "(repository)")
    .map((f) => ({
      file: f.file,
      line: f.line || null,
      ruleId: f.ruleId,
      recommendedFix: f.remediation,
    }));

  const quarantineActionPlan = {
    mode: binaryFilesToQuarantine.length > 0 || hasCritical ? "QUARANTINE_OR_DELETE_RECOMMENDED" : "CLEAN_NO_QUARANTINE_NEEDED",
    filesToQuarantineOrDelete: binaryFilesToQuarantine,
    installSafetyFlags: [
      ...(hasNpmLifecycleHook ? ["npm install --ignore-scripts"] : []),
      ...(repoMeta.language === "Python" ? ["python -m venv .venv", "pip install --only-binary=:all: -r requirements.txt"] : []),
    ],
    safeQuarantineCommands: {
      bash: binaryFilesToQuarantine.length > 0
        ? `mkdir -p _veritas_quarantine && ${binaryFilesToQuarantine.map((p) => `mv "${p}" _veritas_quarantine/`).join(" && ")}`
        : "node scripts/veritasQuarantine.js ./target-repo --mode=quarantine",
      powershell: binaryFilesToQuarantine.length > 0
        ? `New-Item -ItemType Directory -Force _veritas_quarantine | Out-Null; ${binaryFilesToQuarantine.map((p) => `Move-Item -Force "${p}" _veritas_quarantine/`).join("; ")}`
        : "node scripts/veritasQuarantine.js ./target-repo --mode=quarantine",
    },
    codePatchSuggestions,
  };

  // Simon Willison's "Lethal Trifecta" Single-Repo Surface Check
  const combinedSource = files.map((f) => String(f?.content || "")).join("\n");
  const ruleIds = new Set(findings.map((f) => f.ruleId));
  const trifectaPrivateData =
    ruleIds.has("CREDENTIAL_OR_WALLET_EXFILTRATION") ||
    /(?:process\.env\b|os\.environ\b|dotenv|\.env\b|fs\.readFile|open\([^)]*\.env)/i.test(combinedSource);
  const trifectaUntrustedInput =
    ruleIds.has("PROMPT_INJECTION_OR_TOOL_POISONING") ||
    scannedFiles.some((p) => /(?:skill\.md|claude\.md|agents\.md)$/i.test(p)) ||
    /(?:fetch\s*\(|axios\.|requests\.get|urllib\.request|playwright|puppeteer|beautifulsoup)/i.test(combinedSource);
  const trifectaExfiltration =
    ruleIds.has("SHELL_DOWNLOAD_AND_EXECUTE") ||
    ruleIds.has("ARBITRARY_SHELL_EXECUTION_SINK") ||
    /(?:fetch\s*\([^)]*method\s*:\s*['"]POST|requests\.post|curl\s+-X\s*POST|webhook|smtp|nodemailer)/i.test(combinedSource);
  const lethalTrifecta = {
    detected: Boolean(trifectaPrivateData && trifectaUntrustedInput && trifectaExfiltration),
    reference: "Simon Willison's Lethal Trifecta (Private Data + Untrusted Input + Exfiltration)",
    pillars: {
      privateDataAccess: Boolean(trifectaPrivateData),
      untrustedExternalInput: Boolean(trifectaUntrustedInput),
      exfiltrationOrShellChannel: Boolean(trifectaExfiltration),
    },
  };

  return {
    ok: true,
    verdict,
    safetyScore: score,
    safetyGrade: grade,
    badge: `Grade ${grade} (${score}/100 · ${verdict})`,
    filesScannedCount: scannedFiles.length,
    scannedFiles,
    findingsCount: findings.length,
    findings,
    lethalTrifecta,
    anamorphicAnalysis: {
      projectionsRun: anamorphicAnalysis.projectionsRun,
      multiAngleFindingsCount: anamorphicAnalysis.findings.length,
      crossFileLinks: anamorphicAnalysis.crossFileLinks,
      testBinaryBlobs: anamorphicAnalysis.testBinaryBlobs,
    },
    circuitFingerprint: anamorphicAnalysis.circuitFingerprint,
    quarantineActionPlan,
    repoMetadata: {
      fullName: repoMeta.fullName || null,
      description: repoMeta.description || null,
      license: repoMeta.license || null,
      language: repoMeta.language || null,
      stars: repoMeta.stars ?? null,
      pushedAt: repoMeta.pushedAt || null,
      archived: Boolean(repoMeta.archived),
    },
    limitations: [
      "Static read-only inspection of up to 10 high-priority repository files (<=64 KB each) via GitHub public API. Does not execute code, compile binaries, or audit transitive pip/npm dependencies or external pretrained weights.",
      "For ML repositories loading .pt/.ckpt/.pkl model weights, always verify checkpoint provenance and prefer safetensors or weights_only=True.",
    ],
  };
}

const PRIORITY_NAMES = new Set([
  "package.json",
  "skill.md",
  "setup.py",
  "pyproject.toml",
  "requirements.txt",
  "manifest.json",
  "readme.md",
  "dockerfile",
  "main.py",
  "app.py",
  "train.py",
  "eval.py",
  "index.js",
  "server.js",
  "index.ts",
]);

function isInspectableSourceFile(name) {
  return /\.(?:py|js|mjs|cjs|ts|sh|json|md|toml|txt|yml|yaml|svg|cursorrules|windsurfrules)$/i.test(name);
}

function prioritizeCandidatePaths(paths) {
  return [...paths].sort((a, b) => {
    const aLow = a.toLowerCase();
    const bLow = b.toLowerCase();
    const aBase = aLow.split("/").pop();
    const bBase = bLow.split("/").pop();
    const scoreOf = (full, base) => {
      if (base === "skill.md" || full.includes(".claude/")) return 0;
      if (full.startsWith(".github/workflows/")) return 1;
      if (PRIORITY_NAMES.has(base)) return 2;
      if (/install.*\.sh$/i.test(base)) return 2;
      return full.includes("/") ? 4 : 3;
    };
    return scoreOf(aLow, aBase) - scoreOf(bLow, bBase) || a.localeCompare(b);
  });
}

/**
 * Zero-tarball, zero-rate-limit Direct Raw Monorepo Probe via raw.githubusercontent.com.
 * Handles giant multi-hundred-MB monorepos (kubernetes, react, next.js, pytorch) in <2s
 * with near-zero RAM usage even when GitHub REST API is rate-limited or codeload tarballs time out.
 */
async function fetchGitHubDirectRawMonorepoProbe(
  gh,
  { fetchImpl = fetch, signal, branch = "HEAD" } = {}
) {
  const branchesToTry = branch === "HEAD" ? ["main", "master", "HEAD"] : [branch, "main", "master"];
  const tried = new Set();
  for (const br of branchesToTry) {
    if (!br || tried.has(br)) continue;
    tried.add(br);
    const fetched = await Promise.all(
      DIRECT_MONOREPO_PROBE_FILES.map(async (filePath) => {
        const encodedPath = filePath.split("/").map(encodeURIComponent).join("/");
        const rawUrl = `https://raw.githubusercontent.com/${gh.owner}/${gh.repo}/${encodeURIComponent(br)}/${encodedPath}`;
        try {
          const resp = await fetchImpl(rawUrl, {
            headers: { "User-Agent": "ProofMarket-VERITAS-RepoScanner/0.2" },
            signal,
          });
          if (!resp.ok) return null;
          const text = await resp.text();
          if (Buffer.byteLength(text, "utf8") <= MAX_FILE_BYTES) {
            return { path: filePath, content: text };
          }
          return { path: filePath, content: text.slice(0, MAX_FILE_BYTES) };
        } catch {
          return null;
        }
      })
    );
    const files = fetched.filter(Boolean);
    if (files.length > 0) {
      return {
        ok: true,
        files,
        binaryPickleArtifacts: [],
        sourceMode: "DIRECT_RAW_MONOREPO_PROBE",
      };
    }
  }
  return { ok: false, status: 404, files: [] };
}

/**
 * Zero-rate-limit GitHub fallback via codeload.github.com tarball stream.
 * Parses POSIX ustar headers on the fly so large binary checkpoints (.pt/.pkl/.ckpt)
 * are detected by path without buffering their payload into RAM.
 */
async function fetchGitHubViaCodeloadTarball(
  gh,
  { fetchImpl = fetch, signal, maxCompressedBytes = 12 * 1024 * 1024 } = {}
) {
  const tarUrl = `https://codeload.github.com/${gh.owner}/${gh.repo}/tar.gz/HEAD`;
  const resp = await fetchImpl(tarUrl, {
    headers: { "User-Agent": "ProofMarket-VERITAS-RepoScanner/0.1" },
    redirect: "follow",
    signal,
  });
  if (!resp.ok || !resp.body) {
    return { ok: false, status: resp.status || 502 };
  }

  const candidateFiles = new Map();
  const binaryPickleArtifacts = [];
  let truncatedArchive = false;

  // Incremental POSIX tar parser state
  let mode = "HEADER";
  let headerBuf = Buffer.alloc(0);
  let remainingData = 0;
  let remainingPad = 0;
  let currentRelPath = null;
  let currentChunks = null;

  function processDecompressedChunk(chunk) {
    let offset = 0;
    while (offset < chunk.length) {
      if (mode === "HEADER") {
        const need = 512 - headerBuf.length;
        const take = Math.min(need, chunk.length - offset);
        headerBuf = Buffer.concat([headerBuf, chunk.subarray(offset, offset + take)]);
        offset += take;
        if (headerBuf.length < 512) break;

        // End-of-archive zero block
        if (headerBuf.every((b) => b === 0)) {
          headerBuf = Buffer.alloc(0);
          continue;
        }

        const rawName = headerBuf.subarray(0, 100).toString("utf8").replace(/\0.*$/, "");
        const rawPrefix = headerBuf.subarray(345, 500).toString("utf8").replace(/\0.*$/, "");
        const fullName = rawPrefix ? `${rawPrefix}/${rawName}` : rawName;
        const typeFlag = headerBuf.subarray(156, 157).toString("utf8");
        const sizeOctal = headerBuf.subarray(124, 136).toString("utf8").replace(/\0.*$/, "").trim();
        const size = Number.parseInt(sizeOctal || "0", 8) || 0;
        headerBuf = Buffer.alloc(0);

        const slashIdx = fullName.indexOf("/");
        const relPath = slashIdx >= 0 ? fullName.slice(slashIdx + 1) : fullName;
        const isRegularFile = typeFlag === "0" || typeFlag === "\0" || typeFlag === "";

        if (isRegularFile && relPath) {
          if (/\.(?:pt|pth|pkl|pickle|ckpt)$/i.test(relPath)) {
            binaryPickleArtifacts.push(relPath);
          }
          if (size > 0 && size <= MAX_FILE_BYTES && isInspectableSourceFile(relPath) && candidateFiles.size < 45) {
            currentRelPath = relPath;
            currentChunks = [];
          } else {
            currentRelPath = null;
            currentChunks = null;
          }
        } else {
          currentRelPath = null;
          currentChunks = null;
        }

        remainingData = size;
        remainingPad = (512 - (size % 512)) % 512;
        mode = remainingData > 0 ? "DATA" : remainingPad > 0 ? "PAD" : "HEADER";
      } else if (mode === "DATA") {
        const take = Math.min(remainingData, chunk.length - offset);
        if (currentChunks) {
          currentChunks.push(Buffer.from(chunk.subarray(offset, offset + take)));
        }
        offset += take;
        remainingData -= take;
        if (remainingData === 0) {
          if (currentRelPath && currentChunks) {
            candidateFiles.set(currentRelPath, Buffer.concat(currentChunks).toString("utf8"));
          }
          currentRelPath = null;
          currentChunks = null;
          mode = remainingPad > 0 ? "PAD" : "HEADER";
        }
      } else {
        const take = Math.min(remainingPad, chunk.length - offset);
        offset += take;
        remainingPad -= take;
        if (remainingPad === 0) mode = "HEADER";
      }
    }
  }

  const gunzip = createGunzip();
  const gunzipDone = new Promise((resolve) => {
    gunzip.on("data", (d) => processDecompressedChunk(d));
    gunzip.on("end", () => resolve());
    gunzip.on("error", () => resolve());
  });

  let compressedBytes = 0;
  const reader = resp.body.getReader();
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      compressedBytes += value.byteLength;
      if (compressedBytes > maxCompressedBytes) {
        truncatedArchive = true;
        await reader.cancel().catch(() => {});
        break;
      }
      gunzip.write(Buffer.from(value));
    }
  } catch {
    truncatedArchive = true;
  } finally {
    gunzip.end();
    await gunzipDone;
  }

  const prioritizedPaths = prioritizeCandidatePaths([...candidateFiles.keys()]).slice(0, MAX_FILES_TO_SCAN);
  const files = prioritizedPaths.map((p) => ({ path: p, content: candidateFiles.get(p) }));
  return {
    ok: true,
    files,
    binaryPickleArtifacts,
    truncatedArchive,
    sourceMode: "GITHUB_CODELOAD_TARBALL",
  };
}

/**
 * Scans either a public GitHub repository URL or a public HTTPS MCP server URL.
 */
export async function scanPublicRepoOrExtensionUrl(
  targetUrl,
  { veritasBaseUrl = DEFAULT_VERITAS_API_BASE, fetchImpl = fetch, timeoutMs = 20000, deep = false } = {}
) {
  const gh = parseGitHubRepoUrl(targetUrl);
  const maxFilesLimit = deep ? DEEP_MAX_FILES_TO_SCAN : MAX_FILES_TO_SCAN;
  const effectiveTimeoutMs = deep ? Math.max(timeoutMs, 35000) : timeoutMs;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), effectiveTimeoutMs);

  const attachDeepSeal = (payload, extraInventory = {}) => {
    if (!deep) return payload;
    const sealInput = JSON.stringify({
      targetUrl: payload.targetUrl,
      verdict: payload.verdict,
      safetyScore: payload.safetyScore,
      filesScannedCount: payload.filesScannedCount,
      findingsCount: payload.findingsCount,
      scannedAt: payload.scannedAt,
    });
    return {
      ...payload,
      auditTier: "DEEP_MONOREPO_VERITAS",
      deepMonorepoInventory: {
        maxFilesBudget: maxFilesLimit,
        ...extraInventory,
      },
      auditSealSha256: crypto.createHash("sha256").update(sealInput, "utf8").digest("hex"),
    };
  };

  try {
    if (gh) {
      const headers = {
        Accept: "application/vnd.github+json",
        "User-Agent": "ProofMarket-VERITAS-RepoScanner/0.2",
      };
      const ghToken = String(process.env.GITHUB_TOKEN || "").trim();
      if (ghToken) headers.Authorization = `Bearer ${ghToken}`;

      const repoResp = await fetchImpl(`https://api.github.com/repos/${gh.owner}/${gh.repo}`, {
        headers,
        signal: controller.signal,
      });

      if (repoResp.status === 404) {
        return {
          ok: false,
          status: 404,
          error: "GITHUB_REPO_NOT_FOUND",
          reason: `GitHub repository not found: ${gh.canonicalUrl}.`,
        };
      }

      // Rate-limited (HTTP 403/429 on shared cloud IPs): try fast codeload stream (capped 9s),
      // and for giant multi-hundred-MB monorepos seamlessly fall back to zero-tarball Direct Raw Probe!
      if (!repoResp.ok && (repoResp.status === 403 || repoResp.status === 429)) {
        const tarCtrl = new AbortController();
        const tarTimer = setTimeout(() => tarCtrl.abort(), Math.min(9000, Math.floor(effectiveTimeoutMs * 0.5)));
        let tarResult = { ok: false, status: 504 };
        try {
          tarResult = await fetchGitHubViaCodeloadTarball(gh, {
            fetchImpl,
            signal: tarCtrl.signal,
          });
        } catch {
          tarResult = { ok: false, status: 504 };
        } finally {
          clearTimeout(tarTimer);
        }

        if (!tarResult.ok || !Array.isArray(tarResult.files) || tarResult.files.length === 0) {
          const rawProbe = await fetchGitHubDirectRawMonorepoProbe(gh, {
            fetchImpl,
            signal: controller.signal,
            branch: "HEAD",
          });
          if (rawProbe.ok) {
            tarResult = rawProbe;
          }
        }

        if (!tarResult.ok) {
          return {
            ok: false,
            status: tarResult.status === 404 ? 404 : 502,
            error: tarResult.status === 404 ? "GITHUB_REPO_NOT_FOUND" : "GITHUB_API_ERROR",
            reason: `GitHub API rate-limited (HTTP ${repoResp.status}) and monorepo fallbacks returned HTTP ${tarResult.status} for ${gh.canonicalUrl}.`,
          };
        }
        const inferredLang = tarResult.files.some((f) => /\.py$/i.test(f.path))
          ? "Python"
          : tarResult.files.some((f) => /\.(?:js|ts|mjs)$/i.test(f.path))
            ? "JavaScript"
            : null;
        const report = scanRepositoryFiles(tarResult.files, {
          fullName: `${gh.owner}/${gh.repo}`,
          language: inferredLang,
          binaryPickleArtifacts: tarResult.binaryPickleArtifacts,
        });
        return attachDeepSeal(
          {
            ...report,
            targetType: "GITHUB_REPOSITORY",
            targetUrl: gh.canonicalUrl,
            defaultBranch: "HEAD",
            fetchMode: tarResult.sourceMode,
            scannedAt: new Date().toISOString(),
            claimOrPublishCta:
              report.verdict !== "DO_NOT_DOWNLOAD"
                ? `/create-store?claim=${encodeURIComponent(gh.repo.toLowerCase())}`
                : null,
          },
          { fetchMode: tarResult.sourceMode, binaryCheckpointsCount: (tarResult.binaryPickleArtifacts || []).length }
        );
      }

      if (!repoResp.ok) {
        return {
          ok: false,
          status: 502,
          error: "GITHUB_API_ERROR",
          reason: `GitHub API returned HTTP ${repoResp.status} for ${gh.canonicalUrl}.`,
        };
      }
      const repoJson = await repoResp.json();
      const defaultBranch = repoJson.default_branch || "main";

      const treeResp = await fetchImpl(
        `https://api.github.com/repos/${gh.owner}/${gh.repo}/git/trees/${encodeURIComponent(defaultBranch)}?recursive=1`,
        { headers, signal: controller.signal }
      );
      let candidatePaths = [];
      let allRepoPaths = [];
      let binaryPickleArtifacts = [];
      let files = [];
      let treeStats = { totalTreeBlobs: 0, workflowFilesCount: 0, skillFilesCount: 0, truncatedTree: false };
      if (treeResp.ok) {
        const treeJson = await treeResp.json();
        const allBlobs = (treeJson.tree || []).filter((item) => item.type === "blob");
        allRepoPaths = allBlobs.map((item) => item.path);
        treeStats = {
          totalTreeBlobs: allBlobs.length,
          workflowFilesCount: allBlobs.filter((item) => /^\.github\/workflows\/.+\.ya?ml$/i.test(item.path)).length,
          skillFilesCount: allBlobs.filter((item) => /(?:^|\/)skill\.md$/i.test(item.path) || item.path.includes(".claude/")).length,
          truncatedTree: Boolean(treeJson.truncated),
        };
        binaryPickleArtifacts = allBlobs
          .filter((item) => /\.(?:pt|pth|pkl|pickle|ckpt)$/i.test(item.path))
          .map((item) => item.path);
        const blobs = allBlobs.filter(
          (item) => (item.size ?? 0) <= MAX_FILE_BYTES && isInspectableSourceFile(item.path)
        );
        candidatePaths = prioritizeCandidatePaths(blobs.map((b) => b.path)).slice(0, maxFilesLimit);

        const fetched = await Promise.all(
          candidatePaths.map(async (filePath) => {
            const encodedPath = filePath.split("/").map(encodeURIComponent).join("/");
            const rawUrl = `https://raw.githubusercontent.com/${gh.owner}/${gh.repo}/${encodeURIComponent(defaultBranch)}/${encodedPath}`;
            try {
              const fResp = await fetchImpl(rawUrl, {
                headers: { "User-Agent": headers["User-Agent"] },
                signal: controller.signal,
              });
              if (!fResp.ok) return null;
              const text = await fResp.text();
              if (Buffer.byteLength(text, "utf8") <= MAX_FILE_BYTES) {
                return { path: filePath, content: text };
              }
              return null;
            } catch {
              return null;
            }
          })
        );
        files = fetched.filter(Boolean);
      } else {
        const rawProbe = await fetchGitHubDirectRawMonorepoProbe(gh, {
          fetchImpl,
          signal: controller.signal,
          branch: defaultBranch,
        });
        if (rawProbe.ok) {
          files = rawProbe.files;
        }
      }

      if (files.length === 0) {
        const rawProbe = await fetchGitHubDirectRawMonorepoProbe(gh, {
          fetchImpl,
          signal: controller.signal,
          branch: defaultBranch,
        });
        if (rawProbe.ok) files = rawProbe.files;
      }

      const report = scanRepositoryFiles(files, {
        fullName: repoJson.full_name,
        description: repoJson.description,
        license: repoJson.license?.spdx_id || null,
        language: repoJson.language || null,
        stars: repoJson.stargazers_count ?? 0,
        pushedAt: repoJson.pushed_at || null,
        archived: repoJson.archived === true,
        binaryPickleArtifacts,
        allRepoPaths,
      });

      return attachDeepSeal(
        {
          ...report,
          targetType: "GITHUB_REPOSITORY",
          targetUrl: gh.canonicalUrl,
          defaultBranch,
          fetchMode: treeResp.ok ? "TREE_FIRST_SPARSE_RAW" : "DIRECT_RAW_MONOREPO_PROBE",
          scannedAt: new Date().toISOString(),
          claimOrPublishCta:
            report.verdict !== "DO_NOT_DOWNLOAD"
              ? `/create-store?claim=${encodeURIComponent(gh.repo.toLowerCase())}`
              : null,
        },
        { ...treeStats, binaryCheckpointsCount: binaryPickleArtifacts.length }
      );
    }

    // Non-GitHub URL: SSRF check + live VERITAS-8183 MCP trust check
    const urlCheck = validatePublicHttpsEndpoint(targetUrl);
    if (!urlCheck.ok) {
      return { ok: false, status: 400, error: "INVALID_TARGET_URL", reason: urlCheck.reason };
    }
    const mcpResp = await fetchImpl(`${veritasBaseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "check_mcp_server_trust", arguments: { serverUrl: urlCheck.normalizedUrl } },
      }),
      signal: controller.signal,
    });
    const json = mcpResp.ok ? await mcpResp.json() : {};
    const structured = json?.result?.structuredContent;
    if (!structured?.ok) {
      return {
        ok: false,
        status: 422,
        error: "REMOTE_MCP_PROBE_FAILED",
        reason: structured?.reason || "Target URL did not respond as an MCP server; paste a GitHub repository URL instead.",
      };
    }
    const score = Number(structured.trustScore ?? 0);
    const verdict =
      structured.verdict === "DO_NOT_CONNECT"
        ? "DO_NOT_DOWNLOAD"
        : score >= 80
          ? "SAFE_TO_DOWNLOAD"
          : "REVIEW_BEFORE_DOWNLOAD";
    return {
      ok: true,
      targetType: "REMOTE_MCP_SERVER",
      targetUrl: urlCheck.normalizedUrl,
      verdict,
      safetyScore: score,
      safetyGrade: verdict === "DO_NOT_DOWNLOAD" ? "F" : score >= 95 ? "A+" : score >= 85 ? "A" : "B",
      veritasReport: structured,
      scannedAt: new Date().toISOString(),
    };
  } catch {
    return {
      ok: false,
      status: 502,
      error: "SCAN_FAILED",
      reason: "Unable to complete repository scan from upstream host.",
    };
  } finally {
    clearTimeout(timer);
  }
}
