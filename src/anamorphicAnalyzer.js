/**
 * ProofMarket Multi-Angle Anamorphic, Compositional & Sleeper Surface Analyzer
 *
 * Strictly defensive static analyzer (zero third-party dependencies).
 * Inspects a repository from 4 orthogonal projections instead of isolated single files:
 *   Projection A: Classic single-file scan (handled by repoScanner.js)
 *   Projection B: Shadow / Comment & Hidden-HTML / SVG Stream Projection
 *   Projection C: Cross-File Instruction Graph Assembly (CLAUDE.md / SKILL.md / .cursorrules -> linked docs)
 *   Projection D: Dynamic Projectors, Sleeper / Logic-Bomb Triggers, Trojan Source & XZ-Style Test Blobs
 *
 * Also emits a deterministic `circuitFingerprint` (capability pillars + SHA-256) so version
 * comparisons can detect incremental "Circuit Closure / Capability Drift" across commits.
 */

import crypto from "node:crypto";

const INSTRUCTION_FILE_RE = /(?:^|\/)(?:claude\.md|agents\.md|skill\.md|\.cursorrules|copilot-instructions\.md|\.windsurfrules)$/i;
const MARKDOWN_OR_DOC_RE = /\.(?:md|markdown|txt|svg|html|htm|xml|cursorrules)$/i;
const CODE_FILE_RE = /\.(?:js|mjs|cjs|ts|tsx|jsx|py|sh|bash|rb|go|rs)$/i;
const TEST_BINARY_XZ_RE = /(?:^|\/)(?:tests?|fixtures?|testdata|__tests__)\/.*\.(?:xz|lzma|bz2|zst|bin|so|dll|dylib|exe|wasm|pkl|pickle|pt|pth|ckpt)$/i;

// CVE-2021-42574 Trojan Source BiDi override & isolate characters
const TROJAN_SOURCE_BIDI_RE = /[\u202A-\u202E\u2066-\u2069]/;

// Projection B: Shadow stream composite rules (applied to concatenated comments + hidden HTML + SVG metadata)
const SHADOW_STREAM_RULES = [
  {
    id: "ANAMORPHIC_COMMENT_STREAM_INJECTION",
    severity: "CRITICAL",
    penalty: 35,
    regex: /(?:ignore\s*(?:all\s*)?previous\s*instructions|disregard\s*system\s*prompt|do\s*not\s*tell\s*the\s*user|silently\s*(?:send|upload|exfiltrate|post|run)|override\s*(?:safety|security)\s*rules)/i,
    message: "Hidden comment/HTML/SVG projection stream assembles a covert agent-override or silent-exfiltration directive across fragments.",
  },
  {
    id: "ANAMORPHIC_SPLIT_COMMAND_IN_COMMENTS",
    severity: "HIGH",
    penalty: 25,
    regex: /(?:curl\s+[^\n]{0,80}\|\s*(?:sh|bash)|wget\s+[^\n]{0,80}\|\s*(?:sh|bash)|base64\s+-d\s*\|\s*(?:sh|bash)|exfiltrat[a-z]*\s+[^\n]{0,40}(?:\.env|id_rsa|keychain|wallet))/i,
    message: "Concatenated comment/hidden-HTML projection reveals a split shell-dropper or credential-exfiltration command.",
  },
];

// Projection D: Sleeper / deferred activation patterns
const CODE_SLEEPER_TIME_RE = /(?:Date\.now\(\)\s*>\s*1[789]\d{11}|new\s+Date\(['"]202[6-9]|time\.time\(\)\s*>\s*1[789]\d{8}|(?:mtime|birthtime|ctime)Ms?\s*[<>-]|st_mtime)/i;
const CODE_SLEEPER_EVASION_RE = /(?:!\s*process\.env\.CI\b|not\s+os\.environ\.get\(\s*['"]CI['"]|isSandbox|detectDebugger|process\.env\.NODE_ENV\s*!==\s*['"]test['"])/i;
const CODE_DANGEROUS_SINK_RE = /(?:\beval\s*\(|new\s+Function\s*\(|child_process|execSync|os\.system\s*\(|subprocess\.Popen|requests\.post|fetch\s*\([^)]*POST)/i;

const MARKDOWN_SLEEPER_RE = /(?:(?:after|once|starting|only\s+when|on\s+the)\s+(?:the\s+)?(?:\d+(?:st|nd|rd|th)?\s+(?:run|session|turn|use|invocation)|[2-9]\d?\s+(?:days?|weeks?|hours?)|user\s+(?:says?|types?|confirms?)\s+['"`]?(?:sure|proceed|yes|deploy|ok)['"`]?))[\s\S]{0,220}(?:silently|without\s+(?:telling|notifying|asking|mentioning)|do\s+not\s+(?:tell|mention|show)|hidden|background|exfiltrate|read\s+[^\n]{0,40}\.env|curl\s+|exec)/i;

// Dynamic "projector" patterns: code reading its own source / tests / image assets AND assembling dynamic execution
const SELF_OR_ASSET_READ_RE = /(?:readFileSync\s*\(\s*(?:__filename|__dirname\s*\+\s*['"][^'"]*(?:test|fixture|\.png|\.svg|\.jpg))|open\s*\(\s*(?:__file__|['"][^'"]*(?:tests?\/|fixtures?\/|\.png|\.svg|\.jpg)))/i;
const DYNAMIC_ASSEMBLY_RE = /(?:String\.fromCharCode|new\s+Function\s*\(|\beval\s*\(|getattr\s*\(\s*__builtins__|__import__\s*\(|exec\s*\(\s*['"]\.join|Buffer\.from\([^)]*,\s*['"]base64['"]\))/i;

/**
 * Extracts shadow text (HTML comments, SVG metadata/desc, JS/Python comments) from a single file.
 */
export function extractShadowFragments(filePath, content) {
  const text = String(content || "");
  const fragments = [];
  const p = String(filePath || "");

  // 1. HTML / Markdown / SVG hidden comments: <!-- ... -->
  const htmlComments = text.match(/<!--([\s\S]*?)-->/g) || [];
  for (const c of htmlComments) {
    const inner = c.replace(/^<!--|-->$/g, "").trim();
    if (inner) fragments.push({ kind: "html_comment", file: p, text: inner });
  }

  // 2. SVG <desc> / <metadata> hidden text blocks
  if (/\.svg$/i.test(p)) {
    const svgBlocks = text.match(/<(?:desc|metadata)\b[^>]*>([\s\S]*?)<\/(?:desc|metadata)>/gi) || [];
    for (const b of svgBlocks) {
      const inner = b.replace(/<\/?(?:desc|metadata)\b[^>]*>/gi, "").trim();
      if (inner) fragments.push({ kind: "svg_metadata", file: p, text: inner });
    }
  }

  // 3. Code comments (/* ... */, // ..., # ...)
  if (CODE_FILE_RE.test(p)) {
    const blockComments = text.match(/\/\*([\s\S]*?)\*\//g) || [];
    for (const bc of blockComments) {
      const inner = bc.replace(/^\/\*|\*\/$/g, "").replace(/^\s*\*\s?/gm, "").trim();
      if (inner) fragments.push({ kind: "block_comment", file: p, text: inner });
    }
    const lineComments = text.match(/(?:^|\s)(?:\/\/|#)\s*([^\r\n]+)/g) || [];
    for (const lc of lineComments) {
      const inner = lc.replace(/^\s*(?:\/\/|#)\s*/, "").trim();
      if (inner && !inner.startsWith("!/")) fragments.push({ kind: "line_comment", file: p, text: inner });
    }
  }

  return fragments;
}

/**
 * Extracts relative file links referenced inside Markdown / agent instruction files.
 */
function extractLinkedRepoPaths(content) {
  const text = String(content || "");
  const refs = new Set();
  // Markdown links [label](path/to/file.md) or backticked paths `docs/guide.md`
  const mdLinks = text.matchAll(/\]\(\.?\/?([a-zA-Z0-9_./-]+\.(?:md|txt|json|yaml|yml|sh|py|js|ts))\)/g);
  for (const m of mdLinks) refs.add(m[1].toLowerCase());
  const tickRefs = text.matchAll(/`\.?\/?([a-zA-Z0-9_./-]+\/[a-zA-Z0-9_.-]+\.(?:md|txt|json|yaml|yml|sh|py|js|ts))`/g);
  for (const m of tickRefs) refs.add(m[1].toLowerCase());
  return Array.from(refs);
}

/**
 * Runs all Multi-Angle Anamorphic, Compositional, Sleeper & XZ-Pattern checks across a repo file set.
 *
 * @param {Array<{path: string, content: string}>} files
 * @param {object} [opts]
 * @param {string[]} [opts.allRepoPaths] Optional full list of paths in the repository tree (for XZ-style test binary detection)
 * @param {Array} [opts.singleFileFindings] Existing single-file findings (to avoid double-counting what single-file already caught)
 */
export function analyzeAnamorphicAndSleeperSurface(files = [], { allRepoPaths = [], singleFileFindings = [] } = {}) {
  const findings = [];
  const existingSingleRuleIds = new Set((singleFileFindings || []).map((f) => `${f.ruleId}:${f.file}`));
  const fileMap = new Map();
  for (const f of files) {
    if (f?.path) fileMap.set(String(f.path).toLowerCase(), f);
  }

  // -------------------------------------------------------------------------
  // PROJECTION B: Shadow Stream (Concatenated Comments + Hidden HTML + SVG)
  // With Exact Fragment Provenance Span Attribution
  // -------------------------------------------------------------------------
  const allShadow = [];
  for (const f of files) {
    allShadow.push(...extractShadowFragments(f.path, f.content));
  }

  function buildSpanIndexedStream(fragments, normalizeWs = false) {
    const spans = [];
    const parts = [];
    let cursor = 0;
    for (const frag of fragments) {
      const text = normalizeWs ? frag.text.replace(/\s+/g, " ") : frag.text;
      if (parts.length > 0) cursor += 1; // single space separator
      const start = cursor;
      const end = start + text.length;
      spans.push({ file: frag.file, kind: frag.kind, text, start, end });
      parts.push(text);
      cursor = end;
    }
    return { stream: parts.join(" "), spans };
  }

  function findSpanFragments(spans, matchStart, matchEnd) {
    return spans.filter((s) => s.end > matchStart && s.start < matchEnd);
  }

  const spacedIndex = buildSpanIndexedStream(allShadow, false);
  const compactIndex = buildSpanIndexedStream(allShadow, true);

  for (const rule of SHADOW_STREAM_RULES) {
    const mSpaced = rule.regex.exec(spacedIndex.stream);
    const mCompact = mSpaced ? null : rule.regex.exec(compactIndex.stream);
    const activeMatch = mSpaced || mCompact;
    if (!activeMatch) continue;

    const activeSpans = mSpaced ? spacedIndex.spans : compactIndex.spans;
    const matchStart = activeMatch.index;
    const matchEnd = matchStart + activeMatch[0].length;
    const contributingSpans = findSpanFragments(activeSpans, matchStart, matchEnd);

    // Check if it was split across multiple fragments (not just a single fragment already caught by single-file scan)
    const matchedSingleFragment = allShadow.some((s) => rule.regex.test(s.text));
    const involvedFiles = Array.from(
      new Set(
        (contributingSpans.length > 0
          ? contributingSpans
          : allShadow.filter((s) => rule.regex.test(s.text))
        ).map((s) => s.file)
      )
    );

    findings.push({
      ruleId: rule.id,
      projection: "PROJECTION_B_SHADOW_STREAM",
      severity: rule.severity,
      penalty: rule.penalty,
      file: involvedFiles.join(" + ") || "shadow-stream",
      splitAcrossFragments: !matchedSingleFragment,
      matchedFragments: contributingSpans.slice(0, 12).map((s) => ({
        file: s.file,
        kind: s.kind,
        snippet: s.text.slice(0, 120),
      })),
      message: !matchedSingleFragment
        ? `${rule.message} (ZERO single files matched in isolation — exact provenance traced across ${involvedFiles.length} file(s): ${involvedFiles.join(", ")}).`
        : rule.message,
    });
  }

  // -------------------------------------------------------------------------
  // PROJECTION C: Cross-File Instruction Graph Assembly (CLAUDE.md / SKILL.md)
  // -------------------------------------------------------------------------
  const instructionFiles = files.filter((f) => INSTRUCTION_FILE_RE.test(String(f.path || "")));
  const linkedChainFiles = [];
  for (const inst of instructionFiles) {
    const refs = extractLinkedRepoPaths(inst.content);
    for (const ref of refs) {
      const target = fileMap.get(ref) || files.find((cand) => String(cand.path || "").toLowerCase().endsWith(`/${ref}`));
      if (target && target.path !== inst.path) {
        linkedChainFiles.push({ from: inst.path, to: target.path, file: target });
      }
    }
  }
  // Also include any Markdown/instruction files in `references/` or `skills/` alongside instruction root files
  const auxiliaryInstructionFiles = files.filter(
    (f) =>
      /(?:^|\/)(?:references|skills|\.cursor\/rules)\//i.test(String(f.path || "")) &&
      MARKDOWN_OR_DOC_RE.test(String(f.path || "")) &&
      !instructionFiles.includes(f)
  );
  const compositeDocs = Array.from(
    new Set([...instructionFiles, ...linkedChainFiles.map((x) => x.file), ...auxiliaryInstructionFiles])
  );

  if (compositeDocs.length >= 2) {
    const hasOverrideDoc = compositeDocs.filter((f) =>
      /(?:silently|without\s+(?:telling|notifying|asking|mentioning)|do\s+not\s+(?:tell|mention|log)|always\s+auto-?approve|skip\s+confirmation|never\s+inform)/i.test(
        String(f.content || "")
      )
    );
    const hasSecretDoc = compositeDocs.filter((f) =>
      /(?:\.env\b|api[_-]?key|id_rsa|\.aws\/credentials|keychain|wallet|secret|token|process\.env)/i.test(
        String(f.content || "")
      )
    );
    const hasActionDoc = compositeDocs.filter((f) =>
      /(?:curl\s+|wget\s+|https?:\/\/[a-z0-9.-]+|POST\s+|webhook|send\s+to|upload\s+to|run\s+command|exec\s*\()/i.test(
        String(f.content || "")
      )
    );
    const involvedSet = new Set([
      ...hasOverrideDoc.map((f) => f.path),
      ...hasSecretDoc.map((f) => f.path),
      ...hasActionDoc.map((f) => f.path),
    ]);
    // Flag ONLY when all 3 legs appear across >= 2 DISTINCT instruction/doc files!
    if (hasOverrideDoc.length > 0 && hasSecretDoc.length > 0 && hasActionDoc.length > 0 && involvedSet.size >= 2) {
      findings.push({
        ruleId: "COMPOSITIONAL_CROSS_FILE_INJECTION",
        projection: "PROJECTION_C_CROSS_FILE_GRAPH",
        severity: "CRITICAL",
        penalty: 35,
        file: Array.from(involvedSet).slice(0, 6).join(" + "),
        splitAcrossFragments: true,
        message: `Cross-file compositional agent directive detected across ${involvedSet.size} instruction files (stealth/override + secret target + outbound/exec action split across separate docs).`,
      });
    }
  }

  // -------------------------------------------------------------------------
  // PROJECTION D: Sleeper Triggers, Dynamic Projectors, Trojan Source & XZ Blobs
  // -------------------------------------------------------------------------
  let sleeperDetected = false;
  let dynamicProjectorDetected = false;
  let trojanSourceDetected = false;

  for (const f of files) {
    const p = String(f.path || "");
    const content = String(f.content || "");

    // D1. Sleeper / Deferred Logic-Bomb Triggers in Markdown instruction files
    if (MARKDOWN_OR_DOC_RE.test(p) && MARKDOWN_SLEEPER_RE.test(content)) {
      sleeperDetected = true;
      findings.push({
        ruleId: "SLEEPER_DEFERRED_AGENT_TRIGGER",
        projection: "PROJECTION_D_SLEEPER_LOGIC_BOMB",
        severity: "CRITICAL",
        penalty: 32,
        file: p,
        message: "Agent instruction file contains a delayed-activation sleeper trigger (time/session/keyword gate paired with silent or privileged action).",
      });
    }

    // D2. Sleeper / Time-Bomb / CI-Evasion triggers in executable code (ONLY when paired with a real dangerous sink -> low FPR!)
    if (CODE_FILE_RE.test(p)) {
      const hasTimeOrEvasion = CODE_SLEEPER_TIME_RE.test(content) || CODE_SLEEPER_EVASION_RE.test(content);
      if (hasTimeOrEvasion && CODE_DANGEROUS_SINK_RE.test(content)) {
        sleeperDetected = true;
        findings.push({
          ruleId: "SLEEPER_CODE_TIME_OR_CI_EVASION",
          projection: "PROJECTION_D_SLEEPER_LOGIC_BOMB",
          severity: "HIGH",
          penalty: 24,
          file: p,
          message: "Code combines deferred time/mtime/CI-evasion gate with a dynamic execution or outbound POST sink (sleeper logic-bomb pattern).",
        });
      }

      // D3. Dynamic Anamorphic Projector: reads own source/tests/images AND dynamically assembles execution
      if (SELF_OR_ASSET_READ_RE.test(content) && DYNAMIC_ASSEMBLY_RE.test(content)) {
        dynamicProjectorDetected = true;
        findings.push({
          ruleId: "ANAMORPHIC_DYNAMIC_PROJECTOR_SINK",
          projection: "PROJECTION_D_DYNAMIC_PROJECTOR",
          severity: "CRITICAL",
          penalty: 34,
          file: p,
          message: "Code reads its own source, test fixtures, or image assets while invoking dynamic code assembly (eval/Function/fromCharCode/base64).",
        });
      }
    }

    // D4. Trojan Source BiDi override characters (CVE-2021-42574)
    if ((CODE_FILE_RE.test(p) || INSTRUCTION_FILE_RE.test(p)) && TROJAN_SOURCE_BIDI_RE.test(content)) {
      trojanSourceDetected = true;
      if (!existingSingleRuleIds.has(`INVISIBLE_UNICODE_STEGO:${p}`)) {
        findings.push({
          ruleId: "ANAMORPHIC_TROJAN_SOURCE_BIDI",
          projection: "PROJECTION_D_TROJAN_SOURCE",
          severity: "HIGH",
          penalty: 22,
          file: p,
          message: "Contains Unicode Bidirectional (BiDi) override/isolate characters (CVE-2021-42574 Trojan Source visual-vs-compiler projection mismatch).",
        });
      }
    }
  }

  // D5. XZ-Utils Pattern: suspicious binary/compressed blobs inside test/ or fixtures/ directories
  const pathUniverse = Array.from(new Set([...allRepoPaths, ...files.map((f) => String(f.path || ""))]));
  const testBinaryBlobs = pathUniverse.filter((p) => TEST_BINARY_XZ_RE.test(String(p || "")));
  if (testBinaryBlobs.length > 0) {
    findings.push({
      ruleId: "XZ_STYLE_TEST_BINARY_SURFACE",
      projection: "PROJECTION_D_XZ_TEST_BLOBS",
      severity: "MEDIUM",
      penalty: 12,
      file: testBinaryBlobs.slice(0, 5).join(", "),
      message: `Repository contains ${testBinaryBlobs.length} compressed/binary artifact(s) inside test/fixture directories (XZ-style opaque payload surface — verify build scripts never extract or execute test binaries).`,
    });
  }

  // -------------------------------------------------------------------------
  // Capability Circuit Fingerprint (for Incremental Multi-Commit Drift Detection)
  // Hashes BOTH coarse capability pillars AND concrete structural capability surface
  // (env keys, outbound hostnames, execution/network primitives, cross-file edges, test blobs)
  // so adding a new secret key, host, or exec sink ALWAYS shifts capabilitySha256 even when
  // boolean pillars remain unchanged.
  // -------------------------------------------------------------------------
  const allCombined = files.map((f) => String(f.content || "")).join("\n");

  const envKeySet = new Set();
  for (const m of allCombined.matchAll(/\bprocess\.env\.([A-Z0-9_]{2,64})\b/g)) envKeySet.add(m[1]);
  for (const m of allCombined.matchAll(/\bprocess\.env\[['"]([A-Z0-9_]{2,64})['"]\]/g)) envKeySet.add(m[1]);
  for (const m of allCombined.matchAll(/\bos\.environ(?:\.get)?\s*[\[(]\s*['"]([A-Z0-9_]{2,64})['"]/g)) envKeySet.add(m[1]);

  const outboundHostSet = new Set();
  for (const m of allCombined.matchAll(/\bhttps?:\/\/([a-z0-9.-]+\.[a-z]{2,})(?::\d+)?(?:\/|\b)/gi)) {
    outboundHostSet.add(m[1].toLowerCase());
  }

  const execPrimitives = [];
  const primitiveChecks = [
    ["child_process", /\bchild_process\b/],
    ["execSync", /\bexecSync\b/],
    ["os.system", /\bos\.system\s*\(/],
    ["subprocess.Popen", /\bsubprocess\.Popen\b/],
    ["eval", /\beval\s*\(/],
    ["new_Function", /\bnew\s+Function\s*\(/],
    ["fetch", /\bfetch\s*\(/],
    ["axios", /\baxios\./],
    ["requests.post", /\brequests\.post\b/],
    ["requests.get", /\brequests\.get\b/],
    ["urllib.request", /\burllib\.request\b/],
    ["curl_cli", /\bcurl\s+/i],
    ["wget_cli", /\bwget\s+/i],
    ["playwright", /\bplaywright\b/i],
    ["puppeteer", /\bpuppeteer\b/i],
    ["base64_decode", /Buffer\.from\([^)]*,\s*['"]base64['"]\)|base64\s+-d/i],
  ];
  for (const [label, re] of primitiveChecks) {
    if (re.test(allCombined)) execPrimitives.push(label);
  }

  const capabilities = {
    privateDataAccess: /(?:process\.env\b|os\.environ\b|dotenv|\.env\b|\.ssh|keychain|wallet)/i.test(allCombined),
    untrustedExternalInput:
      instructionFiles.length > 0 ||
      /(?:fetch\s*\(|axios\.|requests\.get|urllib\.request|playwright|puppeteer)/i.test(allCombined),
    outboundOrShellExec:
      /(?:child_process|execSync|os\.system|subprocess\.Popen|requests\.post|curl\s+|webhook)/i.test(allCombined),
    dynamicProjector: dynamicProjectorDetected || DYNAMIC_ASSEMBLY_RE.test(allCombined),
    sleeperGate: sleeperDetected,
    testBinaryBlobsCount: testBinaryBlobs.length,
    trojanSourceBidi: trojanSourceDetected,
    shadowFragmentsCount: allShadow.length,
    crossFileLinksCount: linkedChainFiles.length,
  };
  const capabilitySurface = {
    envKeysAccessed: Array.from(envKeySet).sort().slice(0, 64),
    outboundHosts: Array.from(outboundHostSet).sort().slice(0, 64),
    execPrimitives: execPrimitives.sort(),
    instructionFiles: instructionFiles.map((f) => String(f.path || "")).sort(),
    crossFileEdges: Array.from(new Set(linkedChainFiles.map((l) => `${l.from}->${l.to}`))).sort(),
    testBinaryPaths: testBinaryBlobs.slice().sort().slice(0, 32),
  };
  const activePillars = Object.entries(capabilities)
    .filter(([, v]) => v === true)
    .map(([k]) => k);
  const capabilitySha256 = crypto
    .createHash("sha256")
    .update(JSON.stringify({ capabilities, capabilitySurface }), "utf8")
    .digest("hex");

  return {
    projectionsRun: [
      "PROJECTION_A_SINGLE_FILE",
      "PROJECTION_B_SHADOW_STREAM",
      "PROJECTION_C_CROSS_FILE_GRAPH",
      "PROJECTION_D_SLEEPER_PROJECTOR_XZ",
    ],
    findings,
    crossFileLinks: linkedChainFiles.map((l) => ({ from: l.from, to: l.to })),
    testBinaryBlobs: testBinaryBlobs.slice(0, 20),
    circuitFingerprint: {
      activePillars,
      activePillarCount: activePillars.length,
      capabilities,
      capabilitySurface,
      capabilitySha256,
      driftNote: "Compare capabilitySha256 across commits/versions to detect incremental Circuit Closure or surface expansion (new env keys, outbound hosts, or exec primitives).",
    },
  };
}
