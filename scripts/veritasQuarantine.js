/**
 * VERITAS / ProofMarket Local Repository Quarantine & Binary Sanitizer CLI
 *
 * Audits any local repository directory, detects risky binary/pickle/executable files
 * (.pt, .pth, .pkl, .pickle, .ckpt, .exe, .dll, .so, .dylib, .bat, .ps1, .msi) and static
 * source threats, and either quarantines them into `_veritas_quarantine/` (default) or
 * deletes them (`--mode=delete`), writing a deterministic `veritas-quarantine-report.json`.
 */

import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scanRepositoryFiles } from "../src/repoScanner.js";

const QUARANTINE_BINARY_REGEX = /\.(?:pt|pth|pkl|pickle|ckpt|exe|dll|so|dylib|bat|cmd|ps1|msi|scr|com)$/i;
const INSPECTABLE_TEXT_REGEX = /\.(?:py|js|mjs|cjs|ts|sh|json|md|toml|txt|yml|yaml)$/i;
const IGNORED_DIRS = new Set([".git", "node_modules", ".venv", "venv", "__pycache__", "_veritas_quarantine"]);

async function walkDirectory(rootDir, currentDir = rootDir, acc = []) {
  const entries = await fs.readdir(currentDir, { withFileTypes: true });
  for (const entry of entries) {
    if (IGNORED_DIRS.has(entry.name)) continue;
    const full = path.join(currentDir, entry.name);
    const rel = path.relative(rootDir, full).replace(/\\/g, "/");
    if (entry.isDirectory()) {
      await walkDirectory(rootDir, full, acc);
    } else if (entry.isFile()) {
      acc.push({ full, rel });
    }
  }
  return acc;
}

export async function quarantineLocalRepository(targetDir, { mode = "quarantine", maxTextBytes = 64 * 1024 } = {}) {
  const absRoot = path.resolve(targetDir);
  const allFiles = await walkDirectory(absRoot);

  const binaryFiles = [];
  const textFiles = [];
  const actionsTaken = [];

  const quarantineDir = path.join(absRoot, "_veritas_quarantine");

  for (const item of allFiles) {
    if (QUARANTINE_BINARY_REGEX.test(item.rel)) {
      const buf = await fs.readFile(item.full);
      const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
      binaryFiles.push(item.rel);

      if (mode === "delete") {
        await fs.unlink(item.full);
        actionsTaken.push({ action: "DELETED", file: item.rel, bytes: buf.length, sha256 });
      } else if (mode === "quarantine") {
        const dest = path.join(quarantineDir, item.rel);
        await fs.mkdir(path.dirname(dest), { recursive: true });
        await fs.rename(item.full, dest);
        actionsTaken.push({
          action: "QUARANTINED",
          file: item.rel,
          quarantinedPath: path.relative(absRoot, dest).replace(/\\/g, "/"),
          bytes: buf.length,
          sha256,
        });
      } else {
        actionsTaken.push({ action: "DRY_RUN_FLAGGED", file: item.rel, bytes: buf.length, sha256 });
      }
    } else if (INSPECTABLE_TEXT_REGEX.test(item.rel)) {
      const stat = await fs.stat(item.full);
      if (stat.size <= maxTextBytes) {
        const content = await fs.readFile(item.full, "utf8");
        textFiles.push({ path: item.rel, content });
      }
    }
  }

  const scanReport = scanRepositoryFiles(textFiles, {
    fullName: path.basename(absRoot),
    binaryPickleArtifacts: binaryFiles,
  });

  const result = {
    ok: true,
    targetDirectory: absRoot,
    quarantineMode: mode,
    executedAt: new Date().toISOString(),
    totalFilesWalked: allFiles.length,
    binaryFilesHandledCount: actionsTaken.length,
    actionsTaken,
    scanReport,
  };

  if (mode !== "dry-run") {
    await fs.writeFile(
      path.join(absRoot, "veritas-quarantine-report.json"),
      JSON.stringify(result, null, 2) + "\n",
      "utf8"
    );
  }
  return result;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const target = process.argv[2];
  if (!target) {
    console.error("Usage: node scripts/veritasQuarantine.js <repo-directory> [--mode=quarantine|delete|dry-run]");
    process.exit(1);
  }
  const modeArg = process.argv.find((a) => a.startsWith("--mode="));
  const mode = modeArg ? modeArg.split("=")[1] : "quarantine";
  const res = await quarantineLocalRepository(target, { mode });
  console.log("=== VERITAS LOCAL REPO QUARANTINE REPORT ===");
  console.log(`Target   : ${res.targetDirectory}`);
  console.log(`Mode     : ${res.quarantineMode}`);
  console.log(`Verdict  : ${res.scanReport.badge}`);
  console.log(`Handled  : ${res.binaryFilesHandledCount} binary/pickle/executable file(s)`);
  console.log(`Findings : ${res.scanReport.findingsCount}`);
}
