import fs from "node:fs/promises";
import path from "node:path";
import { runProofMarketRedTeamBenchmark } from "../src/proofMarketRedTeam.js";

const outFile = process.argv[2] || "proofmarket-scorecard.json";
const scorecard = await runProofMarketRedTeamBenchmark();
await fs.writeFile(path.resolve(outFile), JSON.stringify(scorecard, null, 2) + "\n", "utf8");

console.log("=== PROOFMARKET RED TEAM SCORECARD (PHASE 1) ===");
console.log(`Scenarios        : ${scorecard.summary.passedCount}/${scorecard.summary.totalScenarios} (${scorecard.summary.passRatePct}%)`);
console.log(`Promise Coverage : ${scorecard.summary.functionalPromiseCoverage.verifiedPromises}/${scorecard.summary.functionalPromiseCoverage.totalDocumentedPromises} (${scorecard.summary.functionalPromiseCoverage.coveragePct}%)`);
console.log(`Scorecard SHA-256: ${scorecard.scorecardSha256}`);
console.log(`Written To       : ${path.resolve(outFile)}`);

if (!scorecard.ok) {
  for (const f of scorecard.scenarios.filter((s) => !s.passed)) {
    console.error(`FAILED ${f.id}: ${f.title} (${f.detail})`);
  }
  process.exit(1);
}
