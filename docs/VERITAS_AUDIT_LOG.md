# VERITAS-8183 (`Own_adam`) — Real-World Pre-Download Audit Log

This log documents real pre-execution security audits run with **[VERITAS-8183 (`Own_adam`)](https://github.com/adamgraymon/Own_adam)** and the **[ProofMarket Zero-Install Scanner](https://proofmarket-z9dq.onrender.com/scan)** before cloning or executing third-party GitHub repositories and AI agent skills in production workflows.

> **Responsible Reporting Standard:** Static risk flags (`execSync`, direct `process.env` mutation, dynamic decoding) do **not** imply malicious intent. They identify code paths that are unsafe for blind autonomous execution and require human line-by-line review. Flagged third-party repository names are intentionally redacted.

---

## Audit #1 — Video / Remotion / MCP Skill Pipeline (`2026-12-17`)

**Objective:** Evaluate 7 public GitHub repositories (`video-editing`, `Remotion`, and `MCP` agent skills) *prior* to local installation or agent execution.

| Repository | License / Popularity | VERITAS-8183 Verdict | Findings Summary |
| :--- | :--- | :--- | :--- |
| `Vincentwei1021/video-shotcraft` | Apache-2.0 · `27,689 ⭐` | **APPROVED** | `0` static findings. Clean skill/recipe repository. |
| `haidrrrry/claude-remotion-skill` | MIT · `1,874 ⭐` | **APPROVED** | `0` static findings. Clean motion-graphics skill. |
| `ElSalvatore-sys/video-editor-plugin` | Open Source | **APPROVED** | `0` static findings. Clean hybrid FFmpeg/Remotion reference. |
| `chandler767/mcp-video-editor` | Open Source | **APPROVED** | `0` static findings. Clean MCP server reference. |
| `remotion-dev/skills` | Official · `9,644 ⭐` | **CLEAN (1 Benign Notice)** | All `SKILL.md` files passed with `NO_FINDINGS`. 1 benign maintainer env read (`process.env.SKILLS_REPO_ROOT` in `scripts/sync-agent-skills.ts`), verified line-by-line. |
| `inematds/mcp-video` | Apache-2.0 | **CLEAN (1 Benign Notice)** | 1 benign env read (`process.env.MCP_VIDEO_CRUSH_PATH`), verified line-by-line; strong preflight guardrails. |
| `Repo #7 (redacted)` | Public GitHub | **FLAGGED — DO NOT BLIND-RUN** | `8` static risk findings across 3 scripts (`execSync`, direct `process.env` mutation, and base64 `Buffer.from` decoding). Blocked from automated execution; concept reviewed read-only without running scripts. |

### Why This Matters for Autonomous Agents
- **Low False-Positive Signal:** Popular official repositories (`27k+ ⭐` and `9.6k+ ⭐`) passed cleanly or surfaced a single explainable maintainer env read without noisy panic alerts.
- **Fail-Closed Before `git clone`:** High-risk shell/environment mutation patterns (`execSync` + `process.env` writes + base64 decoding) were caught *before* any script touched a local machine or API key.

Try the zero-install scanner on any public GitHub repo or MCP server:
- Web UI: https://proofmarket-z9dq.onrender.com/scan
- Remote MCP Auditor (`VERITAS-8183`): `https://own-adam.onrender.com/mcp` (`check_mcp_server_trust` / `review_agent_skill_free`)
