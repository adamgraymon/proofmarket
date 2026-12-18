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

---

## Audit #2 — Computer Vision, Face Restoration & Low-Light Enhancement Stack (`2026-12-18`)

**Objective:** Audit 11 widely-cited computer vision & photo restoration GitHub repositories (identity-guided face restoration, extreme low-light enhancement, super-resolution, and old-photo repair) *before* local execution.

| Category | Repository | VERITAS-8183 Verdict | Actionable Engineering Takeaway |
| :--- | :--- | :--- | :--- |
| Identity-Guided Face Restoration | `modyu-liu/FaceMe` (AAAI 2025) & `yinzhicun/RefSTAR` (AAAI 2026) | **APPROVED (`0` findings)** | Clean inference pipeline preserving subject identity from reference photos without retraining. |
| Fast 1-Step Face Restoration | `snap-research/InstantRestore` | **CLEAN INFERENCE (1 benign train env read)** | `0` findings in inference; 1 benign `HOME` read in training code. |
| Extreme Low-Light / Night | `cidautai/DarkIR` (MIT, CVPR 2025) & `caiyuanhao1998/Retinexformer` (MIT) | **CLEAN INFERENCE (benign GPU env)** | Only benign `os.environ["CUDA_VISIBLE_DEVICES"]` & `setup.py` flags; safe with `weights_only=True`. |
| Old Photo & General Face Repair | `microsoft/Bringing-Old-Photos-Back-to-Life` (MIT) | **APPROVED (`0` findings)** | Clean restoration pipeline with zero static risk patterns. |
| Desktop Upscaling | `upscayl/upscayl` | **CLEAN CODE (`0` code findings)** | `0` code findings (1 benign emoji/unicode notice in `README.md`). |
| Selective Script Isolation | `sczhou/CodeFormer` & `xinntao/Real-ESRGAN` | **ISOLATE DEMO SCRIPTS** | Core `inference_codeformer.py` is clean (`0` findings), while auxiliary `web-demos/` / `cog_predict.py` / video helper scripts contain `os.system` or `eval()` sinks. Safe path: run core inference only or portable `realesrgan-ncnn-vulkan` binary. |
| High-Risk Gradio Demo | `Super-Resolution Repo #1 (redacted)` | **FLAGGED — DO NOT BLIND-RUN** | Caught 3 dynamic `eval()` calls (`eval(prompt)` and `eval(f.read())`) inside `gradio_demo*.py` scripts prior to clone. |
| Code-Completeness Check | `2 Paper-Only Repos (redacted)` | **SKIPPED (`0` inference files)** | Pre-download tree inspection revealed zero published inference code files, saving wasted clone/setup time. |

### Key Takeaway from Audit #2
Pre-download auditing isn't just about catching malicious repos — in real ML engineering it delivers **surgical file-level guidance** (*"run `inference_codeformer.py`, skip `web-demos/`"*), flags unsafe `eval()` patterns in research Gradio demos before they expose a workstation, and filters out empty paper-only repos in under 2 seconds.

---

Try the zero-install scanner on any public GitHub repo or MCP server:
- Web UI: https://proofmarket-z9dq.onrender.com/scan
- Free 72h Notary Pass (Deep 45-file Monorepo Audit): https://proofmarket-z9dq.onrender.com/notary
- Remote MCP Auditor (`VERITAS-8183`): `https://own-adam.onrender.com/mcp` (`check_mcp_server_trust` / `review_agent_skill_free`)
