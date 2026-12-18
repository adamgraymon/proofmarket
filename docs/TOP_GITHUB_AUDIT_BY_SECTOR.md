# Top GitHub Repositories — Pre-Download Security Surface Benchmark (Organized by Sector)

> **Audit Date:** `2026-12-17` · **Engine:** [ProofMarket Zero-Install Pre-Download Scanner](https://proofmarket-z9dq.onrender.com/scan) + [VERITAS-8183 (`Own_adam`)](https://github.com/adamgraymon/Own_adam) · **Completed:** `176 / 200` top-starred public repositories (`24` multi-hundred-MB monorepos timed out within the `30s` zero-install stream cap).

> **Neutral Engineering Standard (Zero FUD):** A static finding does **not** mean a repository is malicious. Legitimate ML loaders, CLI installers (`curl | sh` in `README.md`), security linters, and crypto libraries routinely contain shell or keychain references. This benchmark measures **pre-execution static attack surface** so developers and autonomous AI agents know which repositories are clean (`0` findings) vs. which require sandbox isolation or manual review before blind execution.

## Executive Summary by Sector

| # | Sector | Scanned | ✅ Clean (`0` findings) | ⚠️ / ℹ️ Static Surface | Clean Rate |
| :-: | :--- | :-: | :-: | :-: | :-: |
| 1 | **[AI Agents & MCP (Model Context Protocol)](#1-ai-agents-mcp-model-context-protocol)** | `31` | `21` | `10` | **67.7%** |
| 2 | **[LLMs & Local Machine Learning](#2-llms-local-machine-learning)** | `29` | `19` | `10` | **65.5%** |
| 3 | **[Crypto, Web3 & Algorithmic Trading](#3-crypto-web3-algorithmic-trading)** | `34` | `22` | `12` | **64.7%** |
| 4 | **[Web & Full-Stack Frameworks](#4-web-full-stack-frameworks)** | `23` | `14` | `9` | **60.9%** |
| 5 | **[DevOps, Containers & Infrastructure](#5-devops-containers-infrastructure)** | `29` | `22` | `7` | **75.9%** |
| 6 | **[Cybersecurity & Defense](#6-cybersecurity-defense)** | `30` | `23` | `7` | **76.7%** |
| — | **TOTAL (All 6 Sectors)** | **`176`** | **`121`** | **`55`** | **68.8%** |

## Most Frequent Static Surface Patterns Detected

| Static Rule ID | Repos Triggered | Engineering Context |
| :--- | :-: | :--- |
| `SHELL_DOWNLOAD_AND_EXECUTE` | `19` | One-line `curl | sh` installers (common in READMEs; higher risk when embedded inside agent `SKILL.md` files). |
| `CREDENTIAL_OR_WALLET_EXFILTRATION` | `17` | References to `.ssh/id_rsa`, `keychain`, `.aws/credentials`, or wallet paths (expected in crypto/auth libraries; review in agent plugins). |
| `ARBITRARY_SHELL_EXECUTION_SINK` | `11` | Direct `child_process`, `execSync`, `os.system`, or `shell=True` sinks (sandbox advised for autonomous agents). |
| `INVISIBLE_UNICODE_STEGO` | `11` | Zero-width or bidirectional Unicode characters found in text/Markdown files. |
| `BINARY_PICKLE_CHECKPOINT_IN_REPO` | `3` | Committed `.pt` / `.pkl` binary checkpoints inside the repository tree (unsafe to load without `weights_only=True`). |
| `NPM_LIFECYCLE_SCRIPT_PRESENT` | `2` | Custom `postinstall` / `prepare` scripts in `package.json`. |
| `OBFUSCATED_BASE64_OR_EXEC_DROPPER` | `1` | Base64 decoding / dynamic execution pattern inside script or skill file. |
| `PROMPT_INJECTION_OR_TOOL_POISONING` | `1` | Agent-override phrasing inside `SKILL.md` or docs (review context vs. example text). |
| `PYTHON_SETUP_PY_INSTALL_EXECUTION` | `1` | Legacy `setup.py` install-time Python execution. |
| `MALICIOUS_NPM_LIFECYCLE_HOOK` | `1` | High-risk shell/network pattern inside an npm lifecycle hook (inspect before `npm install`). |

---

## 1. AI Agents & MCP (Model Context Protocol)

*31 repositories audited · 21 clean (`0` findings) · 10 with static surface notes*

| # | Repository | Stars | Lang | Status | Static Surface Findings | Live Audit |
| :-: | :--- | --: | :--- | :--- | :--- | :-: |
| 1 | [morluto/rea](https://github.com/morluto/rea) | 503,004 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fmorluto%2Frea) |
| 2 | [affaan-m/ECC](https://github.com/affaan-m/ECC) | 324,402 | JavaScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Faffaan-m%2FECC) |
| 3 | [n8n-io/n8n](https://github.com/n8n-io/n8n) | 214,489 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fn8n-io%2Fn8n) |
| 4 | [Significant-Gravitas/AutoGPT](https://github.com/Significant-Gravitas/AutoGPT) | 188,584 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FSignificant-Gravitas%2FAutoGPT) |
| 5 | [langgenius/dify](https://github.com/langgenius/dify) | 163,251 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Flanggenius%2Fdify) |
| 6 | [Graphify-Labs/graphify](https://github.com/Graphify-Labs/graphify) | 162,176 | Python | ⚠️ REVIEW SURFACE | `ARBITRARY_SHELL_EXECUTION_SINK` (`graphify/pi/index.ts`); `SHELL_DOWNLOAD_AND_EXECUTE` (`README.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FGraphify-Labs%2Fgraphify) |
| 7 | [farion1231/cc-switch](https://github.com/farion1231/cc-switch) | 162,164 | Rust | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Ffarion1231%2Fcc-switch) |
| 8 | [open-webui/open-webui](https://github.com/open-webui/open-webui) | 161,380 | Svelte | ⚠️ REVIEW SURFACE | `BINARY_PICKLE_CHECKPOINT_IN_REPO` (`test/test_files/image_gen/sd-empty.pt`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fopen-webui%2Fopen-webui) |
| 9 | [Snailclimb/JavaGuide](https://github.com/Snailclimb/JavaGuide) | 159,909 | JavaScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FSnailclimb%2FJavaGuide) |
| 10 | [browser-use/browser-use](https://github.com/browser-use/browser-use) | 123,786 | Python | ⚠️ REVIEW SURFACE | `SHELL_DOWNLOAD_AND_EXECUTE` (`skills/qa/SKILL.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fbrowser-use%2Fbrowser-use) |
| 11 | [paperclipai/paperclip](https://github.com/paperclipai/paperclip) | 122,722 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fpaperclipai%2Fpaperclip) |
| 12 | [Panniantong/Agent-Reach](https://github.com/Panniantong/Agent-Reach) | 121,737 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FPanniantong%2FAgent-Reach) |
| 13 | [D4Vinci/Scrapling](https://github.com/D4Vinci/Scrapling) | 109,773 | Python | ℹ️ DOC / INSTALLER SURFACE | `ARBITRARY_SHELL_EXECUTION_SINK` (`.bandit.yml`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FD4Vinci%2FScrapling) |
| 14 | [heygen-com/hyperframes](https://github.com/heygen-com/hyperframes) | 109,670 | TypeScript | ℹ️ DOC / INSTALLER SURFACE | `CREDENTIAL_OR_WALLET_EXFILTRATION` (`examples/aws-lambda/README.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fheygen-com%2Fhyperframes) |
| 15 | [ruvnet/RuView](https://github.com/ruvnet/RuView) | 107,666 | Rust | ⚠️ REVIEW SURFACE | `ARBITRARY_SHELL_EXECUTION_SINK` (`.claude/skills/github-code-review/SKILL.md`); `OBFUSCATED_BASE64_OR_EXEC_DROPPER` (`.claude/skills/github-multi-repo/SKILL.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fruvnet%2FRuView) |
| 16 | [punkpeye/awesome-mcp-servers](https://github.com/punkpeye/awesome-mcp-servers) | 99,315 | Mixed | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fpunkpeye%2Fawesome-mcp-servers) |
| 17 | [koala73/worldmonitor](https://github.com/koala73/worldmonitor) | 95,434 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fkoala73%2Fworldmonitor) |
| 18 | [cheaper-inference/OmniRoute](https://github.com/cheaper-inference/OmniRoute) | 94,706 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fcheaper-inference%2FOmniRoute) |
| 19 | [career-ops-hq/career-ops](https://github.com/career-ops-hq/career-ops) | 89,210 | JavaScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fcareer-ops-hq%2Fcareer-ops) |
| 20 | [unclecode/crawl4ai](https://github.com/unclecode/crawl4ai) | 89,124 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Funclecode%2Fcrawl4ai) |
| 21 | [lobehub/lobehub](https://github.com/lobehub/lobehub) | 86,739 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Flobehub%2Flobehub) |
| 22 | [ruvnet/ruflo](https://github.com/ruvnet/ruflo) | 84,619 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fruvnet%2Fruflo) |
| 23 | [rohitg00/ai-engineering-from-scratch](https://github.com/rohitg00/ai-engineering-from-scratch) | 83,497 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Frohitg00%2Fai-engineering-from-scratch) |
| 24 | [headroomlabs-ai/headroom](https://github.com/headroomlabs-ai/headroom) | 82,235 | Python | ℹ️ DOC / INSTALLER SURFACE | `CREDENTIAL_OR_WALLET_EXFILTRATION` (`examples/README.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fheadroomlabs-ai%2Fheadroom) |
| 25 | [netdata/netdata](https://github.com/netdata/netdata) | 81,944 | Go | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fnetdata%2Fnetdata) |
| 26 | [ComposioHQ/awesome-claude-skills](https://github.com/ComposioHQ/awesome-claude-skills) | 81,821 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FComposioHQ%2Fawesome-claude-skills) |
| 27 | [sansan0/TrendRadar](https://github.com/sansan0/TrendRadar) | 64,474 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fsansan0%2FTrendRadar) |
| 28 | [ChromeDevTools/chrome-devtools-mcp](https://github.com/ChromeDevTools/chrome-devtools-mcp) | 63,879 | TypeScript | ⚠️ REVIEW SURFACE | `PROMPT_INJECTION_OR_TOOL_POISONING` (`skills/inspect-in-devtools/SKILL.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FChromeDevTools%2Fchrome-devtools-mcp) |
| 29 | [bojieli/ai-agent-book](https://github.com/bojieli/ai-agent-book) | 61,698 | Python | ⚠️ REVIEW SURFACE | `BINARY_PICKLE_CHECKPOINT_IN_REPO` (`chapter1/learning-from-experience/validation/20260730_011704/rl_agent.pkl`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fbojieli%2Fai-agent-book) |
| 30 | [MemPalace/mempalace](https://github.com/MemPalace/mempalace) | 60,988 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FMemPalace%2Fmempalace) |
| 31 | [aaif-goose/goose](https://github.com/aaif-goose/goose) | 57,827 | Rust | ⚠️ REVIEW SURFACE | `CREDENTIAL_OR_WALLET_EXFILTRATION` (`.github/actions/apple-codesign/action.yml`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Faaif-goose%2Fgoose) |

## 2. LLMs & Local Machine Learning

*29 repositories audited · 19 clean (`0` findings) · 10 with static surface notes*

| # | Repository | Stars | Lang | Status | Static Surface Findings | Live Audit |
| :-: | :--- | --: | :--- | :--- | :--- | :-: |
| 1 | [DietrichGebert/ponytail](https://github.com/DietrichGebert/ponytail) | 215,474 | JavaScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FDietrichGebert%2Fponytail) |
| 2 | [ollama/ollama](https://github.com/ollama/ollama) | 190,536 | Go | ℹ️ DOC / INSTALLER SURFACE | `SHELL_DOWNLOAD_AND_EXECUTE` (`README.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Follama%2Follama) |
| 3 | [f/prompts.chat](https://github.com/f/prompts.chat) | 180,238 | MDX | ⚠️ REVIEW SURFACE | `NPM_LIFECYCLE_SCRIPT_PRESENT` (`package.json`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Ff%2Fprompts.chat) |
| 4 | [huggingface/transformers](https://github.com/huggingface/transformers) | 169,980 | Python | ⚠️ REVIEW SURFACE | `PYTHON_SETUP_PY_INSTALL_EXECUTION` (`setup.py`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fhuggingface%2Ftransformers) |
| 5 | [langchain-ai/langchain](https://github.com/langchain-ai/langchain) | 150,924 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Flangchain-ai%2Flangchain) |
| 6 | [harry0703/MoneyPrinterTurbo](https://github.com/harry0703/MoneyPrinterTurbo) | 149,589 | Python | ⚠️ REVIEW SURFACE | `SHELL_DOWNLOAD_AND_EXECUTE` (`docs/skill/SKILL.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fharry0703%2FMoneyPrinterTurbo) |
| 7 | [JuliusBrussee/caveman](https://github.com/JuliusBrussee/caveman) | 127,306 | Go | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FJuliusBrussee%2Fcaveman) |
| 8 | [TauricResearch/TradingAgents](https://github.com/TauricResearch/TradingAgents) | 126,604 | TypeScript | ℹ️ DOC / INSTALLER SURFACE | `SHELL_DOWNLOAD_AND_EXECUTE` (`README.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FTauricResearch%2FTradingAgents) |
| 9 | [tt-a1i/archify](https://github.com/tt-a1i/archify) | 111,894 | JavaScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Ftt-a1i%2Farchify) |
| 10 | [rasbt/LLMs-from-scratch](https://github.com/rasbt/LLMs-from-scratch) | 110,130 | Jupyter Notebook | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Frasbt%2FLLMs-from-scratch) |
| 11 | [Ebony-Vinyl/dsh-our-free-model](https://github.com/Ebony-Vinyl/dsh-our-free-model) | 99,372 | JavaScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FEbony-Vinyl%2Fdsh-our-free-model) |
| 12 | [vllm-project/vllm](https://github.com/vllm-project/vllm) | 99,049 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fvllm-project%2Fvllm) |
| 13 | [OpenHands/OpenHands](https://github.com/OpenHands/OpenHands) | 95,785 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FOpenHands%2FOpenHands) |
| 14 | [rtk-ai/rtk](https://github.com/rtk-ai/rtk) | 90,219 | Rust | ⚠️ REVIEW SURFACE | `ARBITRARY_SHELL_EXECUTION_SINK` (`.claude/skills/security-guardian/SKILL.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Frtk-ai%2Frtk) |
| 15 | [datawhalechina/hello-agents](https://github.com/datawhalechina/hello-agents) | 90,144 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fdatawhalechina%2Fhello-agents) |
| 16 | [bytedance/deer-flow](https://github.com/bytedance/deer-flow) | 86,586 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fbytedance%2Fdeer-flow) |
| 17 | [mlabonne/llm-course](https://github.com/mlabonne/llm-course) | 85,787 | Mixed | ℹ️ DOC / INSTALLER SURFACE | `INVISIBLE_UNICODE_STEGO` (`README.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fmlabonne%2Fllm-course) |
| 18 | [unslothai/unsloth](https://github.com/unslothai/unsloth) | 84,505 | Python | ℹ️ DOC / INSTALLER SURFACE | `SHELL_DOWNLOAD_AND_EXECUTE` (`README.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Funslothai%2Funsloth) |
| 19 | [blader/humanizer](https://github.com/blader/humanizer) | 81,867 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fblader%2Fhumanizer) |
| 20 | [shareAI-lab/learn-claude-code](https://github.com/shareAI-lab/learn-claude-code) | 81,783 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FshareAI-lab%2Flearn-claude-code) |
| 21 | [ZhuLinsen/daily_stock_analysis](https://github.com/ZhuLinsen/daily_stock_analysis) | 77,497 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FZhuLinsen%2Fdaily_stock_analysis) |
| 22 | [hiyouga/LlamaFactory](https://github.com/hiyouga/LlamaFactory) | 76,603 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fhiyouga%2FLlamaFactory) |
| 23 | [asgeirtj/system_prompts_leaks](https://github.com/asgeirtj/system_prompts_leaks) | 74,831 | JavaScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fasgeirtj%2Fsystem_prompts_leaks) |
| 24 | [FoundationAgents/MetaGPT](https://github.com/FoundationAgents/MetaGPT) | 71,784 | Python | ℹ️ DOC / INSTALLER SURFACE | `INVISIBLE_UNICODE_STEGO` (`README.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FFoundationAgents%2FMetaGPT) |
| 25 | [ccch1mneyyy/dsh-Go](https://github.com/ccch1mneyyy/dsh-Go) | 61,725 | Dart | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fccch1mneyyy%2Fdsh-Go) |
| 26 | [hesreallyhim/awesome-claude-code](https://github.com/hesreallyhim/awesome-claude-code) | 60,246 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fhesreallyhim%2Fawesome-claude-code) |
| 27 | [pathwaycom/serviette](https://github.com/pathwaycom/serviette) | 58,579 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fpathwaycom%2Fserviette) |
| 28 | [run-llama/llama_index](https://github.com/run-llama/llama_index) | 53,286 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Frun-llama%2Fllama_index) |
| 29 | [yetone/magpie](https://github.com/yetone/magpie) | 49,923 | Go | ℹ️ DOC / INSTALLER SURFACE | `SHELL_DOWNLOAD_AND_EXECUTE` (`README.md`); `CREDENTIAL_OR_WALLET_EXFILTRATION` (`README.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fyetone%2Fmagpie) |

## 3. Crypto, Web3 & Algorithmic Trading

*34 repositories audited · 22 clean (`0` findings) · 12 with static surface notes*

| # | Repository | Stars | Lang | Status | Static Surface Findings | Live Audit |
| :-: | :--- | --: | :--- | :--- | :--- | :-: |
| 1 | [openbq-org/OpenBB](https://github.com/openbq-org/OpenBB) | 76,430 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fopenbq-org%2FOpenBB) |
| 2 | [ccxt/ccxt](https://github.com/ccxt/ccxt) | 45,252 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fccxt%2Fccxt) |
| 3 | [slymnoyann/hey.xyz](https://github.com/slymnoyann/hey.xyz) | 29,317 | TypeScript | ⚠️ REVIEW SURFACE | `ARBITRARY_SHELL_EXECUTION_SINK` (`script/clean-branches.mjs`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fslymnoyann%2Fhey.xyz) |
| 4 | [hummingbot/hummingbot](https://github.com/hummingbot/hummingbot) | 21,776 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fhummingbot%2Fhummingbot) |
| 5 | [elizaOS/eliza](https://github.com/elizaOS/eliza) | 19,991 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FelizaOS%2Feliza) |
| 6 | [amark/gun](https://github.com/amark/gun) | 19,175 | JavaScript | ℹ️ DOC / INSTALLER SURFACE | `SHELL_DOWNLOAD_AND_EXECUTE` (`README.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Famark%2Fgun) |
| 7 | [cryptomator/cryptomator](https://github.com/cryptomator/cryptomator) | 16,715 | Java | ℹ️ DOC / INSTALLER SURFACE | `CREDENTIAL_OR_WALLET_EXFILTRATION` (`CHANGELOG.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fcryptomator%2Fcryptomator) |
| 8 | [OpenByteInc/QuantDinger](https://github.com/OpenByteInc/QuantDinger) | 14,487 | Python | ℹ️ DOC / INSTALLER SURFACE | `SHELL_DOWNLOAD_AND_EXECUTE` (`README.md`); `INVISIBLE_UNICODE_STEGO` (`CONTRIBUTING.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FOpenByteInc%2FQuantDinger) |
| 9 | [jedisct1/libsodium](https://github.com/jedisct1/libsodium) | 14,125 | C | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fjedisct1%2Flibsodium) |
| 10 | [tink-crypto/tink](https://github.com/tink-crypto/tink) | 13,524 | Java | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Ftink-crypto%2Ftink) |
| 11 | [StockSharp/StockSharp](https://github.com/StockSharp/StockSharp) | 11,270 | C# | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FStockSharp%2FStockSharp) |
| 12 | [ValueCell-ai/valuecell](https://github.com/ValueCell-ai/valuecell) | 11,081 | Python | ⚠️ REVIEW SURFACE | `CREDENTIAL_OR_WALLET_EXFILTRATION` (`.github/workflows/mac_build.yml`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FValueCell-ai%2Fvaluecell) |
| 13 | [ctf-wiki/ctf-wiki](https://github.com/ctf-wiki/ctf-wiki) | 9,842 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fctf-wiki%2Fctf-wiki) |
| 14 | [jesse-ai/jesse](https://github.com/jesse-ai/jesse) | 8,918 | Python | ℹ️ DOC / INSTALLER SURFACE | `INVISIBLE_UNICODE_STEGO` (`README.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fjesse-ai%2Fjesse) |
| 15 | [PrivateBin/PrivateBin](https://github.com/PrivateBin/PrivateBin) | 8,806 | PHP | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FPrivateBin%2FPrivateBin) |
| 16 | [sobolevn/awesome-cryptography](https://github.com/sobolevn/awesome-cryptography) | 7,244 | Mixed | ℹ️ DOC / INSTALLER SURFACE | `CREDENTIAL_OR_WALLET_EXFILTRATION` (`README.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fsobolevn%2Fawesome-cryptography) |
| 17 | [Mbed-TLS/mbedtls](https://github.com/Mbed-TLS/mbedtls) | 7,125 | C | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FMbed-TLS%2Fmbedtls) |
| 18 | [chyingp/nodejs-learning-guide](https://github.com/chyingp/nodejs-learning-guide) | 6,856 | Ruby | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fchyingp%2Fnodejs-learning-guide) |
| 19 | [guanzhi/GmSSL](https://github.com/guanzhi/GmSSL) | 6,198 | C | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fguanzhi%2FGmSSL) |
| 20 | [Mathieu2301/TickWire](https://github.com/Mathieu2301/TickWire) | 6,165 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FMathieu2301%2FTickWire) |
| 21 | [Superalgos/Superalgos](https://github.com/Superalgos/Superalgos) | 5,856 | JavaScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FSuperalgos%2FSuperalgos) |
| 22 | [CryptoSignal/Crypto-Signal](https://github.com/CryptoSignal/Crypto-Signal) | 5,673 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FCryptoSignal%2FCrypto-Signal) |
| 23 | [weidai11/cryptopp](https://github.com/weidai11/cryptopp) | 5,532 | C++ | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fweidai11%2Fcryptopp) |
| 24 | [digitalbazaar/forge](https://github.com/digitalbazaar/forge) | 5,361 | JavaScript | ℹ️ DOC / INSTALLER SURFACE | `CREDENTIAL_OR_WALLET_EXFILTRATION` (`README.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fdigitalbazaar%2Fforge) |
| 25 | [aws/s2n-tls](https://github.com/aws/s2n-tls) | 4,796 | C | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Faws%2Fs2n-tls) |
| 26 | [firmianay/CTF-All-In-One](https://github.com/firmianay/CTF-All-In-One) | 4,519 | C | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Ffirmianay%2FCTF-All-In-One) |
| 27 | [square/Valet](https://github.com/square/Valet) | 4,172 | Swift | ℹ️ DOC / INSTALLER SURFACE | `CREDENTIAL_OR_WALLET_EXFILTRATION` (`README.md`); `CREDENTIAL_OR_WALLET_EXFILTRATION` (`Contributing.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fsquare%2FValet) |
| 28 | [GMWalletApp/epusdt](https://github.com/GMWalletApp/epusdt) | 4,036 | Go | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FGMWalletApp%2Fepusdt) |
| 29 | [edtechre/pybroker](https://github.com/edtechre/pybroker) | 3,740 | Python | ⚠️ REVIEW SURFACE | `BINARY_PICKLE_CHECKPOINT_IN_REPO` (`tests/testdata/daily_1.pkl`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fedtechre%2Fpybroker) |
| 30 | [trustwallet/wallet-core](https://github.com/trustwallet/wallet-core) | 3,607 | C++ | ⚠️ REVIEW SURFACE | `CREDENTIAL_OR_WALLET_EXFILTRATION` (`.claude/skills/bc-check/SKILL.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Ftrustwallet%2Fwallet-core) |
| 31 | [Haehnchen/crypto-trading-bot](https://github.com/Haehnchen/crypto-trading-bot) | 3,554 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FHaehnchen%2Fcrypto-trading-bot) |
| 32 | [randombit/botan](https://github.com/randombit/botan) | 3,369 | C++ | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Frandombit%2Fbotan) |
| 33 | [homenc/HElib](https://github.com/homenc/HElib) | 3,251 | C++ | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fhomenc%2FHElib) |
| 34 | [alsk1992/CloddsBot](https://github.com/alsk1992/CloddsBot) | 3,182 | TypeScript | ⚠️ REVIEW SURFACE | `MALICIOUS_NPM_LIFECYCLE_HOOK` (`package.json`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Falsk1992%2FCloddsBot) |

## 4. Web & Full-Stack Frameworks

*23 repositories audited · 14 clean (`0` findings) · 9 with static surface notes*

| # | Repository | Stars | Lang | Status | Static Surface Findings | Live Audit |
| :-: | :--- | --: | :--- | :--- | :--- | :-: |
| 1 | [microsoft/vscode](https://github.com/microsoft/vscode) | 194,488 | TypeScript | ⚠️ REVIEW SURFACE | `SHELL_DOWNLOAD_AND_EXECUTE` (`.agents/skills/launch/SKILL.md`); `CREDENTIAL_OR_WALLET_EXFILTRATION` (`.agents/skills/launch/SKILL.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fmicrosoft%2Fvscode) |
| 2 | [immich-app/immich](https://github.com/immich-app/immich) | 121,730 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fimmich-app%2Fimmich) |
| 3 | [microsoft/TypeScript](https://github.com/microsoft/TypeScript) | 112,078 | Go | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fmicrosoft%2FTypeScript) |
| 4 | [denoland/deno](https://github.com/denoland/deno) | 109,148 | Rust | ℹ️ DOC / INSTALLER SURFACE | `SHELL_DOWNLOAD_AND_EXECUTE` (`README.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fdenoland%2Fdeno) |
| 5 | [angular/angular](https://github.com/angular/angular) | 101,581 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fangular%2Fangular) |
| 6 | [ant-design/ant-design](https://github.com/ant-design/ant-design) | 100,638 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fant-design%2Fant-design) |
| 7 | [oven-sh/bun](https://github.com/oven-sh/bun) | 97,346 | Rust | ⚠️ REVIEW SURFACE | `CREDENTIAL_OR_WALLET_EXFILTRATION` (`.buildkite/scripts/sign-darwin-artifacts.ts`); `ARBITRARY_SHELL_EXECUTION_SINK` (`.buildkite/scripts/sign-darwin-artifacts.ts`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Foven-sh%2Fbun) |
| 8 | [storybookjs/storybook](https://github.com/storybookjs/storybook) | 91,988 | TypeScript | ⚠️ REVIEW SURFACE | `INVISIBLE_UNICODE_STEGO` (`.agents/skills/minor-release/SKILL.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fstorybookjs%2Fstorybook) |
| 9 | [mermaid-js/mermaid](https://github.com/mermaid-js/mermaid) | 91,563 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fmermaid-js%2Fmermaid) |
| 10 | [nestjs/nest](https://github.com/nestjs/nest) | 77,240 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fnestjs%2Fnest) |
| 11 | [enaqx/awesome-react](https://github.com/enaqx/awesome-react) | 75,600 | Mixed | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fenaqx%2Fawesome-react) |
| 12 | [unionlabs/union](https://github.com/unionlabs/union) | 73,683 | Rust | ℹ️ DOC / INSTALLER SURFACE | `SHELL_DOWNLOAD_AND_EXECUTE` (`README.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Funionlabs%2Funion) |
| 13 | [strapi/strapi](https://github.com/strapi/strapi) | 73,626 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fstrapi%2Fstrapi) |
| 14 | [code-yeongyu/oh-my-openagent](https://github.com/code-yeongyu/oh-my-openagent) | 71,575 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fcode-yeongyu%2Foh-my-openagent) |
| 15 | [twentyhq/twenty](https://github.com/twentyhq/twenty) | 62,365 | TypeScript | ⚠️ REVIEW SURFACE | `CREDENTIAL_OR_WALLET_EXFILTRATION` (`.claude/hillclimb/_shared/harness.mjs`); `ARBITRARY_SHELL_EXECUTION_SINK` (`.claude/hillclimb/_shared/twenty.mjs`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Ftwentyhq%2Ftwenty) |
| 16 | [go-gitea/gitea](https://github.com/go-gitea/gitea) | 59,689 | Go | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fgo-gitea%2Fgitea) |
| 17 | [FlowiseAI/Flowise](https://github.com/FlowiseAI/Flowise) | 55,621 | TypeScript | ℹ️ DOC / INSTALLER SURFACE | `INVISIBLE_UNICODE_STEGO` (`README.md`); `INVISIBLE_UNICODE_STEGO` (`CONTRIBUTING.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FFlowiseAI%2FFlowise) |
| 18 | [expo/expo](https://github.com/expo/expo) | 54,143 | TypeScript | ⚠️ REVIEW SURFACE | `ARBITRARY_SHELL_EXECUTION_SINK` (`.claude/skills/deep-code-review/post-review.ts`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fexpo%2Fexpo) |
| 19 | [ionic-team/ionic-framework](https://github.com/ionic-team/ionic-framework) | 52,820 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fionic-team%2Fionic-framework) |
| 20 | [type-challenges/type-challenges](https://github.com/type-challenges/type-challenges) | 48,579 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Ftype-challenges%2Ftype-challenges) |
| 21 | [typescript-cheatsheets/react](https://github.com/typescript-cheatsheets/react) | 47,089 | TypeScript | ⚠️ REVIEW SURFACE | `NPM_LIFECYCLE_SCRIPT_PRESENT` (`package.json`); `INVISIBLE_UNICODE_STEGO` (`CONTRIBUTING.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Ftypescript-cheatsheets%2Freact) |
| 22 | [microsoft/monaco-editor](https://github.com/microsoft/monaco-editor) | 47,066 | JavaScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fmicrosoft%2Fmonaco-editor) |
| 23 | [fastapi/full-stack-fastapi-template](https://github.com/fastapi/full-stack-fastapi-template) | 46,493 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Ffastapi%2Ffull-stack-fastapi-template) |

## 5. DevOps, Containers & Infrastructure

*29 repositories audited · 22 clean (`0` findings) · 7 with static surface notes*

| # | Repository | Stars | Lang | Status | Static Surface Findings | Live Audit |
| :-: | :--- | --: | :--- | :--- | :--- | :-: |
| 1 | [louislam/uptime-kuma](https://github.com/louislam/uptime-kuma) | 95,675 | JavaScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Flouislam%2Fuptime-kuma) |
| 2 | [bregman-arie/devops-exercises](https://github.com/bregman-arie/devops-exercises) | 87,179 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fbregman-arie%2Fdevops-exercises) |
| 3 | [macrozheng/mall](https://github.com/macrozheng/mall) | 85,107 | Java | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fmacrozheng%2Fmall) |
| 4 | [dani-garcia/vaultwarden](https://github.com/dani-garcia/vaultwarden) | 72,811 | Rust | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fdani-garcia%2Fvaultwarden) |
| 5 | [moby/moby](https://github.com/moby/moby) | 72,397 | Go | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fmoby%2Fmoby) |
| 6 | [coollabsio/coolify](https://github.com/coollabsio/coolify) | 68,424 | PHP | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fcoollabsio%2Fcoolify) |
| 7 | [traefik/traefik](https://github.com/traefik/traefik) | 66,008 | Go | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Ftraefik%2Ftraefik) |
| 8 | [usememos/memos](https://github.com/usememos/memos) | 65,166 | Go | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fusememos%2Fmemos) |
| 9 | [makeplane/plane](https://github.com/makeplane/plane) | 64,381 | TypeScript | ℹ️ DOC / INSTALLER SURFACE | `INVISIBLE_UNICODE_STEGO` (`README.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fmakeplane%2Fplane) |
| 10 | [appwrite/appwrite](https://github.com/appwrite/appwrite) | 59,017 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fappwrite%2Fappwrite) |
| 11 | [wagoodman/dive](https://github.com/wagoodman/dive) | 54,815 | Go | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fwagoodman%2Fdive) |
| 12 | [dockur/windows](https://github.com/dockur/windows) | 54,593 | Shell | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fdockur%2Fwindows) |
| 13 | [sickcodes/Docker-OSX](https://github.com/sickcodes/Docker-OSX) | 53,045 | Shell | ⚠️ REVIEW SURFACE | `ARBITRARY_SHELL_EXECUTION_SINK` (`fetch-macOS.py`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fsickcodes%2FDocker-OSX) |
| 14 | [mastodon/mastodon](https://github.com/mastodon/mastodon) | 50,706 | Ruby | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fmastodon%2Fmastodon) |
| 15 | [AstrBotDevs/AstrBot](https://github.com/AstrBotDevs/AstrBot) | 48,536 | Python | ℹ️ DOC / INSTALLER SURFACE | `SHELL_DOWNLOAD_AND_EXECUTE` (`README.md`); `SHELL_DOWNLOAD_AND_EXECUTE` (`README_es.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FAstrBotDevs%2FAstrBot) |
| 16 | [gogs/gogs](https://github.com/gogs/gogs) | 48,053 | Go | ℹ️ DOC / INSTALLER SURFACE | `INVISIBLE_UNICODE_STEGO` (`README.md`); `INVISIBLE_UNICODE_STEGO` (`.github/CONTRIBUTING.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fgogs%2Fgogs) |
| 17 | [DataTalksClub/data-engineering-zoomcamp](https://github.com/DataTalksClub/data-engineering-zoomcamp) | 47,500 | Jupyter Notebook | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FDataTalksClub%2Fdata-engineering-zoomcamp) |
| 18 | [LeCoupa/awesome-cheatsheets](https://github.com/LeCoupa/awesome-cheatsheets) | 46,785 | JavaScript | ℹ️ DOC / INSTALLER SURFACE | `INVISIBLE_UNICODE_STEGO` (`README.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FLeCoupa%2Fawesome-cheatsheets) |
| 19 | [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) | 45,194 | Go | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FBaaRai%2FARTEX) |
| 20 | [chatwoot/chatwoot](https://github.com/chatwoot/chatwoot) | 41,614 | Ruby | ⚠️ REVIEW SURFACE | `SHELL_DOWNLOAD_AND_EXECUTE` (`.circleci/config.yml`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fchatwoot%2Fchatwoot) |
| 21 | [outline/outline](https://github.com/outline/outline) | 41,603 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Foutline%2Foutline) |
| 22 | [ToolJet/ToolJet](https://github.com/ToolJet/ToolJet) | 41,396 | HTML | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FToolJet%2FToolJet) |
| 23 | [aquasecurity/trivy](https://github.com/aquasecurity/trivy) | 40,832 | Go | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Faquasecurity%2Ftrivy) |
| 24 | [The-Vibe-Company/quivr](https://github.com/The-Vibe-Company/quivr) | 39,704 | Go | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FThe-Vibe-Company%2Fquivr) |
| 25 | [docker/compose](https://github.com/docker/compose) | 39,315 | Go | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fdocker%2Fcompose) |
| 26 | [harness/harness](https://github.com/harness/harness) | 39,119 | Go | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fharness%2Fharness) |
| 27 | [Dokploy/dokploy](https://github.com/Dokploy/dokploy) | 39,119 | TypeScript | ℹ️ DOC / INSTALLER SURFACE | `SHELL_DOWNLOAD_AND_EXECUTE` (`README.md`); `SHELL_DOWNLOAD_AND_EXECUTE` (`CONTRIBUTING.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FDokploy%2Fdokploy) |
| 28 | [portainer/portainer](https://github.com/portainer/portainer) | 39,007 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fportainer%2Fportainer) |
| 29 | [glanceapp/glance](https://github.com/glanceapp/glance) | 38,705 | Go | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fglanceapp%2Fglance) |

## 6. Cybersecurity & Defense

*30 repositories audited · 23 clean (`0` findings) · 7 with static surface notes*

| # | Repository | Stars | Lang | Status | Static Surface Findings | Live Audit |
| :-: | :--- | --: | :--- | :--- | :--- | :-: |
| 1 | [trimstray/the-book-of-secret-knowledge](https://github.com/trimstray/the-book-of-secret-knowledge) | 266,780 | Mixed | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Ftrimstray%2Fthe-book-of-secret-knowledge) |
| 2 | [Hack-with-Github/Awesome-Hacking](https://github.com/Hack-with-Github/Awesome-Hacking) | 128,488 | Mixed | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FHack-with-Github%2FAwesome-Hacking) |
| 3 | [Developer-Y/cs-video-courses](https://github.com/Developer-Y/cs-video-courses) | 85,200 | Mixed | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FDeveloper-Y%2Fcs-video-courses) |
| 4 | [swisskyrepo/PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | 83,626 | Python | ℹ️ DOC / INSTALLER SURFACE | `CREDENTIAL_OR_WALLET_EXFILTRATION` (`API Key Leaks/README.md`); `SHELL_DOWNLOAD_AND_EXECUTE` (`CSV Injection/README.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fswisskyrepo%2FPayloadsAllTheThings) |
| 5 | [usestrix/strix](https://github.com/usestrix/strix) | 80,897 | Python | ⚠️ REVIEW SURFACE | `SHELL_DOWNLOAD_AND_EXECUTE` (`README.md`); `SHELL_DOWNLOAD_AND_EXECUTE` (`skills/ci-security-scanning-with-strix/SKILL.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fusestrix%2Fstrix) |
| 6 | [caddyserver/caddy](https://github.com/caddyserver/caddy) | 80,201 | Go | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fcaddyserver%2Fcaddy) |
| 7 | [KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon) | 54,750 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FKeygraphHQ%2Fshannon) |
| 8 | [x64dbg/x64dbg](https://github.com/x64dbg/x64dbg) | 50,625 | C++ | ⚠️ REVIEW SURFACE | `CREDENTIAL_OR_WALLET_EXFILTRATION` (`CMakeLists.txt`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fx64dbg%2Fx64dbg) |
| 9 | [mitmproxy/mitmproxy](https://github.com/mitmproxy/mitmproxy) | 47,729 | Python | ⚠️ REVIEW SURFACE | `CREDENTIAL_OR_WALLET_EXFILTRATION` (`.github/workflows/main.yml`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fmitmproxy%2Fmitmproxy) |
| 10 | [GyulyVGC/sniffnet](https://github.com/GyulyVGC/sniffnet) | 43,972 | Rust | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FGyulyVGC%2Fsniffnet) |
| 11 | [mukul975/Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills) | 37,681 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fmukul975%2FAnthropic-Cybersecurity-Skills) |
| 12 | [lissy93/web-check](https://github.com/lissy93/web-check) | 35,841 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Flissy93%2Fweb-check) |
| 13 | [OWASP/CheatSheetSeries](https://github.com/OWASP/CheatSheetSeries) | 34,519 | JavaScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FOWASP%2FCheatSheetSeries) |
| 14 | [nginx/nginx](https://github.com/nginx/nginx) | 34,518 | C | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fnginx%2Fnginx) |
| 15 | [Infisical/infisical](https://github.com/Infisical/infisical) | 34,247 | TypeScript | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FInfisical%2Finfisical) |
| 16 | [projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei) | 33,859 | Go | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fprojectdiscovery%2Fnuclei) |
| 17 | [imthenachoman/How-To-Secure-A-Linux-Server](https://github.com/imthenachoman/How-To-Secure-A-Linux-Server) | 32,144 | Mixed | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fimthenachoman%2FHow-To-Secure-A-Linux-Server) |
| 18 | [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks) | 31,915 | Go | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fgitleaks%2Fgitleaks) |
| 19 | [StevenBlack/hosts](https://github.com/StevenBlack/hosts) | 31,612 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FStevenBlack%2Fhosts) |
| 20 | [keepassxreboot/keepassxc](https://github.com/keepassxreboot/keepassxc) | 30,681 | C++ | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fkeepassxreboot%2Fkeepassxc) |
| 21 | [trailofbits/algo](https://github.com/trailofbits/algo) | 30,533 | Python | ⚠️ REVIEW SURFACE | `CREDENTIAL_OR_WALLET_EXFILTRATION` (`CLAUDE.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Ftrailofbits%2Falgo) |
| 22 | [community-scripts/ProxmoxVE](https://github.com/community-scripts/ProxmoxVE) | 30,356 | Shell | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fcommunity-scripts%2FProxmoxVE) |
| 23 | [trufflesecurity/trufflehog](https://github.com/trufflesecurity/trufflehog) | 30,170 | Go | ⚠️ REVIEW SURFACE | `SHELL_DOWNLOAD_AND_EXECUTE` (`README.md`); `SHELL_DOWNLOAD_AND_EXECUTE` (`PreCommit.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Ftrufflesecurity%2Ftrufflehog) |
| 24 | [authelia/authelia](https://github.com/authelia/authelia) | 29,955 | Go | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fauthelia%2Fauthelia) |
| 25 | [hwdsl2/setup-ipsec-vpn](https://github.com/hwdsl2/setup-ipsec-vpn) | 29,312 | Shell | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fhwdsl2%2Fsetup-ipsec-vpn) |
| 26 | [digitalocean/nginxconfig.io](https://github.com/digitalocean/nginxconfig.io) | 28,227 | JavaScript | ℹ️ DOC / INSTALLER SURFACE | `INVISIBLE_UNICODE_STEGO` (`README.md`) | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fdigitalocean%2Fnginxconfig.io) |
| 27 | [OpenZeppelin/openzeppelin-contracts](https://github.com/OpenZeppelin/openzeppelin-contracts) | 27,396 | Solidity | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2FOpenZeppelin%2Fopenzeppelin-contracts) |
| 28 | [goauthentik/authentik](https://github.com/goauthentik/authentik) | 26,695 | Python | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fgoauthentik%2Fauthentik) |
| 29 | [cilium/cilium](https://github.com/cilium/cilium) | 26,029 | Go | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fcilium%2Fcilium) |
| 30 | [radareorg/radare2](https://github.com/radareorg/radare2) | 25,668 | C | ✅ CLEAN | `0` static risk patterns | [Re-Scan](https://proofmarket-z9dq.onrender.com/scan?url=https%3A%2F%2Fgithub.com%2Fradareorg%2Fradare2) |

---

## Reproduce or Scan Any Repository Live (Free, Zero-Install)

- **Web Pre-Download Scanner:** https://proofmarket-z9dq.onrender.com/scan
- **API:** `GET https://proofmarket-z9dq.onrender.com/api/scan-repo?url=https://github.com/owner/repo`
- **Remote MCP Auditor (`VERITAS-8183`):** `https://own-adam.onrender.com/mcp`

> **500K Milestone Bonus:** Star this repository and register your agent/project in the [VERITAS Notary](https://proofmarket-z9dq.onrender.com/) to unlock 72h trial access to **QuantGap** (15 calls/day) and **QuantWhile** (1 weekly BTC/ETH swing brief + 72h Exit Alert & Bonus Radar).