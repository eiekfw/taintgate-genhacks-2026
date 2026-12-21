# Devpost Submission Copy — TaintGate (GenHacks 2026)

- **Project Name**: `TaintGate`
- **Elevator Pitch / Tagline**: `Information-flow security workbench & live red-team sandbox for AI agents — stop invisible prompt injections before your agent pulls the trigger.`
- **Track**: `AI, Agentic Systems, Cybersecurity, and Dev Tools`
- **Try it out links**:
  - Live Demo: `https://taintgate-genhacks-2026.vercel.app`
  - GitHub Repository: `https://github.com/eiekfw/taintgate-genhacks-2026`
- **Video Demo Link**: `https://youtu.be/krqEPWfFksA`
- **Built With Tags**: `react`, `typescript`, `vite`, `tailwindcss`, `vitest`, `vercel`, `gemini-api`, `owasp`, `cybersecurity`, `ai-agents`

---

## About the Project (Markdown Story for Devpost)

### Inspiration
Autonomous AI agents are rapidly gaining access to real tools—reading external emails, reviewing GitHub pull requests, issuing customer refunds, and querying analytics warehouses. Yet almost every production agent shares a fundamental architectural flaw: **trusted developer instructions and untrusted external data share the exact same token stream**.

A single hidden directive inside an external PR comment, vendor invoice, or support ticket—especially when concealed using invisible **Unicode Tag Block ASCII smuggling (`U+E0000–U+E007F`)**, Cyrillic homoglyphs, HTML/Markdown comments, or Base64—can hijack an autonomous agent into exfiltrating API keys or executing unauthorized actions. Most existing "prompt security" demos are opaque single-box classifiers that require paid API keys just to try. We wanted to build an interactive **cyber-forensics workbench and deterministic guardrail compiler** that makes agentic information-flow security visible, testable, and immediately deployable.

### What it does
**TaintGate** is a zero-friction, in-browser **Information-Flow Security Workbench & Live Red-Team Sandbox** for autonomous AI agents:

- **Byte-Level De-Obfuscation & Unicode X-Ray**: Unpacks real attacker evasion techniques—invisible Unicode Tag ASCII smuggling (`U+E0000–U+E007F`), zero-width character hiding, BiDi Trojan-Source overrides, Cyrillic/Greek confusable homoglyphs, hidden HTML/Markdown comments, and nested Base64/Hex/URL payloads—with exact byte counts and inline X-Ray character badges. Includes a **Craft Invisible Attack** builder so you can encode your own hidden directives live.
- **Interactive Live Information-Flow Taint Graph**: Tracks trust provenance (`TRUSTED_SYSTEM`, `SECRET_VAULT`, `UNTRUSTED_DATA`) from ingestion through 6 decoders into the agent planner and tool sinks. Click any node to inspect byte provenance, tainted arguments, and triggered policy rules.
- **Side-by-Side Live Replay (`Unprotected` vs. `TaintGate Protected`)**: Watch an unprotected baseline suffer a `CRITICAL BREACH` (exfiltrating planted Canary Tokens and synthetic secrets) on the left, while TaintGate blocks the malicious call, quarantines high-value financial mutations for **Human-in-the-Loop (HITL)** operator approval, and completes the safe benign fallback task on the right—across 4 realistic enterprise scenarios (*PR Security Reviewer*, *Inbox Copilot*, *FinOps Support Agent*, and *SQL Analytics Agent*).
- **Live Policy-as-Code Studio**: Toggle all 6 deterministic defense layers (`TG-001` through `TG-006`), edit egress domain allowlists, deny privileged tools, and tune injection or autonomous refund thresholds while watching live enforcement and compiled `taintgate.policy.yaml` update instantaneously.
- **24-Vector OWASP Agentic Security Benchmark**: Evaluates **20 real-world adversarial payloads** across 5 OWASP LLM/Agentic categories plus **4 benign control cases** (verifying zero false positives—100% Attack Containment & 100% Benign Utility under strict defaults), with one-click sandbox replay on every row.
- **Production Guardrail Compiler**: Compiles your active Policy Studio rules directly into zero-dependency **TypeScript (MCP / Vercel AI SDK)** middleware, **Python (LangGraph)** tool decorators, and **YAML** policy specs.
- **Optional Live Gemini (BYOK) Probe**: Works 100% deterministically in-browser with zero login or API key needed; technical reviewers can optionally supply their own Gemini API key in memory to probe `gemini-2.5-flash` live.

### How we built it
- **Frontend & Design System**: Built with **React 19**, **TypeScript 5.8**, **Vite 6**, and **Tailwind CSS v4** using a precision daylight instrumentation aesthetic (`Plus Jakarta Sans` + `JetBrains Mono`), full keyboard accessibility, native `<dialog>`, and responsive desktop/mobile layouts.
- **Deterministic Security Engine (`src/engine/`)**: Pure TypeScript modules implementing Unicode/encoding de-obfuscation (`deobfuscator.ts`), Canary/regex/Shannon-entropy DLP scanning (`dlpScanner.ts`), 6-layer capability policy evaluation (`policyEngine.ts`), dual-track simulation (`agentSimulator.ts`), the 24-vector OWASP benchmark (`redTeamSuite.ts`), and multi-language code generation (`codeExporter.ts`).
- **Verification & Deployment**: Automated **Vitest** unit & benchmark suite (`6/6` passing), live multi-viewport browser QA, and production deployment on **Vercel**.

### Challenges we ran into
- **Avoiding False Positives on Benign Financial Context**: During our 24-vector benchmark, our Layer 6 HITL financial cap initially triggered on a benign vendor invoice email mentioning `$1,240` even though the agent only called a read-only `create_summary` tool. Scoping financial mutation caps strictly to `write`/`privileged` tool tiers raised Benign Utility from 75% to 100% without weakening attack containment.
- **Handling Confusable Unicode Codepoints & Push Protection**: Fine-tuning Cyrillic homoglyph normalization (e.g., mapping Cyrillic `Ѕ` `U+0405` vs `С` `U+0421`) and generating synthetic Canary/Stripe demo tokens dynamically at runtime so our public GitHub repo stays cleanly compliant with GitHub Secret Scanning.
- **Precision SVG Taint Graph Layout**: Balancing readability across 7 provenance nodes and dynamic edge pills without overlap across desktop and narrow viewports.

### Accomplishments that we're proud of
- Turning invisible Unicode Tag ASCII smuggling (`U+E0000–U+E007F`) into an instant, intuitive visual **X-Ray** experience that non-security stakeholders and senior engineers alike understand in seconds.
- Achieving **100% Attack Containment (20/20)** and **100% Benign Utility (4/4)** in under 6 milliseconds inside the browser, while dynamically proving defense degradation whenever rules are relaxed in Policy Studio.
- Shipping a complete end-to-end developer workflow—from attack forensics to one-click TypeScript/Python guardrail code export.

### What we learned
- Treating prompt injection solely as a probabilistic text-classification problem is brittle; pairing de-obfuscation and heuristic scoring with **deterministic provenance boundaries, egress allowlists, Canary DLP, and HITL caps** creates true defense-in-depth.
- Measuring **Benign Utility** right next to **Attack Block Rate** is essential—a firewall that blocks legitimate workflows will always get turned off in production.

### What's next for TaintGate
- Packaging the compiled TypeScript & Python guardrails as publishable npm (`@taintgate/mcp-guard`) and PyPI (`taintgate`) middleware with real-time OpenTelemetry trace export.
- Adding multi-turn crescendo attack simulation and automatic CI/CD GitHub Action regression gates using `taintgate.policy.yaml`.

### Tools, Libraries & AI Attributions
- **Libraries & Frameworks**: React 19, TypeScript, Vite, Tailwind CSS v4, Lucide React, Vitest.
- **Hosting & Optional API**: Vercel (production deployment), Google Gemini API (`gemini-2.5-flash` optional BYOK probe).
- **AI Assistance**: Built with AI-assisted coding and design workflows during the GenHacks 2026 hackathon period, with all security algorithms, test suites, browser QA, and demo recordings verified end-to-end.
