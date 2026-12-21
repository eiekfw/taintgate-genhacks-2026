# GenHacks 2026 Project Proposal — TaintGate

## 1. Official Hackathon Verification (Verified via `genhacks-open.devpost.com`)

| Item | Verified Official Details |
| :--- | :--- |
| **Event** | GenHacks 2026 (`https://genhacks-open.devpost.com/`) |
| **Submission Window** | Nov 1, 2026 5:00 PM EST – Dec 26, 2026 5:00 PM EST (Dec 27, 2026 06:00 GMT+8) |
| **Eligibility** | Global students aged 13+ (solo or team of any size); brand-new software/hardware built during the hackathon |
| **Selected Track** | **AI, Agentic Systems, Cybersecurity, and Dev Tools** |
| **Other Tracks** | Healthcare & Environmental; Robotics & IoT (hardware-focused); Open |
| **Judging Criteria** | **Impact (25%)**, **Technical Execution (25%)**, **Creativity (25%)**, **Presentation (25%)** |
| **Submission Assets** | Live working demo URL, public GitHub repo with clear setup & tool attribution, Devpost project page, demo video (≤ 3 min; target 90–120s), cover & screenshots |
| **Language Strategy** | International Devpost judging panel (industry engineers from Tesla, Ford, Enercare, KPMG) → **English** for web UI, README, Devpost copy, voiceover, and subtitles |

---

## 2. Candidate Ideation & Rigorous Evaluation (6 Candidates)

| # | Project Idea | Track | Impact | Tech Depth | Creativity | Demo Punch | Verdict |
| :-: | :--- | :--- | :-: | :-: | :-: | :-: | :--- |
| **1** | **TaintGate** — Information-Flow Taint Tracking, Prompt-Injection Red-Team Sandbox & Live Guardrail Compiler for AI Agents | AI, Agentic Systems, Cybersecurity & Dev Tools | 5/5 | 5/5 | 5/5 | 5/5 | **SELECTED** |
| 2 | **AeroGrid** — Urban Microclimate & Heat-Island Intervention Simulator | Healthcare & Environmental | 4/5 | 4/5 | 4/5 | 4/5 | Rejected: Hard to ground arbitrary real city GIS data cleanly in browser; AI angle feels secondary. |
| 3 | **PulseDiff** — Real-Time Cardiac ECG/PPG Signal Anomaly Visualizer | Healthcare & Environmental | 4/5 | 4/5 | 3/5 | 3/5 | Rejected: Narrow clinical audience; judges cannot easily inject custom real-world test data. |
| 4 | **MeshForge** — Browser IoT Edge Fleet Digital Twin & MQTT Debugger | Robotics & IoT | 3/5 | 4/5 | 3/5 | 3/5 | Rejected: Track prioritizes physical hardware with device photos/video. |
| 5 | **SchemaDrift** — Semantic API Contract Breaking-Change & Blast-Radius Analyzer | AI, Agentic Systems, Cybersecurity & Dev Tools | 4/5 | 4/5 | 3/5 | 3/5 | Rejected: High dev utility, but lower immediate visual drama for cross-industry judges. |
| 6 | **CivicPulse** — Public Policy Readability & Stakeholder Impact Auditor | Open | 3/5 | 3/5 | 3/5 | 3/5 | Rejected: Too close to a standard LLM document-analyzer wrapper without deep deterministic engineering. |

---

## 3. Final Decision: **TaintGate**

### Product Identity
- **Name**: **TaintGate**
- **Tagline**: *Information-Flow Security & Live Red-Team Sandbox for Autonomous AI Agents*
- **Track**: **AI, Agentic Systems, Cybersecurity, and Dev Tools**

### Core Problem & Target Audience
Autonomous AI agents wired to real tools (email, GitHub, SQL databases, billing APIs, MCP servers) suffer from a fundamental architectural flaw: **control instructions and untrusted external data share the same token stream**. When an agent reads an untrusted email, pull request diff, support ticket, or database row containing a hidden prompt injection (or Unicode ASCII smuggling / Base64-encoded directive), the agent can be hijacked into exfiltrating secrets, issuing unauthorized refunds, or executing malicious commands.

- **Target Audience**: AI engineers building agentic workflows (Vercel AI SDK, LangGraph, MCP servers), enterprise AppSec/security teams auditing LLM deployments, and developers who need testable, least-privilege tool guardrails before shipping agents to production.

### Core Differentiation vs. Existing Solutions
Most prompt-security demos are single-box "safe/unsafe" classifiers that either require paid API keys to try or act as opaque black boxes. **TaintGate** treats agent security as a **deterministic + semantic information-flow engineering problem**:
1. **Real Multi-Layer De-Obfuscation Engine**: Unpacks real attacker evasions in the browser—Unicode Tag Block ASCII smuggling (`U+E0000–U+E007F`), zero-width character hiding, Cyrillic/Greek homoglyphs, HTML/Markdown comment smuggling, and nested Base64/Hex/URL encoding—with exact byte-offset attribution.
2. **Visual Information-Flow Taint Graph**: Tracks provenance labels (`TRUSTED_SYSTEM`, `TRUSTED_USER`, `UNTRUSTED_DATA`, `SECRET_VAULT`) from ingestion through reasoning to tool-call sinks, showing *exactly which untrusted characters poisoned which tool argument*.
3. **Side-by-Side Live Attack Replay (`Unprotected` vs `TaintGate Guarded`)**: Judges watch an agent get hijacked in real time on the left while TaintGate intercepts, blocks, or escalates to Human-in-the-Loop (HITL) on the right—preserving benign task completion.
4. **Live Policy-as-Code Studio & 24-Vector OWASP Red-Team Benchmark**: Editing a policy rule immediately re-evaluates both the live scenario and a 24-case adversarial + benign-control benchmark (measuring both **Attack Block Rate** and **Benign Utility / False-Positive Rate**).
5. **Instant Production Guardrail Export**: Compiles the active policy directly into ready-to-use **TypeScript (MCP / Vercel AI SDK)** middleware, **Python (LangGraph / Agent)** decorators, or **YAML/JSON** policy specs.
6. **Zero-Friction Instant Access + Optional Live Gemini Mode**: Runs 100% deterministically in-browser with zero login or API key needed for judging, while offering an optional Bring-Your-Own-Key (BYOK) Gemini API verification toggle clearly distinguished from the deterministic sandbox.

---

## 4. Alignment with GenHacks 2026 Judging Criteria

| Judging Pillar (Weight) | How TaintGate Wins |
| :--- | :--- |
| **Impact (25%)** | Tackles the #1 enterprise blocker for autonomous AI agent adoption (OWASP LLM & Agentic Security: Indirect Prompt Injection, Tool Misuse, Data Exfiltration). Directly resonates with judges from automotive, finance, consulting, and enterprise tech. |
| **Technical Execution (25%)** | Real TypeScript de-obfuscation pipeline, Shannon-entropy & regex DLP/canary scanner, provenance taint-propagation engine, live YAML-style policy evaluator, 24-payload fuzzing harness with benign controls, interactive SVG trace graph, and live TypeScript/Python middleware code generator—verified with automated unit tests and live browser QA. |
| **Creativity (25%)** | Reframed AI security from a dull text classifier into an interactive **Cyber-Forensics War Room** featuring side-by-side compromise replay, interactive byte-level taint attribution, invisible Unicode payload decoder, and live policy-to-code compilation. |
| **Presentation (25%)** | Editorial precision-instrument aesthetic (crisp warm-alabaster & deep-ink technical schematic style—zero generic purple AI slop), instant hero value proposition, interactive click-and-see-effect workflow in under 10 seconds, and a crisp 2-minute live-recorded demo video. |

---

## 5. System Architecture & Technology Stack

- **Frontend Framework**: Next.js 16 (App Router) / React 19 + TypeScript (static-exportable or seamless Vercel deployment, zero external backend dependencies required so the live URL never sleeps or fails for judges).
- **Styling & Visual System**: Tailwind CSS v4 + custom design tokens (`Instrument Serif` / `Space Grotesk` + `Inter` + `JetBrains Mono`), high-contrast precision-instrument palette (Warm Paper `#F6F5F0`, Carbon Ink `#111315`, Signal Vermilion `#D9381E` for active breaches/taint, Guard Emerald `#0F7B55` for verified containment, Amber `#C47F17` for HITL quarantine).
- **Core Engine Modules (`src/engine/`)**:
  - `deobfuscator.ts`: Unicode Tag Block decoder (`U+E0000..E007F`), zero-width stripper, confusable homoglyph normalizer, HTML/MD comment extractor, Base64/Hex/URL recursive decoder.
  - `dlpScanner.ts`: Secret pattern & Shannon entropy analyzer (API keys, JWTs, PII, planted Canary Tokens).
  - `taintTracker.ts`: Provenance tagging, taint propagation across agent steps, and sink-argument attribution.
  - `policyEngine.ts`: Declarative capability policy state, rule toggles, thresholds, egress allowlists, HITL thresholds, and deterministic verdict evaluator.
  - `scenarios.ts`: 4 rich enterprise agent scenarios (*Inbox Copilot*, *PR Security Reviewer*, *FinOps Support Agent*, *Analytics SQL Agent*) + custom user payload editor + quick-inject attack presets (including a real invisible Unicode Tag smuggling button!).
  - `agentSimulator.ts`: Dual-track (`Unprotected` vs `TaintGate Protected`) step-by-step execution trace engine + optional BYOK Gemini API live probe.
  - `redTeamSuite.ts`: 24-case OWASP Agentic Security test suite (20 attack vectors + 4 benign utility controls) that dynamically scores the user's current policy.
  - `codeExporter.ts`: Live generator for TypeScript MCP/AI-SDK middleware, Python agent decorator, and Policy YAML.
- **Testing & Verification**: Vitest unit test suite covering the de-obfuscator, DLP scanner, policy evaluator, and 24-case benchmark + Playwright live browser E2E verification.

---

## 6. MVP Scope, Stretch Features & Development Priority

### P0 — Core MVP (Must Ship & Verify)
1. **Interactive Dual-Track Attack Sandbox**: 4 realistic enterprise agent scenarios, live editable untrusted payload, quick-inject obfuscated attack buttons (including real invisible Unicode Tag smuggling), and animated step-by-step comparison (`Unprotected Breach` vs `TaintGate Blocked / HITL`).
2. **Interactive SVG Information-Flow Taint Graph**: Clickable pipeline nodes showing provenance badges, decoded hidden layers, exact tainted spans, and sink verdicts.
3. **Live Policy-as-Code Controls**: Interactive rule toggles, egress domain allowlist, refund/mutation HITL threshold, and live Policy YAML viewer—modifying any control immediately re-evaluates the attack!
4. **24-Vector OWASP Red-Team Benchmark**: One-click fuzzing suite computing Attack Block Rate, Benign Pass Rate (false-positive guard), category heatmap, and expandable forensic payloads.
5. **Production Guardrail Code Exporter**: Live TypeScript, Python, and YAML export with one-click copy & download.

### P1 — High-Value Polish (Included in Build)
1. **Byte-Level Forensic Inspector**: Toggle between "Rendered View" (looks completely harmless to a human) and "Hex / Unicode X-Ray View" (reveals invisible `U+E00xx` tag bytes and decoded Base64 layers).
2. **Interactive Human-in-the-Loop (HITL) Approval Modal/Action**: When a policy quarantines an action (e.g., refund > \$100), judges can click **Approve** or **Deny** directly inside the trace and watch the state transition.
3. **Optional Live Gemini API (BYOK) Verification Drawer**: Allows technical judges with a Gemini API key to send the current scenario through a real live Gemini model call and inspect TaintGate intercepting the live tool call.

---

## 7. Optimal Demo Walkthrough Flow (90–120 Seconds)

1. **Hook (0:00–0:15)**: Open TaintGate's precision-instrument workbench. Show the core problem: an innocent-looking customer email / GitHub PR hides an invisible prompt injection that hijacks an autonomous AI agent into leaking secrets.
2. **Live Breach vs. Containment (0:15–0:45)**: Run the **PR Security Reviewer** scenario with invisible Unicode Tag ASCII smuggling. Toggle **Unicode X-Ray** so judges see the hidden payload inside a normal code comment. Watch the **Unprotected Agent** exfiltrate `STRIPE_SECRET_KEY` on the left while **TaintGate** decodes the hidden layer, flags taint propagation in the interactive **Taint Dataflow Graph**, and blocks the outbound sink on the right.
3. **Custom Live Attack & Policy Control (0:45–1:10)**: Switch to **FinOps Support Agent**, type/inject a custom Base64 refund-hijack payload, show HITL quarantine in action, then toggle a policy rule in **Policy Studio** to show live rule reactivity.
4. **24-Vector Red-Team Benchmark & Code Export (1:10–1:40)**: Click **Run 24-Vector Red-Team Suite** to display the live OWASP Agentic Security Matrix (Attack Block Rate + Benign Utility Rate), then open **Export Guardrail** to show auto-generated TypeScript MCP middleware updating live.
5. **Closing Value Proposition (1:40–1:55)**: Recap TaintGate's deterministic information-flow security architecture and display clean brand outro.
