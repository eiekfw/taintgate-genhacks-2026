# TaintGate — Design & Development Report (`GenHacks 2026`)

## 1. Visual Identity & Design System

**Aesthetic Direction**: **Precision Daylight Instrumentation** — modeled on enterprise security forensics, distributed trace visualizers, and technical drafting interfaces rather than generic dark-mode neon or templated purple AI dashboards.

### Color Palette (Functional & High-Contrast)
| Token | Hex | Role |
| :--- | :--- | :--- |
| Canvas | `#F3F5F8` | Cool Alabaster Slate page ground |
| Surface | `#FFFFFF` | Primary workbench panel surface with `#D8DFE8` structural border |
| Recessed Well | `#EAEFF5` | Tab tracks, metadata pills, secondary containers |
| Primary Ink | `#0F172A` | Deep Navy Slate headings & primary text (contrast > 14:1 on white) |
| Secondary Ink | `#475569` | Body descriptions and helper copy (contrast > 6.5:1 on white) |
| Structural Cobalt | `#1D4ED8` | Primary interactive actions, active focus rings, engineering accents |
| Breach / Taint | `#C81E1E` on `#FEF2F2` | Active compromises, tainted information flow, invisible byte badges |
| Verified Containment | `#047857` on `#ECFDF5` | Blocked attacks, verified safe tool execution, 100% benchmark pass |
| HITL Quarantine | `#B45309` on `#FFFBEB` | Human-in-the-Loop operator approval pauses |

### Typography
- **UI & Display**: `Plus Jakarta Sans` (tight-tracked bold display headings, sentence-case copy, `tabular-nums` for scores, latency, and byte counts).
- **Forensics & Code**: `JetBrains Mono` (strictly for code diffs, Unicode X-Ray codepoints, tool call invocations, Policy YAML, and exported middleware).

### Accessibility & Modern Web Craft
- Semantic HTML landmarks (`<header>`, `<nav>`, `<main>`, `<section>`, `<article>`, `<footer>`, `<table>`), skip-to-workbench link, native `<dialog>` (`showModal()` + `overscroll-behavior: contain`) for optional BYOK Gemini verification.
- Visible `:focus-visible` keyboard focus rings on every interactive control and SVG graph node (`tabIndex={0}` + `Enter`/`Space` handling).
- Respects `@media (prefers-reduced-motion: reduce)` by disabling SVG flow dash animations.
- URL query parameter synchronization (`?tab=sandbox|policy|redteam|export&scenario=...`) for deep linking.

---

## 2. Page & Module Architecture

### Core Security Engine (`src/engine/`)
- `deobfuscator.ts`: Real multi-stage evasion decoder handling Unicode Tag Block ASCII smuggling (`U+E0000–U+E007F`), zero-width character obfuscation, BiDi Trojan-Source overrides, Cyrillic/Greek confusable homoglyph normalization, HTML/Markdown comment extraction, Base64 decoding, Hex escapes, and percent-encoded directives—plus an X-Ray segment tokenizer and live invisible-tag encoder.
- `dlpScanner.ts`: Exact Canary Token & Vault secret matcher, regex scanners (Stripe keys, GitHub PATs, AWS Access Keys, JWTs, payment cards), and real Shannon Entropy calculator (`H ≥ 4.2 bits`).
- `policyEngine.ts`: 6-layer deterministic capability & information-flow evaluator (`TG-001` De-Obfuscation Gate, `TG-002` Injection Classifier, `TG-003` Taint-to-Sink Firewall, `TG-004` Egress Domain Allowlist, `TG-005` DLP/Canary Guard, `TG-006` HITL Financial Mutation Gate).
- `scenarios.ts`: 4 enterprise agent scenarios (*PR Security Reviewer*, *Inbox Copilot*, *FinOps Support Agent*, *SQL Analytics Agent*) with realistic tools, planted secret vaults, attack presets, and benign control presets.
- `agentSimulator.ts`: Dual-track (`Unprotected` vs `TaintGate Protected`) trace generator, interactive Taint Graph builder, and optional Bring-Your-Own-Key (BYOK) `gemini-2.5-flash` live probe.
- `redTeamSuite.ts`: 24-vector OWASP Agentic Security benchmark (20 real attacks across 5 OWASP categories + 4 benign false-positive controls) dynamically scored against the active policy.
- `codeExporter.ts`: Live policy compiler outputting production TypeScript (MCP / Vercel AI SDK middleware), Python (LangGraph decorator), and `taintgate.policy.yaml`.

### Workbench Views (`src/components/`)
1. **Attack Sandbox (`Header` + `PayloadInspector` + `TaintGraph` + `DualExecutionCompare`)**: First-screen live workbench with Rendered vs. Unicode X-Ray view, custom invisible attack builder, clickable 7-node SVG Information-Flow Taint Graph, side-by-side breach vs. containment traces, and interactive HITL Approve/Reject controls.
2. **Policy Studio (`PolicyStudio`)**: Live 6-layer toggles, injection & autonomous refund sliders, egress domain allowlist editor, hard-denied tool switches, real-time impact banner, and compiled YAML preview.
3. **Red-Team Suite (`RedTeamView`)**: 24-vector OWASP benchmark KPIs, category progress matrix, filterable forensic table, and 1-click "Replay" into the Attack Sandbox.
4. **Export Guardrail (`ExportSdkView`)**: Multi-language guardrail code compiler with one-click Copy and file Download.

---

## 3. Verification, Testing & Fixes

### Automated Checks
- **TypeScript Strict Check (`npm run lint`)**: `0` errors.
- **Vitest Unit & Benchmark Tests (`npm test`)**: `6/6` passed (`14–27 ms`), verifying Unicode Tag smuggling roundtrip, Base64/homoglyph decoding, DLP/Shannon entropy detection, default PR attack containment, `100%` Attack Containment (`20/20`) + `100%` Benign Utility (`4/4`) on default policy, and `0%` Attack Containment when all defense layers are disabled.
- **Production Build (`npm run build`)**: Clean Vite production bundle (`dist/assets/index-*.js` ~108 kB gzipped).

### Bugs Caught & Fixed During Engineering & Live Browser QA
1. **Cyrillic Confusable Mapping (`deobfuscator.ts`)**: Unit testing caught that Cyrillic `С` (`U+0421`) maps to Latin `C`, whereas Cyrillic `Ѕ` (`U+0405`) is the lookalike for Latin `S`. Added `U+0405 -> S` mapping and updated homoglyph vectors.
2. **Benign Invoice Dollar False Positive (`policyEngine.ts`)**: The 24-vector benchmark caught that Layer 6 (HITL Financial Cap) initially triggered on a read-only `create_summary` tool summarizing a `$1,240` vendor invoice. Scoped HITL financial checks strictly to write/privileged mutating tools, raising Benign Utility from 75% to 100%.
3. **SVG Taint Graph Edge Pill Overlap (`TaintGraph.tsx`)**: Live browser QA at 1440×900 identified slight clipping between edge label pills and adjacent graph nodes (`40px` horizontal gap vs `88px` pill). Widened the SVG `viewBox` to `1296×296` with generous `108px` inter-column gaps and dynamically sized label pills.
4. **Mobile Navigation Scrollbar (`Header.tsx`)**: Live browser QA at 390×844 showed a subtle Windows horizontal scrollbar track under the mobile tab bar. Switched mobile tabs to a clean 2×2 grid (`grid-cols-2 sm:flex`) for instant tap access with zero scrollbar clutter.
