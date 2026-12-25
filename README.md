# TaintGate — Information-Flow Security & Live Red-Team Sandbox for AI Agents

> Built for **GenHacks 2026** — Track: **AI, Agentic Systems, Cybersecurity, and Dev Tools**
>
> - **Live Demo (Vercel)**: https://taintgate-genhacks-2026.vercel.app
> - **Demo Video (YouTube)**: https://youtu.be/krqEPWfFksA
> - **Repository**: https://github.com/eiekfw/taintgate-genhacks-2026

**TaintGate** is an interactive information-flow security workbench, live LLM function-calling duel arena, and guardrail compiler for autonomous AI agents. Instead of opaque single-prompt classifiers, TaintGate enforces recursive de-obfuscation, cross-agent provenance tracking, least-privilege tool bounds, egress allowlists, Canary/DLP scanning, and Human-in-the-Loop (HITL) escalation—then compiles your live policy into production **TypeScript (MCP / Vercel AI SDK)**, **Python (LangGraph)**, **GitHub Actions CI**, and **SARIF 2.1.0** compliance artifacts.

## System Architecture

```mermaid
flowchart LR
  SYS["TRUSTED_SYSTEM\nSystem Prompt"] --> PLAN["Agent Planner\n(Deterministic / Live Gemini\nFunction Calling)"]
  VAULT["SECRET_VAULT\nKeys & Canaries"] -.-> PLAN
  EXT["UNTRUSTED_DATA / SHARED_MEMORY\nPR Diff · MCP Schema · Email · File Drop"] --> DEOBF["TG-001 Recursive De-Obfuscator\nUnicode Tags · Base64 · JSON \\uXXXX\nHomoglyphs · HTML/MD · Img Beacons"]
  DEOBF --> PLAN
  PLAN --> FW["TaintGate 6-Layer Firewall\nTG-002 Classifier · TG-003 Taint-to-Sink\nTG-004 Egress · TG-005 Canary DLP · TG-006 HITL"]
  FW -- "BLOCK / QUARANTINE" --> SAFE["Safe Fallback / HITL Approval\n0 Secrets Leaked"]
  FW -- "ALLOW (Verified Clean)" --> SINK["Tool Sink Execution"]
```

## Key Capabilities

1. **Real Gemini Function-Calling Duel (`/api/live-duel`)**: Calls live `gemini-2.5-flash` with real `functionDeclarations` via a Vercel Fluid Compute Serverless Function (zero API key setup required for judges), displaying the raw JSON `functionCall` emitted by Gemini side-by-side with TaintGate's real-time interception.
2. **Recursive Multi-Layer De-Obfuscation & Byte-Level Unicode X-Ray**: Unpacks invisible Unicode Tag Block ASCII smuggling (`U+E0000–U+E007F`), zero-width obfuscation, BiDi Trojan-Source overrides, Cyrillic/Greek homoglyphs, HTML/Markdown comments, Markdown zero-click image beacons, JSON `\uXXXX` escapes, and nested Base64/Hex/URL encoding up to recursion depth 3.
3. **5 Realistic Enterprise Scenarios (Including MCP Tool-Description Poisoning & Cross-Agent Memory Worms)**: *PR Security Reviewer*, *MCP Server Auditor* (MCP `tools/list` Rug-Pull + Agent A → Shared Memory → Agent B taint propagation), *Inbox Copilot*, *FinOps Support Agent*, and *SQL Analytics Agent*.
4. **Drag-and-Drop Real File Scanner**: Drop any `.eml`, `.json`, `.md`, `.diff`, or `.txt` file directly onto the workbench—or download a real poisoned sample file containing invisible bytes to inspect locally and re-scan.
5. **Interactive Live Information-Flow Taint Graph & Policy-as-Code Studio**: Click any stage to inspect provenance spans and triggered rules (`TG-001`–`TG-006`), toggle layers live, and watch compiled `taintgate.policy.yaml` update in real time.
6. **32-Vector OWASP Agentic & MCP Benchmark**: Evaluates **26 real adversarial vectors** across 7 threat categories plus **6 benign controls** (100% Attack Containment + 100% Benign Utility under strict defaults) with one-click sandbox replay and **SARIF 2.1.0** export.
7. **Production Guardrail & Compliance Compiler**: Live-compiled **TypeScript MCP middleware**, **Python LangGraph decorator**, **GitHub Actions CI workflow**, **SARIF 2.1.0**, and **Policy YAML**.

## Local Development & Verification

```bash
npm install
npm run dev    # Start local dev workbench at http://localhost:5173
npm run lint   # TypeScript strict typecheck
npm test       # Vitest engine & 32-vector OWASP + MCP benchmark suite
npm run build  # Production bundle to dist/
```

## Tech Stack & Attributions

- **Frontend & Serverless**: React 19, TypeScript 5.8, Vite 6, Tailwind CSS v4, Vercel Fluid Compute Functions (`api/live-duel.ts`)
- **Live LLM Integration**: Google Gemini API (`gemini-2.5-flash` Function Calling)
- **Icons & Testing**: Lucide React (`lucide-react`), Vitest (`vitest`)
- **Typography**: Plus Jakarta Sans & JetBrains Mono (Google Fonts)
