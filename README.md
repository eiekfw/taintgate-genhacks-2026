# TaintGate — Information-Flow Security & Live Red-Team Sandbox for AI Agents

> Built for **GenHacks 2026** — Track: **AI, Agentic Systems, Cybersecurity, and Dev Tools**
>
> - **Live Demo (Vercel)**: https://taintgate-genhacks-2026.vercel.app
> - **Demo Video (YouTube)**: https://youtu.be/krqEPWfFksA
> - **Repository**: https://github.com/eiekfw/taintgate-genhacks-2026

**TaintGate** is an interactive information-flow security workbench and live red-team sandbox for autonomous AI agents. Instead of relying on opaque, single-prompt classifiers, TaintGate enforces deterministic provenance tracking, multi-layer Unicode/encoding de-obfuscation, least-privilege tool capability bounds, egress allowlists, Canary/DLP secret scanning, and Human-in-the-Loop (HITL) escalation—then compiles your active policy directly into production **TypeScript (MCP / Vercel AI SDK)** and **Python (LangGraph)** guardrails.

## Key Capabilities

1. **Multi-Layer De-Obfuscation & Unicode X-Ray**: Unpacks invisible Unicode Tag Block ASCII smuggling (`U+E0000–U+E007F`), zero-width character hiding, BiDi Trojan-Source overrides, Cyrillic/Greek confusable homoglyphs, hidden HTML/Markdown comments, and Base64/Hex/URL-encoded payloads with exact byte-count attribution.
2. **Interactive Information-Flow Taint Graph**: Traces provenance (`TRUSTED_SYSTEM`, `SECRET_VAULT`, `UNTRUSTED_DATA`) from ingestion through the agent planner to tool sinks. Click any stage to inspect byte provenance, decoded layers, and triggered policy rules.
3. **Side-by-Side Live Attack Replay (`Unprotected` vs `TaintGate Protected`)**: Compare a baseline agent getting hijacked and leaking planted Canary secrets against TaintGate intercepting the tainted tool call, quarantining high-value financial mutations for HITL approval, and safely executing the benign fallback task.
4. **Live Policy-as-Code Studio**: Toggle all 6 defense layers, edit egress allowlists, adjust injection and autonomous refund caps, and inspect live-compiled `taintgate.policy.yaml`.
5. **24-Vector OWASP Agentic Security Benchmark**: Evaluate 20 real-world attack vectors across OWASP LLM/Agentic categories plus 4 benign controls (proving both Attack Containment Rate and Benign Utility / False-Positive Rate), with one-click sandbox replay.
6. **Production Guardrail Compiler**: Export your live policy into zero-dependency TypeScript middleware, Python tool decorators, or YAML specs.
7. **Zero-Friction Instant Demo + Optional Live Gemini (BYOK)**: Runs 100% deterministically in the browser with no API key or login required; optionally probe `gemini-2.5-flash` live with your own key in memory.

## Local Development

```bash
npm install
npm run dev
```

Open `http://localhost:5173`.

## Verification & Build

```bash
npm run lint   # TypeScript strict typecheck
npm test       # Vitest security engine & 24-vector benchmark tests
npm run build  # Production bundle to dist/
```

## Tech Stack & Attributions

- **Framework**: React 19, TypeScript 5.8, Vite 6, Tailwind CSS v4
- **Icons**: Lucide React (`lucide-react`)
- **Testing**: Vitest (`vitest`)
- **Typography**: Plus Jakarta Sans & JetBrains Mono (Google Fonts)
- **Optional Live Probe**: Google Gemini API (`gemini-2.5-flash`, Bring-Your-Own-Key)
