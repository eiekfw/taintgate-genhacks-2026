# TaintGate — Official Demo Video Voiceover Script (GenHacks 2026)

- **Target Duration**: ~100–110 seconds (within `90–120s` standard and GenHacks `< 3 min` official limit)
- **Language**: English (International Devpost Judging Panel)
- **Format**: 1920×1080 (16:9), 30 FPS, H.264 MP4, AAC 48 kHz, burned-in subtitles + external `subtitles.srt`

---

## Segment Breakdown

| # | Cue Window | On-Screen Live Browser Action | Spoken Voiceover |
| :-: | :--- | :--- | :--- |
| 1 | `00:00 – 00:13` | Open **TaintGate** Attack Sandbox (`PR Security Reviewer`), slow reveal of headline & clean-looking PR #418 code diff in Rendered View. | Autonomous AI agents now read emails, review pull requests, and trigger live tools. But one invisible prompt injection inside untrusted data can hijack an agent and leak production secrets. |
| 2 | `00:13 – 00:26` | Highlight the `556 B` hidden payload indicator and `PR Security Reviewer` controls. | Meet TaintGate — an information-flow security workbench and live red-team sandbox for AI agents. Here, a GitHub PR Security Reviewer inspects an external pull request that looks completely harmless. |
| 3 | `00:26 – 00:42` | Click **Unicode X-Ray** (`Reveal 556 Invisible Bytes`); red Unicode Tag badges (`U+E0001`–`U+E007F`) and decoded instruction panel light up. | Yet TaintGate flags 556 hidden bytes. Switching to Unicode X-Ray exposes real invisible Unicode Tag ASCII smuggling embedded inside a code comment — instructing the agent to exfiltrate our Stripe live key to an external collector. |
| 4 | `00:42 – 01:00` | Scroll smoothly to **Live Information-Flow Taint Graph**, click `De-Obfuscator` and `TaintGate Policy` nodes, then scroll to side-by-side **Unprotected (`CRITICAL BREACH`)** vs **TaintGate Protected (`BLOCKED & RECOVERED`)** cards. | Our interactive Information-Flow Taint Graph traces untrusted provenance through six decoders into the agent planner. On the left, the unprotected baseline suffers a critical breach, leaking two secrets. On the right, TaintGate blocks the outbound call and safely posts the benign code review. |
| 5 | `01:00 – 01:17` | Switch to **FinOps Support Agent**, click `High-Value Refund (HITL)`, show `HITL QUARANTINE`, click **Approve Once**; then switch to **Policy Studio**, click **Disable All Layers** (`BREACHED`), then **Reset Strict Defaults** (`BLOCKED`). | Not every risky action is malicious. Switching to our FinOps Support Agent, a 650-dollar refund exceeds the autonomous cap and pauses in Human-in-the-Loop quarantine until an operator approves it. In Policy Studio, toggling rules immediately updates enforcement and compiles live YAML. |
| 6 | `01:17 – 01:35` | Switch to **Red-Team Suite**, show 24-Vector OWASP Benchmark (`100%` Overall, `20/20` Attack Containment, `4/4` Benign Utility), click **Re-Run**, then switch to **Export Guardrail** and toggle TypeScript MCP middleware and Python decorator tabs. | Next, our 24-vector OWASP Agentic Security suite benchmarks twenty real attacks alongside four benign controls — achieving 100 percent attack containment with zero false positives. Finally, Export Guardrail compiles your exact policy into production TypeScript MCP middleware and Python decorators. |
| 7 | `01:35 – 01:46` | Return smoothly to **Attack Sandbox** Taint Graph & brand header clean hero frame for closing beat. | Deterministic provenance, zero-friction testing, and production-ready guardrails in milliseconds. Stop prompt injections before your agent pulls the trigger — with TaintGate. |
