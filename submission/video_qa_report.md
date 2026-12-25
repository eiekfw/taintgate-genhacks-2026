# TaintGate v1.1 — Demo Video QA & Submission Verification Report

## 1. Recording Provenance (100% Live Production Browser Capture)
- **Capture Method**: Live Google Chrome (`chrome.exe`) via Playwright (`playwright-core`) interacting directly with the live production Vercel deployment at `https://taintgate-genhacks-2026.vercel.app`.
- **Real Live Capabilities Captured on Camera**:
  1. Invisible Unicode Tag ASCII smuggling decoded live via Byte-Level Unicode X-Ray (`556 B`)
  2. Interactive Live Information-Flow Taint Graph & Side-by-Side `CRITICAL BREACH` vs `BLOCKED & RECOVERED`
  3. **Live Serverless Gemini 3.8 Flash Function-Calling Duel** (`/api/live-duel` on Vercel Fluid Compute, zero setup)
  4. **MCP Server Auditor** (Depth-2 Recursive Base64-in-HTML Rug-Pull unpacking + **Cross-Agent Shared Memory Hop** `Agent A → Agent B`)
  5. FinOps **Human-in-the-Loop (HITL) Quarantine** live operator approval + Policy Studio dynamic rule toggles
  6. **32-Vector OWASP & MCP Benchmark** (`100%`: 26/26 attacks stopped, 6/6 benign allowed) + **TypeScript / GitHub Actions CI / SARIF 2.1.0** export
- **Voiceover Synthesis**: Microsoft Edge Neural Male Voice (`en-US-AndrewNeural`), loudness-normalized to `-16 LUFS` / `-1.5 dBTP`, 48 kHz stereo.
- **Subtitles**: Frame-accurate `submission/subtitles.srt` converted to explicit 1920×1080 ASS (`Segoe UI 46px` Bold white on dark slate pill box, `MarginV=36`) burned directly into `submission/demo.mp4` via FFmpeg `libass`.
- **Zero Blank Opening**: Trimmed the exact initial `5.45s` `about:blank` page-load window and visually verified frame `00:00:00.1` opens directly on the fully loaded TaintGate UI.
- **Public YouTube Link**: `https://youtu.be/tUwS97rF230`

---

## 2. FFprobe Technical Specification Verification (`submission/demo.mp4`)

| Specification | Target Requirement | Verified `ffprobe` Measurement | Status |
| :--- | :--- | :--- | :-: |
| **Container** | MP4 (`faststart`) | `mov,mp4,m4a,3gp,3g2,mj2` (`isom`, `18.70 MB`) | PASS |
| **Duration** | GenHacks `< 180s` | `122.070s` (`02:02`, video `122.033s` / audio `122.070s`) | PASS |
| **Resolution** | `1920 × 1080` | `1920 × 1080` (`coded_width=1920`, `coded_height=1080`) | PASS |
| **Aspect Ratio** | `16:9` (`SAR 1:1`) | `SAR 1:1`, `DAR 16:9` | PASS |
| **Frame Rate** | `30 FPS` | `30/1` (`30.000 FPS`, `3,662` progressive frames) | PASS |
| **Video Codec** | `H.264` (`yuv420p`) | `h264` (`avc1`, Profile `High @ L4.1`, `yuv420p`, `1,033 kbps`) | PASS |
| **Audio Codec** | `AAC 48 kHz` | `aac` (`LC`, `48000 Hz`, stereo `2 ch`, `179.2 kbps`) | PASS |
| **A/V Sync Delta** | `< 0.1s` | `0.003s` (`start_time=0.000000` on both streams) | PASS |

---

## 3. Final Visual & Gallery Asset Checklist (`submission/`)
- [x] `submission/demo.mp4` — 1920×1080, 30 FPS, H.264/AAC 48 kHz (`en-US-AndrewNeural`), `02:02`, live Vercel capture
- [x] `submission/cover.png` — Independently designed 1920×1080 v1.1 cover (`6 Layers`, `32 Vectors`, `Live LLM`)
- [x] `submission/architecture.png` — Independently designed 1920×1080 5-stage system architecture schematic
- [x] `submission/gallery/` — 4 clean 1920×1080 live production UI screenshots (`gallery-01-unicode-xray.png`, `gallery-02-live-gemini-duel.png`, `gallery-03-mcp-memory-taint.png`, `gallery-04-redteam-32-suite.png`)
- [x] `submission/subtitles.srt` — Synchronized v1.1 English SRT subtitle file
- [x] `submission/voiceover_script.md` — Complete timed v1.1 voiceover script
- [x] `submission/video_qa_report.md` — FFprobe technical verification & visual QA report
