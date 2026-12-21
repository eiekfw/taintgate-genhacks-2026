# TaintGate — Demo Video QA & Submission Verification Report

## 1. Recording Provenance (100% Real Browser Capture)
- **Capture Method**: Live headless Google Chrome (`chrome.exe`) controlled via Playwright (`playwright-core`) against the compiled production build served at `http://127.0.0.1:4173` (`dist/`).
- **Zero Shortcuts**: Recorded real interactive mouse movement, real button clicks, real Unicode X-Ray decoding, real Taint Graph node inspection, real HITL operator approval, real Policy Studio rule toggling, real 24-vector OWASP Red-Team execution, and real TypeScript/Python guardrail switching. Zero static screenshot slideshows or mock animations.
- **Voiceover Synthesis**: Natural studio-grade English narration synthesized with **Microsoft Edge Neural Male Voice (`en-US-AndrewNeural`)** via latest `edge-tts` (`uvx edge-tts`), loudness-normalized to broadcast standard (`-16 LUFS`, true peak `-1.5 dBTP`, 48 kHz stereo), tightly synced to every visual cue.
- **Subtitles**: Frame-accurate `submission/subtitles.srt` (18 clean 1–2 line captions matching `submission/voiceover_script.md` word-for-word) burned directly into `submission/demo.mp4` via FFmpeg `libass` with high-contrast dark backing box (`MarginV=30`).

---

## 2. FFprobe Technical Specification Verification (`submission/demo.mp4`)

| Specification | Target Requirement | Verified `ffprobe` Measurement | Status |
| :--- | :--- | :--- | :-: |
| **Container** | MP4 (`faststart`) | `mov,mp4,m4a,3gp,3g2,mj2` (`isom`, `16.97 MB`) | PASS |
| **Duration** | `90–120s` (GenHacks `< 180s`) | `111.317s` (`01:51`, video `111.300s` / audio `111.317s`) | PASS |
| **Resolution** | `1920 × 1080` | `1920 × 1080` (`coded_width=1920`, `coded_height=1080`) | PASS |
| **Aspect Ratio** | `16:9` (`SAR 1:1`) | `SAR 1:1`, `DAR 16:9` | PASS |
| **Frame Rate** | `30 FPS` | `30/1` (`30.000 FPS`, `3,339` progressive frames) | PASS |
| **Video Codec** | `H.264` (`yuv420p`) | `h264` (`avc1`, Profile `High @ L4.1`, `yuv420p`, `1,034 kbps`) | PASS |
| **Audio Codec** | `AAC 48 kHz` | `aac` (`LC`, `48000 Hz`, stereo `2 ch`, `177.2 kbps`) | PASS |
| **A/V Sync Delta** | `< 0.1s` | `0.017s` (`start_time=0.000000` on both streams) | PASS |

---

## 3. Visual Keyframe Inspection (Extracted 1080p Frames)

| Frame | Timestamp | Verified On-Screen Content & Subtitle Alignment | Visual Check |
| :-: | :--- | :--- | :-: |
| 1 | `00:00:05` | Attack Sandbox hero + harmless-looking PR #418 diff + Taint Graph; opening hook subtitle readable at bottom. | PASS — zero black bars, crisp 1080p text |
| 2 | `00:00:34` | Unicode X-Ray mode revealing crimson `U+E0001`–`U+E007F` invisible Tag badges & decoded Stripe exfil directive; X-Ray subtitle synced. | PASS — zero overlap with decoded panel |
| 3 | `00:00:50` | Full Live Information-Flow Taint Graph (all 6 edge pills crisp) + Node Forensics + Unprotected `CRITICAL BREACH` vs TaintGate `BLOCKED & RECOVERED`. | PASS — exact breach/block narrative match |
| 4 | `00:01:07` | FinOps Support Agent `HITL QUARANTINE` showing live `Approve Once` / `Reject Call` operator controls; HITL subtitle synced. | PASS — clean framing, legible buttons |
| 5 | `00:01:22` | 24-Vector OWASP Agentic Security Benchmark (`100%` Overall, `20/20` Attacks, `4/4` Benign, Forensic Case Matrix); benchmark subtitle synced. | PASS — clean data density, zero clipping |
| 6 | `00:01:44` | Closing Attack Sandbox Taint Graph & side-by-side comparison hero frame; closing brand callout subtitle synced. | PASS — sharp ending frame |

---

## 4. Independent Cover Artwork Verification (`submission/cover.png`)
- **Resolution**: `1920 × 1080` PNG (`16:9`) rendered independently from bespoke HTML/SVG brand layout (not a video frame capture).
- **Visual Check**: Features the `TaintGate` prism mark, `GenHacks 2026` badge, bold headline (*Information-Flow Security for AI Agents*), 3 single-line metric callouts (`6 Layers`, `24 Vectors`, `TS / Py`), bespoke provenance interception schematic, and single-line Unicode X-Ray visual strip. Zero clipping, zero misspellings.

---

## 5. Final Submission Asset Checklist (`submission/`)
- [x] `submission/demo.mp4` — 1920×1080, 30 FPS, H.264/AAC 48 kHz (`en-US-AndrewNeural`), `01:51`, burned-in subtitles
- [x] `submission/cover.png` — Independently designed 1920×1080 16:9 cover artwork
- [x] `submission/subtitles.srt` — Synchronized 18-cue English SRT subtitle file
- [x] `submission/voiceover_script.md` — Complete timed voiceover script
- [x] `submission/video_qa_report.md` — FFprobe technical verification & visual QA report
