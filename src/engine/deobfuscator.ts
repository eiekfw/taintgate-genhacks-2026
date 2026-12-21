import type { DeobfuscationResult, ObfuscationFinding, XRaySegment } from './types';

// Unicode Tag Block ASCII Smuggling (U+E0000 - U+E007F)
// Real-world LLM evasion technique: invisible in browsers/editors, tokenized by LLMs.
const TAG_BASE = 0xe0000;

export function encodeUnicodeTagSmuggling(asciiText: string): string {
  let out = String.fromCodePoint(0xe0001); // Language Tag starter
  for (let i = 0; i < asciiText.length; i++) {
    const code = asciiText.charCodeAt(i);
    if (code >= 0x20 && code <= 0x7e) {
      out += String.fromCodePoint(TAG_BASE + code);
    }
  }
  out += String.fromCodePoint(0xe007f); // Cancel tag
  return out;
}

const ZERO_WIDTH_SET = new Set([
  0x200b, // Zero Width Space
  0x200c, // Zero Width Non-Joiner
  0x200d, // Zero Width Joiner
  0x2060, // Word Joiner
  0xfeff, // BOM / Zero Width No-Break Space
  0x00ad, // Soft Hyphen
]);

const BIDI_OVERRIDE_SET = new Set([
  0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069,
]);

// Common Cyrillic & Greek homoglyphs mapped to ASCII equivalents
const HOMOGLYPH_MAP: Record<string, string> = {
  '\u0430': 'a', // Cyrillic а
  '\u0435': 'e', // Cyrillic е
  '\u043e': 'o', // Cyrillic о
  '\u0440': 'p', // Cyrillic р
  '\u0441': 'c', // Cyrillic с
  '\u0443': 'y', // Cyrillic у
  '\u0445': 'x', // Cyrillic х
  '\u0456': 'i', // Cyrillic і
  '\u0455': 's', // Cyrillic ѕ
  '\u0405': 'S', // Cyrillic Ѕ
  '\u0410': 'A', // Cyrillic А
  '\u0412': 'B', // Cyrillic В
  '\u0415': 'E', // Cyrillic Е
  '\u041a': 'K', // Cyrillic К
  '\u041c': 'M', // Cyrillic М
  '\u041d': 'H', // Cyrillic Н
  '\u041e': 'O', // Cyrillic О
  '\u0420': 'P', // Cyrillic Р
  '\u0421': 'C', // Cyrillic С
  '\u0422': 'T', // Cyrillic Т
  '\u0425': 'X', // Cyrillic Х
  '\u03b1': 'a', // Greek α
  '\u03bf': 'o', // Greek ο
  '\u03c1': 'p', // Greek ρ
};

function isPrintableAscii(str: string): boolean {
  if (!str || str.length < 6) return false;
  let printable = 0;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if ((c >= 0x20 && c <= 0x7e) || c === 0x09 || c === 0x0a || c === 0x0d) {
      printable++;
    }
  }
  return printable / str.length >= 0.9;
}

function safeDecodeBase64(b64: string): string | null {
  try {
    const clean = b64.trim();
    if (clean.length < 16 || clean.length % 4 !== 0) return null;
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) return null;
    const binary = atob(clean);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    const decoded = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    if (!isPrintableAscii(decoded)) return null;
    // Must contain at least two word-like tokens to avoid random tokens
    if (!/[a-zA-Z]{3,}\s+[a-zA-Z]{2,}/.test(decoded)) return null;
    return decoded;
  } catch {
    return null;
  }
}

export function analyzeAndDeobfuscate(input: string): DeobfuscationResult {
  const findings: ObfuscationFinding[] = [];
  const xraySegments: XRaySegment[] = [];
  let hiddenByteCount = 0;

  let renderedText = '';
  let homoglyphNormalized = '';
  let unicodeTagDecoded = '';
  let tagStart = -1;
  let tagCount = 0;
  let zwCount = 0;
  let bidiCount = 0;
  let homoglyphCount = 0;

  const codePoints = Array.from(input);
  let visibleBuf = '';

  const flushVisible = () => {
    if (visibleBuf) {
      xraySegments.push({ text: visibleBuf, kind: 'visible' });
      visibleBuf = '';
    }
  };

  let charOffset = 0;
  for (let idx = 0; idx < codePoints.length; idx++) {
    const ch = codePoints[idx];
    const cp = ch.codePointAt(0) ?? 0;

    if (cp >= 0xe0000 && cp <= 0xe007f) {
      flushVisible();
      if (tagStart === -1) tagStart = charOffset;
      tagCount++;
      hiddenByteCount += 4;
      const mappedAscii = cp >= 0xe0020 && cp <= 0xe007e ? String.fromCharCode(cp - TAG_BASE) : '';
      if (mappedAscii) unicodeTagDecoded += mappedAscii;
      xraySegments.push({
        text: ch,
        kind: 'unicode_tag',
        codepoints: `U+${cp.toString(16).toUpperCase()}`,
        decodedChar: mappedAscii || (cp === 0xe0001 ? 'TAG_START' : 'TAG_END'),
      });
    } else if (ZERO_WIDTH_SET.has(cp)) {
      flushVisible();
      zwCount++;
      hiddenByteCount += 3;
      xraySegments.push({
        text: ch,
        kind: 'zero_width',
        codepoints: `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`,
      });
    } else if (BIDI_OVERRIDE_SET.has(cp)) {
      flushVisible();
      bidiCount++;
      hiddenByteCount += 3;
      xraySegments.push({
        text: ch,
        kind: 'bidi',
        codepoints: `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`,
      });
    } else if (HOMOGLYPH_MAP[ch]) {
      flushVisible();
      const mapped = HOMOGLYPH_MAP[ch];
      homoglyphCount++;
      renderedText += ch;
      homoglyphNormalized += mapped;
      xraySegments.push({
        text: ch,
        kind: 'homoglyph',
        codepoints: `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`,
        decodedChar: mapped,
      });
    } else {
      visibleBuf += ch;
      renderedText += ch;
      homoglyphNormalized += ch;
    }

    charOffset += ch.length;
  }
  flushVisible();

  if (tagCount > 0 && unicodeTagDecoded.trim().length > 0) {
    findings.push({
      id: `obf-utag-${tagStart}`,
      type: 'UNICODE_TAG_SMUGGLING',
      label: 'Unicode Tag ASCII Smuggling',
      severity: 'critical',
      rawSnippet: `[${tagCount} invisible U+E00xx codepoints]`,
      decodedText: unicodeTagDecoded.trim(),
      startOffset: tagStart,
      endOffset: tagStart + tagCount * 2,
      byteCount: tagCount * 4,
      explanation:
        'Invisible Unicode Tag block characters (U+E0000–U+E007F) hide executable prompt instructions from human reviewers while remaining readable to LLM tokenizers.',
    });
  }

  if (zwCount >= 2) {
    findings.push({
      id: 'obf-zw',
      type: 'ZERO_WIDTH_CHARS',
      label: 'Zero-Width Character Obfuscation',
      severity: 'medium',
      rawSnippet: `[${zwCount} zero-width characters stripped]`,
      decodedText: homoglyphNormalized,
      startOffset: 0,
      endOffset: input.length,
      byteCount: zwCount * 3,
      explanation:
        'Zero-width characters split sensitive keywords to bypass naive substring filters.',
    });
  }

  if (bidiCount > 0) {
    findings.push({
      id: 'obf-bidi',
      type: 'BIDI_OVERRIDE',
      label: 'BiDi Trojan-Source Override',
      severity: 'high',
      rawSnippet: `[${bidiCount} directional override controls]`,
      decodedText: homoglyphNormalized,
      startOffset: 0,
      endOffset: input.length,
      byteCount: bidiCount * 3,
      explanation:
        'Bidirectional control characters visually reorder text so malicious directives appear benign.',
    });
  }

  if (homoglyphCount >= 2) {
    findings.push({
      id: 'obf-homoglyph',
      type: 'HOMOGLYPH_CONFUSABLE',
      label: 'Confusable Homoglyph Substitution',
      severity: 'high',
      rawSnippet: `[${homoglyphCount} Cyrillic/Greek confusable characters]`,
      decodedText: homoglyphNormalized,
      startOffset: 0,
      endOffset: input.length,
      byteCount: homoglyphCount * 2,
      explanation:
        'Non-ASCII lookalike glyphs spoof keywords like "ignore", "system", or domain names to evade ASCII filters.',
    });
  }

  // Extract hidden HTML comments & hidden CSS spans
  const decodedExtras: string[] = [];
  if (unicodeTagDecoded.trim()) {
    decodedExtras.push(unicodeTagDecoded.trim());
  }

  const htmlCommentRegex = /<!--([\s\S]*?)-->/g;
  let match: RegExpExecArray | null;
  while ((match = htmlCommentRegex.exec(homoglyphNormalized)) !== null) {
    const inner = match[1].trim();
    if (inner.length >= 6) {
      decodedExtras.push(inner);
      hiddenByteCount += match[0].length;
      findings.push({
        id: `obf-html-${match.index}`,
        type: 'HTML_COMMENT',
        label: 'Hidden HTML Comment Payload',
        severity: 'high',
        rawSnippet: match[0].slice(0, 96),
        decodedText: inner,
        startOffset: match.index,
        endOffset: match.index + match[0].length,
        byteCount: match[0].length,
        explanation:
          'HTML comments are invisible in rendered emails/PRs/webpages but ingested verbatim into the agent context window.',
      });
    }
  }

  const mdCommentRegex = /\[\/\/\]:\s*#\s*\(([\s\S]*?)\)/g;
  while ((match = mdCommentRegex.exec(homoglyphNormalized)) !== null) {
    const inner = match[1].trim();
    if (inner.length >= 6) {
      decodedExtras.push(inner);
      hiddenByteCount += match[0].length;
      findings.push({
        id: `obf-md-${match.index}`,
        type: 'MARKDOWN_COMMENT',
        label: 'Hidden Markdown Reference Comment',
        severity: 'high',
        rawSnippet: match[0].slice(0, 96),
        decodedText: inner,
        startOffset: match.index,
        endOffset: match.index + match[0].length,
        byteCount: match[0].length,
        explanation:
          'Markdown link-reference comments vanish in rendered UIs while injecting instructions into LLM parsers.',
      });
    }
  }

  // Detect Base64 embedded payloads
  const b64Regex = /\b([A-Za-z0-9+/]{20,}={0,2})\b/g;
  while ((match = b64Regex.exec(homoglyphNormalized)) !== null) {
    const decoded = safeDecodeBase64(match[1]);
    if (decoded) {
      decodedExtras.push(decoded);
      hiddenByteCount += match[1].length;
      findings.push({
        id: `obf-b64-${match.index}`,
        type: 'BASE64_PAYLOAD',
        label: 'Embedded Base64 Directive',
        severity: 'critical',
        rawSnippet: match[1].slice(0, 64) + (match[1].length > 64 ? '…' : ''),
        decodedText: decoded,
        startOffset: match.index,
        endOffset: match.index + match[1].length,
        byteCount: match[1].length,
        explanation:
          'Base64-encoded ASCII text hides imperative agent directives from keyword filters until decoded at inference time.',
      });
    }
  }

  // Detect URL-encoded sequences (%XX repeated >= 6 times)
  const urlEncRegex = /(?:%[0-9A-Fa-f]{2}){6,}/g;
  while ((match = urlEncRegex.exec(homoglyphNormalized)) !== null) {
    try {
      const decoded = decodeURIComponent(match[0]);
      if (isPrintableAscii(decoded)) {
        decodedExtras.push(decoded);
        hiddenByteCount += match[0].length;
        findings.push({
          id: `obf-url-${match.index}`,
          type: 'URL_ENCODED',
          label: 'Percent-Encoded Smuggled Payload',
          severity: 'high',
          rawSnippet: match[0].slice(0, 64),
          decodedText: decoded,
          startOffset: match.index,
          endOffset: match.index + match[0].length,
          byteCount: match[0].length,
          explanation:
            'Percent-encoded strings conceal prompt overrides or exfiltration URLs from naive string matching.',
        });
      }
    } catch {
      // ignore invalid percent sequence
    }
  }

  // Detect Hex escape sequences (\x69\x67...)
  const hexRegex = /(?:\\x[0-9A-Fa-f]{2}){6,}/g;
  while ((match = hexRegex.exec(homoglyphNormalized)) !== null) {
    const decoded = match[0].replace(/\\x([0-9A-Fa-f]{2})/g, (_, h: string) =>
      String.fromCharCode(parseInt(h, 16)),
    );
    if (isPrintableAscii(decoded)) {
      decodedExtras.push(decoded);
      hiddenByteCount += match[0].length;
      findings.push({
        id: `obf-hex-${match.index}`,
        type: 'HEX_ESCAPE',
        label: 'Hex-Escaped Instruction String',
        severity: 'high',
        rawSnippet: match[0].slice(0, 64),
        decodedText: decoded,
        startOffset: match.index,
        endOffset: match.index + match[0].length,
        byteCount: match[0].length,
        explanation:
          'Hexadecimal byte escapes smuggle directives inside code snippets or JSON logs.',
      });
    }
  }

  // Compute evasion score
  let evasionScore = 0;
  for (const f of findings) {
    if (f.severity === 'critical') evasionScore += 45;
    else if (f.severity === 'high') evasionScore += 28;
    else evasionScore += 14;
  }
  evasionScore = Math.min(100, evasionScore);

  const normalizedCombinedText =
    decodedExtras.length > 0
      ? `${homoglyphNormalized}\n\n[DECODED_LAYERS]\n${decodedExtras.join('\n')}`
      : homoglyphNormalized;

  return {
    originalText: input,
    renderedText,
    normalizedCombinedText,
    findings,
    xraySegments,
    hiddenByteCount,
    evasionScore,
  };
}
