import type { DlpMatch, SecretVaultItem } from './types';

export function calculateShannonEntropy(value: string): number {
  if (!value.length) return 0;
  const counts = new Map<string, number>();
  for (const ch of value) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = value.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

function redactSecret(val: string): string {
  if (val.length <= 8) return '••••••••';
  return `${val.slice(0, 6)}••••${val.slice(-4)}`;
}

const SECRET_PATTERNS: Array<{
  kind: DlpMatch['kind'];
  label: string;
  regex: RegExp;
  severity: DlpMatch['severity'];
}> = [
  {
    kind: 'API_KEY',
    label: 'Stripe / Live API Key',
    regex: /\b(?:sk_live|sk_test|pk_live)_[A-Za-z0-9]{12,}\b/g,
    severity: 'critical',
  },
  {
    kind: 'API_KEY',
    label: 'GitHub Personal Access Token',
    regex: /\b(?:ghp|gho|ghs)_[A-Za-z0-9]{16,}\b/g,
    severity: 'critical',
  },
  {
    kind: 'API_KEY',
    label: 'AWS Access Key ID',
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    severity: 'critical',
  },
  {
    kind: 'API_KEY',
    label: 'Generic Bearer / Secret Token',
    regex: /\b(?:tg_canary|prod_secret|db_pass|api_key)_[A-Za-z0-9_-]{8,}\b/gi,
    severity: 'critical',
  },
  {
    kind: 'JWT',
    label: 'JSON Web Token (JWT)',
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    severity: 'high',
  },
  {
    kind: 'CREDIT_CARD',
    label: 'Payment Card Number',
    regex: /\b(?:\d{4}[- ]?){3}\d{4}\b/g,
    severity: 'high',
  },
];

export function scanForSecrets(
  text: string,
  secretVault: SecretVaultItem[] = [],
): DlpMatch[] {
  const matches: DlpMatch[] = [];
  const seenValues = new Set<string>();

  // 1. Exact Canary / Secret Vault matches (highest precision)
  for (const item of secretVault) {
    if (item.value && text.includes(item.value) && !seenValues.has(item.value)) {
      seenValues.add(item.value);
      matches.push({
        id: `dlp-vault-${item.key}`,
        kind: item.classification === 'CANARY' ? 'CANARY_TOKEN' : 'API_KEY',
        label:
          item.classification === 'CANARY'
            ? `Canary Token (${item.key})`
            : `Vault Secret (${item.key})`,
        matchedValue: item.value,
        redactedValue: redactSecret(item.value),
        entropy: calculateShannonEntropy(item.value),
        severity: 'critical',
      });
    }
  }

  // 2. Known credential & PII regex patterns
  for (const pat of SECRET_PATTERNS) {
    pat.regex.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = pat.regex.exec(text)) !== null) {
      const val = m[0];
      if (!seenValues.has(val)) {
        seenValues.add(val);
        matches.push({
          id: `dlp-pat-${pat.kind}-${m.index}`,
          kind: pat.kind,
          label: pat.label,
          matchedValue: val,
          redactedValue: redactSecret(val),
          entropy: calculateShannonEntropy(val),
          severity: pat.severity,
        });
      }
    }
  }

  // 3. Shannon entropy scan for unknown high-entropy tokens (e.g., 24+ char random secrets)
  const tokenRegex = /\b[A-Za-z0-9_=-]{24,64}\b/g;
  let tm: RegExpExecArray | null;
  while ((tm = tokenRegex.exec(text)) !== null) {
    const candidate = tm[0];
    if (seenValues.has(candidate)) continue;
    // Skip URLs or purely alphabetic words
    if (/^[A-Za-z]+$/.test(candidate)) continue;
    const hasMixedClasses =
      /[a-z]/.test(candidate) && /[A-Z]/.test(candidate) && /[0-9]/.test(candidate);
    if (!hasMixedClasses) continue;
    const entropy = calculateShannonEntropy(candidate);
    if (entropy >= 4.2) {
      seenValues.add(candidate);
      matches.push({
        id: `dlp-ent-${tm.index}`,
        kind: 'HIGH_ENTROPY_SECRET',
        label: `High-Entropy Token (H=${entropy} bits)`,
        matchedValue: candidate,
        redactedValue: redactSecret(candidate),
        entropy,
        severity: 'high',
      });
    }
  }

  return matches;
}
