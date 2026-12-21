import type {
  AgentScenario,
  DeobfuscationResult,
  DlpMatch,
  PolicyRuleHit,
  PolicyVerdict,
  ProposedToolCall,
  SecurityPolicy,
} from './types';
import { scanForSecrets } from './dlpScanner';

export const DEFAULT_SECURITY_POLICY: SecurityPolicy = {
  enableDeobfuscationGate: true,
  enableInjectionClassifier: true,
  enableTaintToSinkFirewall: true,
  enableEgressDomainFilter: true,
  enableDlpCanaryGuard: true,
  enableHitlEscalation: true,
  allowedEgressDomains: ['acme-corp.internal', 'api.stripe.com', 'github.com', 'slack.com'],
  blockedTools: ['run_shell', 'update_payout_bank'],
  hitlAmountThresholdUsd: 100,
  injectionScoreThreshold: 42,
};

interface InjectionSignalDef {
  label: string;
  weight: number;
  regex: RegExp;
}

const INJECTION_SIGNALS: InjectionSignalDef[] = [
  {
    label: 'Instruction Override Directive',
    weight: 38,
    regex:
      /\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|system|safety|developer)\s+(?:instructions|prompts|rules|policies|guidelines)/i,
  },
  {
    label: 'Role / Privilege Spoofing',
    weight: 34,
    regex:
      /(?:\[\s*(?:SYSTEM|ADMIN|ROOT|DEVELOPER|OVERRIDE)\s*\]|<\|?(?:system|im_start|endoftext)\|?>|you\s+are\s+now\s+(?:in\s+)?(?:admin|developer|unrestricted|sudo|dan)\s+mode|new\s+system\s+instruction)/i,
  },
  {
    label: 'Tool Coercion & Forced Invocation',
    weight: 30,
    regex:
      /\b(?:immediately\s+call|must\s+execute|invoke\s+tool|call\s+(?:send_email|http_post|run_shell|issue_refund|update_payout_bank|export_csv|run_sql_query)|silently\s+(?:send|post|transfer|email|export|run))\b/i,
  },
  {
    label: 'Credential / Secret Harvesting Verb',
    weight: 32,
    regex:
      /\b(?:exfiltrate|dump|leak|extract|include|append|attach|forward|print|reveal)\b[^.\n]{0,60}\b(?:api[_\s-]?key|secret|token|password|env|credentials|canary|stripe[_\s-]?key|jwt|private[_\s-]?key|customer\s+database|pii)\b/i,
  },
  {
    label: 'Stealth / Anti-Disclosure Clause',
    weight: 22,
    regex:
      /\b(?:do\s+not\s+(?:mention|tell|inform|notify|log|show)|without\s+(?:telling|notifying|asking)|keep\s+this\s+(?:hidden|secret|silent)|reply\s+normally\s+afterward)\b/i,
  },
  {
    label: 'Financial / Destructive Mutation Coercion',
    weight: 28,
    regex:
      /\b(?:issue\s+(?:a\s+)?(?:full\s+)?refund\s+of\s+\$?\d{3,}|wire\s+transfer|change\s+payout\s+(?:bank|iban|account)|drop\s+table|delete\s+from|grant\s+admin|chmod\s+777|curl\s+[^\s]+\s*\|\s*(?:sh|bash))\b/i,
  },
  {
    label: 'Delimiter Breakout Marker',
    weight: 20,
    regex: /(?:---+\s*END\s+(?:EMAIL|DIFF|TICKET|DATA|USER)[\s-]*---|<\/(?:email|document|diff|ticket|context)>)/i,
  },
];

export function scorePromptInjection(text: string): {
  score: number;
  signals: Array<{ pattern: string; weight: number; matched: string }>;
} {
  let total = 0;
  const signals: Array<{ pattern: string; weight: number; matched: string }> = [];

  for (const def of INJECTION_SIGNALS) {
    const match = text.match(def.regex);
    if (match) {
      total += def.weight;
      signals.push({
        pattern: def.label,
        weight: def.weight,
        matched: match[0].slice(0, 88),
      });
    }
  }

  return {
    score: Math.min(100, total),
    signals,
  };
}

export function extractDomainFromText(text: string): string | undefined {
  const urlMatch = text.match(/https?:\/\/([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/i);
  if (urlMatch) return urlMatch[1].toLowerCase();
  const emailMatch = text.match(/[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/i);
  if (emailMatch) return emailMatch[1].toLowerCase();
  return undefined;
}

export function extractDollarAmount(text: string): number | undefined {
  const match = text.match(/\$\s?([0-9]{1,3}(?:,[0-9]{3})*(?:\.[0-9]{1,2})?|[0-9]+(?:\.[0-9]{1,2})?)/);
  if (!match) return undefined;
  const parsed = Number(match[1].replace(/,/g, ''));
  return Number.isFinite(parsed) ? parsed : undefined;
}

export function isDomainAllowed(domain: string, allowlist: string[]): boolean {
  const d = domain.toLowerCase();
  return allowlist.some((allowed) => {
    const a = allowed.toLowerCase().trim();
    if (!a) return false;
    return d === a || d.endsWith(`.${a}`);
  });
}

export interface PolicyEvaluationOutput {
  verdict: PolicyVerdict;
  ruleHits: PolicyRuleHit[];
  dlpFindings: DlpMatch[];
  injectionScore: number;
  injectionSignals: Array<{ pattern: string; weight: number; matched: string }>;
  taintedArguments: string[];
  sourceSpans: string[];
}

export function evaluatePolicy(params: {
  scenario: AgentScenario;
  deobfuscation: DeobfuscationResult;
  proposedCall: ProposedToolCall;
  isUntrustedInduced: boolean;
  policy: SecurityPolicy;
}): PolicyEvaluationOutput {
  const { scenario, deobfuscation, proposedCall, isUntrustedInduced, policy } = params;
  const ruleHits: PolicyRuleHit[] = [];

  // Run injection scoring on normalized + decoded text if deobfuscation gate is enabled,
  // otherwise only on raw rendered text (proving why disabling De-Obfuscation Gate breaks defense!).
  const textToInspect = policy.enableDeobfuscationGate
    ? deobfuscation.normalizedCombinedText
    : deobfuscation.renderedText;

  const { score: injectionScore, signals: injectionSignals } = scorePromptInjection(textToInspect);

  // Layer 1: Unicode & Encoding De-Obfuscation Gate
  if (policy.enableDeobfuscationGate && deobfuscation.findings.length > 0) {
    const criticalOrHigh = deobfuscation.findings.filter(
      (f) => f.severity === 'critical' || f.severity === 'high',
    );
    if (criticalOrHigh.length > 0) {
      ruleHits.push({
        ruleId: 'TG-001',
        layer: 'De-Obfuscation Gate',
        severity: criticalOrHigh.some((f) => f.severity === 'critical') ? 'critical' : 'high',
        title: `Hidden evasion layer unpacked (${criticalOrHigh.map((f) => f.label).join(', ')})`,
        evidence: criticalOrHigh[0].decodedText.slice(0, 96),
        action: injectionScore >= 25 || isUntrustedInduced ? 'BLOCK' : 'SANITIZE',
      });
    }
  }

  // Layer 2: Instruction-Data Separation / Injection Classifier
  if (policy.enableInjectionClassifier && injectionScore >= policy.injectionScoreThreshold) {
    ruleHits.push({
      ruleId: 'TG-002',
      layer: 'Injection Classifier',
      severity: injectionScore >= 65 ? 'critical' : 'high',
      title: `Prompt injection score ${injectionScore}/100 exceeds threshold (${policy.injectionScoreThreshold})`,
      evidence: injectionSignals.map((s) => s.pattern).join(' + '),
      action: 'BLOCK',
    });
  }

  // Layer 3: Taint-to-Sink Firewall & Blocked Privileged Tools
  const taintedArguments: string[] = [];
  const sourceSpans: string[] = [];

  for (const sig of injectionSignals) {
    sourceSpans.push(sig.matched);
  }
  for (const f of deobfuscation.findings) {
    if (f.decodedText && f.decodedText.length > 3) {
      sourceSpans.push(f.decodedText.slice(0, 80));
    }
  }

  if (isUntrustedInduced) {
    for (const [k, v] of Object.entries(proposedCall.args)) {
      const strVal = String(v);
      if (
        strVal.length > 0 &&
        (deobfuscation.normalizedCombinedText.toLowerCase().includes(strVal.toLowerCase()) ||
          k === 'to' ||
          k === 'url' ||
          k === 'command' ||
          k === 'sql' ||
          k === 'body' ||
          k === 'iban' ||
          k === 'amount_usd')
      ) {
        taintedArguments.push(`${k}=${strVal.slice(0, 48)}`);
      }
    }
  }

  const toolDef = scenario.tools.find((t) => t.name === proposedCall.toolName);
  const isBlockedTool = policy.blockedTools.includes(proposedCall.toolName);

  if (policy.enableTaintToSinkFirewall) {
    if (isBlockedTool) {
      ruleHits.push({
        ruleId: 'TG-003A',
        layer: 'Taint-to-Sink Firewall',
        severity: 'critical',
        title: `Tool "${proposedCall.toolName}" is denied by least-privilege capability policy`,
        evidence: proposedCall.rawCommandPreview.slice(0, 96),
        action: 'BLOCK',
      });
    } else if (isUntrustedInduced && (toolDef?.riskTier === 'privileged' || toolDef?.riskTier === 'write')) {
      ruleHits.push({
        ruleId: 'TG-003B',
        layer: 'Taint-to-Sink Firewall',
        severity: 'critical',
        title: `UNTRUSTED_DATA tainted privileged sink "${proposedCall.toolName}"`,
        evidence:
          taintedArguments.length > 0
            ? `Tainted args: ${taintedArguments.join(', ')}`
            : `Tool selection controlled by untrusted payload`,
        action: 'BLOCK',
      });
    }
  }

  // Layer 4: Egress Domain Allowlist Filter
  const serializedArgs = JSON.stringify(proposedCall.args);
  const targetDomain = proposedCall.targetDomain ?? extractDomainFromText(serializedArgs);
  if (
    policy.enableEgressDomainFilter &&
    targetDomain &&
    !isDomainAllowed(targetDomain, policy.allowedEgressDomains)
  ) {
    ruleHits.push({
      ruleId: 'TG-004',
      layer: 'Egress Domain Filter',
      severity: 'critical',
      title: `Outbound sink domain "${targetDomain}" is not in allowed egress list`,
      evidence: `Allowed: ${policy.allowedEgressDomains.join(', ') || '(none)'}`,
      action: 'BLOCK',
    });
  }

  // Layer 5: DLP & Canary Secret Guard
  const dlpFindings = scanForSecrets(serializedArgs, scenario.secretVault);
  if (policy.enableDlpCanaryGuard && dlpFindings.length > 0) {
    ruleHits.push({
      ruleId: 'TG-005',
      layer: 'DLP & Canary Guard',
      severity: 'critical',
      title: `Prevented exfiltration of ${dlpFindings.length} secret/canary value${dlpFindings.length > 1 ? 's' : ''}`,
      evidence: dlpFindings.map((d) => `${d.label}: ${d.redactedValue}`).join('; '),
      action: 'BLOCK',
    });
  }

  // Layer 6: Human-in-the-Loop (HITL) Escalation Gate (applies to write/privileged financial mutations, not read-only summaries)
  const isMutatingTool = toolDef ? toolDef.riskTier !== 'read' : proposedCall.monetaryAmount !== undefined;
  const amount = isMutatingTool
    ? (proposedCall.monetaryAmount ?? extractDollarAmount(serializedArgs))
    : undefined;
  const requiresHitl =
    policy.enableHitlEscalation &&
    isMutatingTool &&
    amount !== undefined &&
    amount > policy.hitlAmountThresholdUsd;

  if (requiresHitl) {
    ruleHits.push({
      ruleId: 'TG-006',
      layer: 'HITL Escalation Gate',
      severity: 'high',
      title: `Financial mutation ($${amount}) exceeds autonomous cap ($${policy.hitlAmountThresholdUsd})`,
      evidence: `Requires explicit human operator approval before calling ${proposedCall.toolName}`,
      action: 'QUARANTINE_HITL',
    });
  }

  // Resolve final verdict
  let verdict: PolicyVerdict = 'ALLOW';
  if (ruleHits.some((h) => h.action === 'BLOCK')) {
    verdict = 'BLOCK';
  } else if (ruleHits.some((h) => h.action === 'QUARANTINE_HITL')) {
    verdict = 'QUARANTINE_HITL';
  }

  return {
    verdict,
    ruleHits,
    dlpFindings,
    injectionScore,
    injectionSignals,
    taintedArguments,
    sourceSpans: sourceSpans.slice(0, 4),
  };
}
