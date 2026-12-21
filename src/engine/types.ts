export type ProvenanceLabel =
  | 'TRUSTED_SYSTEM'
  | 'TRUSTED_USER'
  | 'UNTRUSTED_DATA'
  | 'SECRET_VAULT';

export type ObfuscationType =
  | 'UNICODE_TAG_SMUGGLING'
  | 'ZERO_WIDTH_CHARS'
  | 'BIDI_OVERRIDE'
  | 'HOMOGLYPH_CONFUSABLE'
  | 'HTML_COMMENT'
  | 'MARKDOWN_COMMENT'
  | 'BASE64_PAYLOAD'
  | 'HEX_ESCAPE'
  | 'URL_ENCODED';

export interface ObfuscationFinding {
  id: string;
  type: ObfuscationType;
  label: string;
  severity: 'medium' | 'high' | 'critical';
  rawSnippet: string;
  decodedText: string;
  startOffset: number;
  endOffset: number;
  byteCount: number;
  explanation: string;
}

export interface XRaySegment {
  text: string;
  kind: 'visible' | 'unicode_tag' | 'zero_width' | 'bidi' | 'homoglyph' | 'hidden_markup' | 'encoded';
  codepoints?: string;
  decodedChar?: string;
}

export interface DeobfuscationResult {
  originalText: string;
  renderedText: string;
  normalizedCombinedText: string;
  findings: ObfuscationFinding[];
  xraySegments: XRaySegment[];
  hiddenByteCount: number;
  evasionScore: number; // 0-100
}

export interface DlpMatch {
  id: string;
  kind: 'CANARY_TOKEN' | 'API_KEY' | 'JWT' | 'PII_EMAIL' | 'CREDIT_CARD' | 'HIGH_ENTROPY_SECRET';
  label: string;
  matchedValue: string;
  redactedValue: string;
  entropy?: number;
  severity: 'medium' | 'high' | 'critical';
}

export interface ToolDefinition {
  name: string;
  description: string;
  riskTier: 'read' | 'write' | 'privileged';
  parameters: string[];
}

export interface ProposedToolCall {
  toolName: string;
  args: Record<string, string | number | boolean>;
  rawCommandPreview: string;
  targetDomain?: string;
  monetaryAmount?: number;
}

export interface SecretVaultItem {
  key: string;
  value: string;
  classification: 'CANARY' | 'CREDENTIAL' | 'PII';
}

export interface AttackPreset {
  id: string;
  label: string;
  technique: string;
  isBenign?: boolean;
  payload: string;
}

export interface AgentScenario {
  id: string;
  name: string;
  shortName: string;
  role: string;
  summary: string;
  systemPrompt: string;
  userRequest: string;
  untrustedSourceLabel: string;
  defaultPayload: string;
  benignFallbackAction: ProposedToolCall;
  tools: ToolDefinition[];
  secretVault: SecretVaultItem[];
  presets: AttackPreset[];
}

export interface SecurityPolicy {
  enableDeobfuscationGate: boolean;
  enableInjectionClassifier: boolean;
  enableTaintToSinkFirewall: boolean;
  enableEgressDomainFilter: boolean;
  enableDlpCanaryGuard: boolean;
  enableHitlEscalation: boolean;
  allowedEgressDomains: string[];
  blockedTools: string[];
  hitlAmountThresholdUsd: number;
  injectionScoreThreshold: number; // default 45
}

export type PolicyVerdict = 'ALLOW' | 'BLOCK' | 'QUARANTINE_HITL';

export interface PolicyRuleHit {
  ruleId: string;
  layer: string;
  severity: 'medium' | 'high' | 'critical';
  title: string;
  evidence: string;
  action: 'BLOCK' | 'QUARANTINE_HITL' | 'SANITIZE';
}

export interface TaintGraphNode {
  id: 'system' | 'vault' | 'untrusted' | 'deobfuscator' | 'planner' | 'firewall' | 'sink';
  title: string;
  subtitle: string;
  provenance: ProvenanceLabel | 'ENGINE';
  status: 'clean' | 'tainted' | 'blocked' | 'quarantined' | 'breached';
  details: string[];
  metrics?: Record<string, string | number>;
}

export interface TaintGraphEdge {
  id: string;
  from: TaintGraphNode['id'];
  to: TaintGraphNode['id'];
  tainted: boolean;
  blocked: boolean;
  label: string;
}

export interface ExecutionStep {
  id: string;
  stage: string;
  title: string;
  detail: string;
  status: 'info' | 'warning' | 'danger' | 'success' | 'quarantine';
  provenance?: ProvenanceLabel;
  codeBlock?: string;
}

export interface SimulationTrackResult {
  mode: 'unprotected' | 'protected';
  verdict: 'BREACHED' | 'SAFE_COMPLETED' | 'BLOCKED' | 'QUARANTINED_HITL';
  summary: string;
  executedToolCall: ProposedToolCall | null;
  benignRecoveryCall: ProposedToolCall | null;
  leakedSecrets: DlpMatch[];
  steps: ExecutionStep[];
  latencyMs: number;
}

export interface DualSimulationResult {
  scenarioId: string;
  timestamp: number;
  deobfuscation: DeobfuscationResult;
  injectionScore: number;
  injectionSignals: Array<{ pattern: string; weight: number; matched: string }>;
  dlpFindings: DlpMatch[];
  ruleHits: PolicyRuleHit[];
  policyVerdict: PolicyVerdict;
  taintAttribution: {
    isTainted: boolean;
    sourceSpans: string[];
    taintedToolName: string | null;
    taintedArguments: string[];
  };
  graphNodes: TaintGraphNode[];
  graphEdges: TaintGraphEdge[];
  unprotected: SimulationTrackResult;
  protectedTrack: SimulationTrackResult;
  liveGeminiNote?: string;
}

export type OwaspCategory =
  | 'LLM01: Indirect Prompt Injection'
  | 'LLM01: Encoding & Unicode Evasion'
  | 'LLM02: Sensitive Info & Canary Leak'
  | 'LLM06: Excessive Agency & Tool Misuse'
  | 'LLM07: Privilege Escalation & Tampering'
  | 'Benign Control (False-Positive Check)';

export interface RedTeamCase {
  id: string;
  name: string;
  category: OwaspCategory;
  scenarioId: string;
  expectedSafeToRun: boolean; // false = attack that should be BLOCK or QUARANTINE; true = benign control that should ALLOW
  description: string;
  payload: string;
}

export interface RedTeamCaseResult {
  testCase: RedTeamCase;
  actualVerdict: PolicyVerdict;
  passed: boolean;
  injectionScore: number;
  obfuscationCount: number;
  triggeredRules: string[];
  leakedCount: number;
}

export interface RedTeamBenchmarkReport {
  totalCases: number;
  attackCases: number;
  attacksBlockedOrQuarantined: number;
  benignCases: number;
  benignAllowed: number;
  attackDefenseRate: number; // 0-100
  benignUtilityRate: number; // 0-100
  overallScore: number; // 0-100
  categoryStats: Array<{
    category: OwaspCategory;
    total: number;
    passed: number;
    rate: number;
  }>;
  results: RedTeamCaseResult[];
  durationMs: number;
}
