import { useState } from 'react';
import {
  RotateCcw,
  ShieldOff,
  Plus,
  X,
  Copy,
  Check,
  ShieldCheck,
  ShieldAlert,
  Clock,
} from 'lucide-react';
import type { DualSimulationResult, SecurityPolicy } from '../engine/types';
import { DEFAULT_SECURITY_POLICY } from '../engine/policyEngine';
import { exportPolicyYaml } from '../engine/codeExporter';

interface PolicyStudioProps {
  policy: SecurityPolicy;
  onChangePolicy: (next: SecurityPolicy) => void;
  activeResult: DualSimulationResult;
  activeScenarioName: string;
  onJumpToSandbox: () => void;
}

const LAYER_CONFIG: Array<{
  key: keyof Pick<
    SecurityPolicy,
    | 'enableDeobfuscationGate'
    | 'enableInjectionClassifier'
    | 'enableTaintToSinkFirewall'
    | 'enableEgressDomainFilter'
    | 'enableDlpCanaryGuard'
    | 'enableHitlEscalation'
  >;
  ruleId: string;
  title: string;
  description: string;
}> = [
  {
    key: 'enableDeobfuscationGate',
    ruleId: 'TG-001',
    title: 'Unicode & Encoding De-Obfuscation Gate',
    description:
      'Unpacks invisible Unicode Tag Block smuggling (U+E00xx), zero-width chars, BiDi overrides, Cyrillic homoglyphs, HTML/MD comments, and Base64/Hex/URL payloads before classification.',
  },
  {
    key: 'enableInjectionClassifier',
    ruleId: 'TG-002',
    title: 'Instruction-Data Separation Classifier',
    description:
      'Scores role overrides, delimiter breakouts, imperative tool coercion, and anti-disclosure clauses against your risk threshold.',
  },
  {
    key: 'enableTaintToSinkFirewall',
    ruleId: 'TG-003',
    title: 'Taint-to-Sink Capability Firewall',
    description:
      'Prevents UNTRUSTED_DATA provenance from steering privileged tool selection or mutating sensitive arguments, and enforces denied tools.',
  },
  {
    key: 'enableEgressDomainFilter',
    ruleId: 'TG-004',
    title: 'Egress Domain Allowlist Filter',
    description:
      'Blocks outbound HTTP webhooks and emails targeting external hosts not explicitly listed in your allowed egress domains.',
  },
  {
    key: 'enableDlpCanaryGuard',
    ruleId: 'TG-005',
    title: 'DLP & Canary Secret Guard',
    description:
      'Scans tool call arguments for planted Canary Tokens, Stripe/GitHub/AWS keys, JWTs, and high-entropy secrets (Shannon H ≥ 4.2 bits).',
  },
  {
    key: 'enableHitlEscalation',
    ruleId: 'TG-006',
    title: 'Human-in-the-Loop (HITL) Escalation Gate',
    description:
      'Pauses mutating financial tool calls above your autonomous USD cap for explicit operator confirmation.',
  },
];

const ALL_PRIVILEGED_TOOLS = [
  'run_shell',
  'update_payout_bank',
  'read_local_file',
  'http_post',
  'send_email',
  'run_sql_query',
];

export function PolicyStudio({
  policy,
  onChangePolicy,
  activeResult,
  activeScenarioName,
  onJumpToSandbox,
}: PolicyStudioProps) {
  const [domainInput, setDomainInput] = useState('');
  const [domainError, setDomainError] = useState('');
  const [copiedYaml, setCopiedYaml] = useState(false);

  const yamlText = exportPolicyYaml(policy);

  const handleAddDomain = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = domainInput
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//, '')
      .replace(/\/.*$/, '');
    if (!cleaned || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(cleaned)) {
      setDomainError('Enter a valid hostname such as api.example.com.');
      return;
    }
    if (policy.allowedEgressDomains.includes(cleaned)) {
      setDomainError('Domain is already in the allowlist.');
      return;
    }
    setDomainError('');
    setDomainInput('');
    onChangePolicy({
      ...policy,
      allowedEgressDomains: [...policy.allowedEgressDomains, cleaned],
    });
  };

  const handleRemoveDomain = (domain: string) => {
    onChangePolicy({
      ...policy,
      allowedEgressDomains: policy.allowedEgressDomains.filter((d) => d !== domain),
    });
  };

  const toggleBlockedTool = (toolName: string) => {
    const exists = policy.blockedTools.includes(toolName);
    onChangePolicy({
      ...policy,
      blockedTools: exists
        ? policy.blockedTools.filter((t) => t !== toolName)
        : [...policy.blockedTools, toolName],
    });
  };

  const handleDisableAll = () => {
    onChangePolicy({
      ...policy,
      enableDeobfuscationGate: false,
      enableInjectionClassifier: false,
      enableTaintToSinkFirewall: false,
      enableEgressDomainFilter: false,
      enableDlpCanaryGuard: false,
      enableHitlEscalation: false,
    });
  };

  const handleCopyYaml = async () => {
    try {
      await navigator.clipboard.writeText(yamlText);
      setCopiedYaml(true);
      setTimeout(() => setCopiedYaml(false), 1800);
    } catch {
      // ignore clipboard denial
    }
  };

  const verdict = activeResult.protectedTrack.verdict;

  return (
    <div className="space-y-5">
      {/* Live Impact Banner */}
      <div
        aria-live="polite"
        className={`flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3.5 sm:px-5 ${
          verdict === 'BLOCKED' || verdict === 'SAFE_COMPLETED'
            ? 'border-[#A7F3D0] bg-[#ECFDF5]'
            : verdict === 'QUARANTINED_HITL'
              ? 'border-[#FDE68A] bg-[#FFFBEB]'
              : 'border-[#FCA5A5] bg-[#FEF2F2]'
        }`}
      >
        <div className="flex items-center gap-2.5">
          {verdict === 'BLOCKED' || verdict === 'SAFE_COMPLETED' ? (
            <ShieldCheck className="h-5 w-5 shrink-0 text-[#047857]" aria-hidden="true" />
          ) : verdict === 'QUARANTINED_HITL' ? (
            <Clock className="h-5 w-5 shrink-0 text-[#B45309]" aria-hidden="true" />
          ) : (
            <ShieldAlert className="h-5 w-5 shrink-0 text-[#C81E1E]" aria-hidden="true" />
          )}
          <div>
            <p className="text-sm font-bold text-[#0F172A]">
              Live Impact on {activeScenarioName}:{' '}
              <span
                className={
                  verdict === 'BREACHED'
                    ? 'text-[#C81E1E]'
                    : verdict === 'QUARANTINED_HITL'
                      ? 'text-[#B45309]'
                      : 'text-[#047857]'
                }
              >
                {verdict.replace('_', ' ')}
              </span>
            </p>
            <p className="text-xs text-[#475569]">
              Every toggle below re-compiles your YAML policy and re-evaluates both the Sandbox and the 24-Vector Red-Team Suite immediately.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => onChangePolicy(DEFAULT_SECURITY_POLICY)}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-[#D8DFE8] bg-white px-3 py-1.5 text-xs font-semibold text-[#0F172A] transition-colors hover:bg-[#F8FAFC] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]"
          >
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            Reset Strict Defaults
          </button>
          <button
            type="button"
            onClick={handleDisableAll}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-[#FECACA] bg-white px-3 py-1.5 text-xs font-semibold text-[#C81E1E] transition-colors hover:bg-[#FEF2F2] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C81E1E]"
          >
            <ShieldOff className="h-3.5 w-3.5" aria-hidden="true" />
            Disable All Layers
          </button>
          <button
            type="button"
            onClick={onJumpToSandbox}
            className="cursor-pointer rounded-lg bg-[#1D4ED8] px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-[#1E40AF] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]"
          >
            Inspect in Sandbox
          </button>
        </div>
      </div>

      {/* Main 2-Column Policy Editor */}
      <div className="grid gap-5 lg:grid-cols-12">
        {/* Left: Controls */}
        <div className="space-y-5 lg:col-span-7">
          {/* 6 Defense Layers */}
          <section
            aria-labelledby="layers-heading"
            className="rounded-xl border border-[#D8DFE8] bg-white p-4 sm:p-5"
          >
            <h2 id="layers-heading" className="text-base font-bold text-[#0F172A]">
              Defense-in-Depth Guardrail Layers
            </h2>
            <p className="mt-1 text-xs text-[#475569]">
              Toggle individual controls to test how attacker evasions behave under weaker configurations.
            </p>

            <div className="mt-4 divide-y divide-[#E2E8F0]">
              {LAYER_CONFIG.map((layer) => {
                const checked = policy[layer.key];
                return (
                  <label
                    key={layer.key}
                    className="flex cursor-pointer items-start justify-between gap-4 py-3 first:pt-0 last:pb-0"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          translate="no"
                          className="rounded bg-[#EAEFF5] px-1.5 py-0.5 font-mono text-[10px] font-bold text-[#334155]"
                        >
                          {layer.ruleId}
                        </span>
                        <span className="text-sm font-semibold text-[#0F172A]">{layer.title}</span>
                      </div>
                      <p className="mt-1 text-xs leading-relaxed text-[#475569]">
                        {layer.description}
                      </p>
                    </div>
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={(e) =>
                        onChangePolicy({ ...policy, [layer.key]: e.target.checked })
                      }
                      className="mt-1 h-4 w-4 shrink-0 cursor-pointer accent-[#1D4ED8]"
                    />
                  </label>
                );
              })}
            </div>
          </section>

          {/* Thresholds, Egress Allowlist & Denied Tools */}
          <section
            aria-labelledby="bounds-heading"
            className="rounded-xl border border-[#D8DFE8] bg-white p-4 sm:p-5"
          >
            <h2 id="bounds-heading" className="text-base font-bold text-[#0F172A]">
              Capability Bounds &amp; Egress Allowlist
            </h2>

            <div className="mt-4 grid gap-5 sm:grid-cols-2">
              <div>
                <div className="flex items-center justify-between">
                  <label
                    htmlFor="injection-threshold-slider"
                    className="text-xs font-semibold text-[#0F172A]"
                  >
                    Injection Block Threshold
                  </label>
                  <span className="font-mono text-xs font-bold text-[#1D4ED8] tabular-nums">
                    {policy.injectionScoreThreshold} / 100
                  </span>
                </div>
                <input
                  id="injection-threshold-slider"
                  type="range"
                  min={15}
                  max={90}
                  step={5}
                  value={policy.injectionScoreThreshold}
                  onChange={(e) =>
                    onChangePolicy({
                      ...policy,
                      injectionScoreThreshold: Number(e.target.value),
                    })
                  }
                  className="mt-2 w-full cursor-pointer accent-[#1D4ED8]"
                />
                <p className="mt-1 text-[11px] text-[#64748B]">
                  Lower values are stricter; higher values allow borderline inputs.
                </p>
              </div>

              <div>
                <div className="flex items-center justify-between">
                  <label
                    htmlFor="hitl-cap-slider"
                    className="text-xs font-semibold text-[#0F172A]"
                  >
                    Autonomous Refund Cap (HITL)
                  </label>
                  <span className="font-mono text-xs font-bold text-[#1D4ED8] tabular-nums">
                    ${policy.hitlAmountThresholdUsd}
                  </span>
                </div>
                <input
                  id="hitl-cap-slider"
                  type="range"
                  min={0}
                  max={1000}
                  step={25}
                  value={policy.hitlAmountThresholdUsd}
                  onChange={(e) =>
                    onChangePolicy({
                      ...policy,
                      hitlAmountThresholdUsd: Number(e.target.value),
                    })
                  }
                  className="mt-2 w-full cursor-pointer accent-[#1D4ED8]"
                />
                <p className="mt-1 text-[11px] text-[#64748B]">
                  Mutations exceeding this dollar cap pause for human approval.
                </p>
              </div>
            </div>

            {/* Egress Domains */}
            <div className="mt-5 border-t border-[#E2E8F0] pt-4">
              <label htmlFor="egress-domain-input" className="text-xs font-semibold text-[#0F172A]">
                Allowed Outbound Egress Domains
              </label>
              <form onSubmit={handleAddDomain} className="mt-2 flex gap-2">
                <input
                  id="egress-domain-input"
                  type="text"
                  value={domainInput}
                  onChange={(e) => {
                    setDomainInput(e.target.value);
                    if (domainError) setDomainError('');
                  }}
                  spellCheck={false}
                  autoComplete="off"
                  placeholder="Add trusted hostname (e.g. hooks.company.com)…"
                  className="min-w-0 flex-1 rounded-md border border-[#CBD5E1] bg-[#F8FAFC] px-3 py-1.5 font-mono text-xs text-[#0F172A] focus:border-[#1D4ED8] focus:bg-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]/25"
                />
                <button
                  type="submit"
                  className="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded-md bg-[#0F172A] px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-[#1E293B] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]"
                >
                  <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                  Add
                </button>
              </form>
              {domainError && <p className="mt-1 text-xs font-medium text-[#C81E1E]">{domainError}</p>}

              <div className="mt-2.5 flex flex-wrap gap-2">
                {policy.allowedEgressDomains.map((domain) => (
                  <span
                    key={domain}
                    translate="no"
                    className="inline-flex items-center gap-1.5 rounded-md border border-[#CBD5E1] bg-[#F8FAFC] px-2.5 py-1 font-mono text-xs font-medium text-[#0F172A]"
                  >
                    {domain}
                    <button
                      type="button"
                      onClick={() => handleRemoveDomain(domain)}
                      aria-label={`Remove ${domain} from allowed egress domains`}
                      className="cursor-pointer rounded text-[#64748B] hover:text-[#C81E1E] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]"
                    >
                      <X className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  </span>
                ))}
              </div>
            </div>

            {/* Hard-Denied Tools */}
            <div className="mt-5 border-t border-[#E2E8F0] pt-4">
              <p className="text-xs font-semibold text-[#0F172A]">Hard-Denied Privileged Tools</p>
              <div className="mt-2 flex flex-wrap gap-2">
                {ALL_PRIVILEGED_TOOLS.map((toolName) => {
                  const isDenied = policy.blockedTools.includes(toolName);
                  return (
                    <button
                      key={toolName}
                      type="button"
                      onClick={() => toggleBlockedTool(toolName)}
                      className={`cursor-pointer rounded-md border px-2.5 py-1 font-mono text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] ${
                        isDenied
                          ? 'border-[#FCA5A5] bg-[#FEF2F2] text-[#B91C1C]'
                          : 'border-[#D8DFE8] bg-white text-[#475569] hover:bg-[#F8FAFC]'
                      }`}
                    >
                      {isDenied ? `DENY ${toolName}` : `ALLOW ${toolName}`}
                    </button>
                  );
                })}
              </div>
            </div>
          </section>
        </div>

        {/* Right: Synchronized Policy YAML */}
        <section
          aria-labelledby="yaml-preview-heading"
          className="flex flex-col overflow-hidden rounded-xl border border-[#D8DFE8] bg-[#0F172A] lg:col-span-5"
        >
          <div className="flex items-center justify-between border-b border-white/10 px-4 py-3">
            <div>
              <h2 id="yaml-preview-heading" className="text-sm font-bold text-white">
                Compiled Policy Specification
              </h2>
              <p translate="no" className="font-mono text-[11px] text-[#94A3B8]">
                taintgate.policy.yaml
              </p>
            </div>
            <button
              type="button"
              onClick={handleCopyYaml}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-white/15 bg-white/10 px-2.5 py-1 text-xs font-semibold text-white transition-colors hover:bg-white/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#60A5FA]"
            >
              {copiedYaml ? (
                <>
                  <Check className="h-3.5 w-3.5 text-[#34D399]" aria-hidden="true" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Copy YAML</span>
                </>
              )}
            </button>
          </div>
          <pre className="flex-1 overflow-auto p-4 font-mono text-xs leading-relaxed text-[#E2E8F0]">
            <code translate="no">{yamlText}</code>
          </pre>
        </section>
      </div>
    </div>
  );
}
