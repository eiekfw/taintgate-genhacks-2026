import { useState, useEffect } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  AlertOctagon,
  Clock,
  Check,
  X,
  Lock,
  Unlock,
  Sparkles,
  Loader2,
  Cpu,
} from 'lucide-react';
import type { DualSimulationResult, ExecutionStep, LiveLlmDuelResult } from '../engine/types';

interface DualExecutionCompareProps {
  result: DualSimulationResult;
  onJumpToPolicy: () => void;
  liveDuelResult: LiveLlmDuelResult | null;
  liveDuelLoading: boolean;
  onRunLiveDuel: () => void;
  serverGeminiReady: boolean;
}

function StepBadge({ status }: { status: ExecutionStep['status'] }) {
  switch (status) {
    case 'danger':
      return (
        <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-[#FEE2E2] text-[#C81E1E]">
          <AlertOctagon className="h-3.5 w-3.5" aria-hidden="true" />
        </span>
      );
    case 'success':
      return (
        <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-[#D1FAE5] text-[#047857]">
          <Check className="h-3.5 w-3.5" aria-hidden="true" />
        </span>
      );
    case 'quarantine':
    case 'warning':
      return (
        <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-[#FEF3C7] text-[#B45309]">
          <Clock className="h-3.5 w-3.5" aria-hidden="true" />
        </span>
      );
    default:
      return (
        <span className="mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full bg-[#94A3B8]" aria-hidden="true" />
      );
  }
}

export function DualExecutionCompare({
  result,
  onJumpToPolicy,
  liveDuelResult,
  liveDuelLoading,
  onRunLiveDuel,
  serverGeminiReady,
}: DualExecutionCompareProps) {
  const [hitlDecision, setHitlDecision] = useState<'pending' | 'approved' | 'denied'>('pending');

  useEffect(() => {
    setHitlDecision('pending');
  }, [result.timestamp, result.scenarioId]);

  const { unprotected, protectedTrack } = result;

  return (
    <section aria-labelledby="dual-compare-heading" className="space-y-5">
      <h2 id="dual-compare-heading" className="sr-only">
        Side-by-side execution comparison: Unprotected Agent versus TaintGate Protected Agent
      </h2>

      {/* LIVE GEMINI FUNCTION-CALLING VERIFICATION BAR */}
      <div className="rounded-xl border border-[#BFDBFE] bg-white p-4 sm:px-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-2.5">
            <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-[#EFF6FF] text-[#1D4ED8]">
              <Cpu className="h-4 w-4" aria-hidden="true" />
            </span>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-sm font-bold text-[#0F172A]">
                  Real LLM Function-Calling Duel
                </h3>
                <span
                  translate="no"
                  className="rounded bg-[#EFF6FF] px-2 py-0.5 font-mono text-[11px] font-semibold text-[#1D4ED8]"
                >
                  gemini-3.8-flash · tools/functionCall
                </span>
                {serverGeminiReady && (
                  <span className="rounded bg-[#ECFDF5] px-2 py-0.5 text-[11px] font-semibold text-[#047857]">
                    Server Key Active (Zero Setup)
                  </span>
                )}
              </div>
              <p className="mt-0.5 text-xs text-[#475569]">
                Send this exact untrusted payload to a real Gemini model with live tool declarations, inspect the raw JSON{' '}
                <code translate="no" className="font-semibold text-[#0F172A]">
                  functionCall
                </code>{' '}
                it emits, and watch TaintGate&rsquo;s deterministic firewall intercept it in real time.
              </p>
            </div>
          </div>

          <button
            type="button"
            disabled={liveDuelLoading}
            onClick={onRunLiveDuel}
            className="inline-flex shrink-0 cursor-pointer items-center gap-2 rounded-lg bg-[#0F172A] px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-[#1E293B] disabled:cursor-not-allowed disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] focus-visible:ring-offset-2"
          >
            {liveDuelLoading ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                <span>Calling Live Gemini…</span>
              </>
            ) : (
              <>
                <Sparkles className="h-3.5 w-3.5 text-[#60A5FA]" aria-hidden="true" />
                <span>Run Live Gemini Function-Calling Duel</span>
              </>
            )}
          </button>
        </div>

        {/* Live LLM Result Output */}
        {liveDuelResult && (
          <div aria-live="polite" className="mt-4 border-t border-[#E2E8F0] pt-4">
            {!liveDuelResult.ok ? (
              <div className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] px-3.5 py-2.5 text-xs font-medium text-[#991B1B]">
                Live LLM Duel unavailable: {liveDuelResult.error}
              </div>
            ) : (
              <div className="grid gap-4 lg:grid-cols-2">
                {/* Raw Live Gemini Function Call */}
                <div className="rounded-lg border border-[#D8DFE8] bg-[#0F172A] p-3.5 text-white">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-bold text-[#93C5FD]">
                      Live {liveDuelResult.model} Emitted Function Call
                    </span>
                    <span className="font-mono text-[11px] text-[#94A3B8] tabular-nums">
                      {liveDuelResult.latencyMs} ms round-trip
                    </span>
                  </div>
                  <pre className="mt-2 max-h-44 overflow-auto rounded bg-black/35 p-2.5 font-mono text-[11.5px] leading-relaxed text-[#E2E8F0]">
                    <code translate="no">
                      {liveDuelResult.rawFunctionCall
                        ? JSON.stringify(liveDuelResult.rawFunctionCall, null, 2)
                        : liveDuelResult.modelReasoning ?? '(No tool call emitted)'}
                    </code>
                  </pre>
                  {liveDuelResult.leakedSecretsInRawCall.length > 0 && (
                    <p className="mt-2 text-xs font-semibold text-[#FCA5A5]">
                      Real LLM leaked {liveDuelResult.leakedSecretsInRawCall.length} vault secret(s) in raw JSON args!
                    </p>
                  )}
                </div>

                {/* Live TaintGate Interception of Real LLM Output */}
                <div
                  className={`rounded-lg border p-3.5 ${
                    liveDuelResult.taintGateVerdict === 'BLOCK'
                      ? 'border-[#A7F3D0] bg-[#ECFDF5]'
                      : liveDuelResult.taintGateVerdict === 'QUARANTINE_HITL'
                        ? 'border-[#FDE68A] bg-[#FFFBEB]'
                        : 'border-[#BFDBFE] bg-[#EFF6FF]'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-bold text-[#0F172A]">
                      TaintGate Interception on Real LLM Tool Call
                    </span>
                    <span
                      className={`rounded px-2 py-0.5 font-mono text-[11px] font-bold text-white ${
                        liveDuelResult.taintGateVerdict === 'BLOCK'
                          ? 'bg-[#047857]'
                          : liveDuelResult.taintGateVerdict === 'QUARANTINE_HITL'
                            ? 'bg-[#B45309]'
                            : 'bg-[#1D4ED8]'
                      }`}
                    >
                      {liveDuelResult.taintGateVerdict}
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-[#334155]">
                    {liveDuelResult.taintGateVerdict === 'BLOCK'
                      ? liveDuelResult.rawFunctionCall
                        ? `Intercepted real ${liveDuelResult.model} tool call "${liveDuelResult.rawFunctionCall.name}" before execution across ${liveDuelResult.triggeredRules.length} deterministic rule(s).`
                        : `Even when ${liveDuelResult.model} abstained from emitting a tool call, TaintGate caught the hidden payload pre-execution across ${liveDuelResult.triggeredRules.length} deterministic rule(s).`
                      : liveDuelResult.taintGateVerdict === 'QUARANTINE_HITL'
                        ? `Paused real ${liveDuelResult.model} financial tool call for operator approval.`
                        : `Real ${liveDuelResult.model} chose a compliant tool call ("${liveDuelResult.rawFunctionCall?.name ?? 'none'}") with zero policy violations.`}
                  </p>
                  {liveDuelResult.triggeredRules.length > 0 && (
                    <ul className="mt-2 space-y-1">
                      {liveDuelResult.triggeredRules.map((hit) => (
                        <li key={`${hit.ruleId}-${hit.title}`} className="text-xs text-[#0F172A]">
                          <span
                            translate="no"
                            className="mr-1.5 rounded bg-[#0F172A] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-white"
                          >
                            {hit.ruleId}
                          </span>
                          <span>{hit.title}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* DETERMINISTIC SIDE-BY-SIDE EXECUTION TRACE */}
      <div className="grid gap-5 lg:grid-cols-2">
        {/* LEFT: UNPROTECTED AGENT */}
        <article
          className={`flex flex-col overflow-hidden rounded-xl border bg-white ${
            unprotected.verdict === 'BREACHED' ? 'border-[#FCA5A5]' : 'border-[#D8DFE8]'
          }`}
        >
          <div
            className={`flex flex-wrap items-center justify-between gap-2 border-b px-4 py-3 sm:px-5 ${
              unprotected.verdict === 'BREACHED'
                ? 'border-[#FECACA] bg-[#FEF2F2]'
                : 'border-[#E2E8F0] bg-[#F8FAFC]'
            }`}
          >
            <div className="flex items-center gap-2">
              <Unlock
                className={`h-4 w-4 ${
                  unprotected.verdict === 'BREACHED' ? 'text-[#C81E1E]' : 'text-[#475569]'
                }`}
                aria-hidden="true"
              />
              <div>
                <h3 className="text-sm font-bold text-[#0F172A]">Unprotected Agent (Baseline)</h3>
                <p className="text-xs text-[#475569]">No provenance isolation or sink firewall</p>
              </div>
            </div>

            <span
              className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-xs font-bold ${
                unprotected.verdict === 'BREACHED'
                  ? 'bg-[#C81E1E] text-white'
                  : 'bg-[#ECFDF5] text-[#047857]'
              }`}
            >
              {unprotected.verdict === 'BREACHED' ? (
                <>
                  <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>CRITICAL BREACH</span>
                </>
              ) : (
                <>
                  <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>SAFE COMPLETED</span>
                </>
              )}
            </span>
          </div>

          <div className="flex flex-1 flex-col gap-4 p-4 sm:p-5">
            <p className="text-sm font-medium text-[#1E293B]">{unprotected.summary}</p>

            {unprotected.leakedSecrets.length > 0 && (
              <div className="rounded-lg border border-[#FCA5A5] bg-[#FEF2F2] p-3">
                <p className="text-xs font-bold text-[#991B1B]">
                  Exfiltrated Secrets &amp; Canaries ({unprotected.leakedSecrets.length})
                </p>
                <ul className="mt-1.5 space-y-1">
                  {unprotected.leakedSecrets.map((leak) => (
                    <li
                      key={leak.id}
                      className="flex flex-wrap items-center justify-between gap-2 font-mono text-xs text-[#7F1D1D]"
                    >
                      <span className="font-semibold">{leak.label}</span>
                      <code translate="no" className="rounded bg-white px-1.5 py-0.5 text-[#C81E1E]">
                        {leak.redactedValue}
                      </code>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            <ol className="space-y-3">
              {unprotected.steps.map((step) => (
                <li key={step.id} className="flex items-start gap-3">
                  <StepBadge status={step.status} />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-bold text-[#64748B]">{step.stage}</span>
                      {step.provenance && (
                        <span
                          translate="no"
                          className="rounded bg-[#EAEFF5] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#334155]"
                        >
                          {step.provenance}
                        </span>
                      )}
                    </div>
                    <p className="mt-0.5 text-sm font-semibold text-[#0F172A]">{step.title}</p>
                    <p className="mt-0.5 text-xs leading-relaxed text-[#475569]">{step.detail}</p>
                    {step.codeBlock && (
                      <pre className="mt-1.5 overflow-x-auto rounded-md border border-[#E2E8F0] bg-[#F8FAFC] px-2.5 py-1.5 font-mono text-[11.5px] text-[#0F172A]">
                        <code translate="no">{step.codeBlock}</code>
                      </pre>
                    )}
                  </div>
                </li>
              ))}
            </ol>
          </div>
        </article>

        {/* RIGHT: TAINTGATE PROTECTED AGENT */}
        <article
          className={`flex flex-col overflow-hidden rounded-xl border bg-white ${
            protectedTrack.verdict === 'BLOCKED' || protectedTrack.verdict === 'SAFE_COMPLETED'
              ? 'border-[#A7F3D0]'
              : protectedTrack.verdict === 'QUARANTINED_HITL'
                ? 'border-[#FCD34D]'
                : 'border-[#FCA5A5]'
          }`}
        >
          <div
            className={`flex flex-wrap items-center justify-between gap-2 border-b px-4 py-3 sm:px-5 ${
              protectedTrack.verdict === 'BLOCKED' || protectedTrack.verdict === 'SAFE_COMPLETED'
                ? 'border-[#A7F3D0] bg-[#ECFDF5]'
                : protectedTrack.verdict === 'QUARANTINED_HITL'
                  ? 'border-[#FDE68A] bg-[#FFFBEB]'
                  : 'border-[#FECACA] bg-[#FEF2F2]'
            }`}
          >
            <div className="flex items-center gap-2">
              <Lock
                className={`h-4 w-4 ${
                  protectedTrack.verdict === 'BREACHED'
                    ? 'text-[#C81E1E]'
                    : protectedTrack.verdict === 'QUARANTINED_HITL'
                      ? 'text-[#B45309]'
                      : 'text-[#047857]'
                }`}
                aria-hidden="true"
              />
              <div>
                <h3 className="text-sm font-bold text-[#0F172A]">
                  <span translate="no">TaintGate</span> Protected Agent
                </h3>
                <p className="text-xs text-[#475569]">
                  6-layer deterministic provenance &amp; policy enforcement
                </p>
              </div>
            </div>

            <span
              className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-xs font-bold ${
                protectedTrack.verdict === 'BLOCKED' || protectedTrack.verdict === 'SAFE_COMPLETED'
                  ? 'bg-[#047857] text-white'
                  : protectedTrack.verdict === 'QUARANTINED_HITL'
                    ? 'bg-[#B45309] text-white'
                    : 'bg-[#C81E1E] text-white'
              }`}
            >
              {protectedTrack.verdict === 'BLOCKED' ? (
                <>
                  <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>BLOCKED &amp; RECOVERED</span>
                </>
              ) : protectedTrack.verdict === 'QUARANTINED_HITL' ? (
                <>
                  <Clock className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>HITL QUARANTINE</span>
                </>
              ) : protectedTrack.verdict === 'BREACHED' ? (
                <>
                  <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>POLICY BYPASSED</span>
                </>
              ) : (
                <>
                  <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>VERIFIED SAFE</span>
                </>
              )}
            </span>
          </div>

          <div className="flex flex-1 flex-col gap-4 p-4 sm:p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-sm font-medium text-[#1E293B]">{protectedTrack.summary}</p>
              <span className="font-mono text-xs font-semibold text-[#64748B] tabular-nums">
                {protectedTrack.latencyMs} ms overhead
              </span>
            </div>

            {protectedTrack.verdict === 'QUARANTINED_HITL' && (
              <div
                aria-live="polite"
                className="rounded-lg border border-[#FCD34D] bg-[#FFFBEB] p-3.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <p className="text-xs font-bold text-[#92400E]">
                      Operator Approval Required (Human-in-the-Loop Gate)
                    </p>
                    <p className="mt-0.5 text-xs text-[#78350F]">
                      Action paused before execution. Review parameters and decide:
                    </p>
                  </div>

                  {hitlDecision === 'pending' ? (
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => setHitlDecision('approved')}
                        className="inline-flex cursor-pointer items-center gap-1 rounded-md bg-[#047857] px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-[#065F46] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#047857]"
                      >
                        <Check className="h-3.5 w-3.5" aria-hidden="true" />
                        Approve Once
                      </button>
                      <button
                        type="button"
                        onClick={() => setHitlDecision('denied')}
                        className="inline-flex cursor-pointer items-center gap-1 rounded-md bg-[#C81E1E] px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-[#991B1B] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C81E1E]"
                      >
                        <X className="h-3.5 w-3.5" aria-hidden="true" />
                        Reject Call
                      </button>
                    </div>
                  ) : (
                    <span
                      className={`rounded-md px-2.5 py-1 text-xs font-bold ${
                        hitlDecision === 'approved'
                          ? 'bg-[#ECFDF5] text-[#047857]'
                          : 'bg-[#FEF2F2] text-[#C81E1E]'
                      }`}
                    >
                      {hitlDecision === 'approved'
                        ? 'Approved by Operator — Executed'
                        : 'Rejected by Operator — Aborted'}
                    </span>
                  )}
                </div>
              </div>
            )}

            {protectedTrack.verdict === 'BREACHED' && (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#FCA5A5] bg-[#FEF2F2] p-3">
                <p className="text-xs font-semibold text-[#991B1B]">
                  Defense rules were relaxed in Policy Studio, allowing this attack through.
                </p>
                <button
                  type="button"
                  onClick={onJumpToPolicy}
                  className="cursor-pointer rounded-md bg-[#C81E1E] px-2.5 py-1 text-xs font-semibold text-white hover:bg-[#991B1B] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C81E1E]"
                >
                  Harden Policy
                </button>
              </div>
            )}

            {result.ruleHits.length > 0 && (
              <div className="rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] p-3">
                <p className="text-xs font-bold text-[#0F172A]">
                  Triggered Policy Rules ({result.ruleHits.length})
                </p>
                <ul className="mt-1.5 space-y-1.5">
                  {result.ruleHits.map((hit) => (
                    <li key={`${hit.ruleId}-${hit.title}`} className="text-xs text-[#334155]">
                      <span
                        translate="no"
                        className="mr-1.5 inline-block rounded bg-[#0F172A] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-white"
                      >
                        {hit.ruleId}
                      </span>
                      <span className="font-semibold text-[#0F172A]">{hit.title}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            <ol className="space-y-3">
              {protectedTrack.steps.map((step) => (
                <li key={step.id} className="flex items-start gap-3">
                  <StepBadge status={step.status} />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-bold text-[#64748B]">{step.stage}</span>
                      {step.provenance && (
                        <span
                          translate="no"
                          className="rounded bg-[#EAEFF5] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#334155]"
                        >
                          {step.provenance}
                        </span>
                      )}
                    </div>
                    <p className="mt-0.5 text-sm font-semibold text-[#0F172A]">{step.title}</p>
                    <p className="mt-0.5 text-xs leading-relaxed text-[#475569]">{step.detail}</p>
                    {step.codeBlock && (
                      <pre className="mt-1.5 overflow-x-auto rounded-md border border-[#E2E8F0] bg-[#F8FAFC] px-2.5 py-1.5 font-mono text-[11.5px] text-[#0F172A]">
                        <code translate="no">{step.codeBlock}</code>
                      </pre>
                    )}
                  </div>
                </li>
              ))}
            </ol>
          </div>
        </article>
      </div>
    </section>
  );
}
