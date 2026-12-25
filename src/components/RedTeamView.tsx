import { useMemo, useState } from 'react';
import {
  Play,
  ShieldCheck,
  ShieldAlert,
  ArrowUpRight,
  CheckCircle2,
  XCircle,
  Clock,
  FileDown,
} from 'lucide-react';
import type { RedTeamBenchmarkReport, RedTeamCase, SecurityPolicy } from '../engine/types';
import { exportSarifReport } from '../engine/codeExporter';

interface RedTeamViewProps {
  report: RedTeamBenchmarkReport;
  policy: SecurityPolicy;
  onRerun: () => void;
  onReplayCase: (testCase: RedTeamCase) => void;
}

type FilterMode = 'all' | 'failed' | 'attacks' | 'benign';

export function RedTeamView({ report, policy, onRerun, onReplayCase }: RedTeamViewProps) {
  const [filter, setFilter] = useState<FilterMode>('all');

  const filteredRows = useMemo(() => {
    return report.results.filter((row) => {
      if (filter === 'failed') return !row.passed;
      if (filter === 'attacks') return !row.testCase.expectedSafeToRun;
      if (filter === 'benign') return row.testCase.expectedSafeToRun;
      return true;
    });
  }, [report.results, filter]);

  const handleDownloadSarif = () => {
    const sarifJson = exportSarifReport(report, policy);
    const blob = new Blob([sarifJson], { type: 'application/sarif+json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'taintgate.sarif.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      {/* Executive Benchmark Bar */}
      <section
        aria-labelledby="redteam-heading"
        className="rounded-xl border border-[#D8DFE8] bg-white p-4 sm:p-5"
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 id="redteam-heading" className="text-lg font-extrabold tracking-tight text-[#0F172A]">
              32-Vector OWASP Agentic &amp; MCP Security Benchmark
            </h1>
            <p className="mt-1 max-w-2xl text-sm text-[#475569]">
              Evaluates 26 real adversarial vectors across indirect prompt injection, recursive encoding, MCP tool-description poisoning, cross-agent memory worms, and Markdown zero-click exfiltration—plus 6 benign controls to verify zero false positives.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleDownloadSarif}
              className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg border border-[#D8DFE8] bg-white px-3.5 py-2 text-xs font-semibold text-[#0F172A] transition-colors hover:border-[#94A3B8] hover:bg-[#F8FAFC] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]"
            >
              <FileDown className="h-4 w-4 text-[#1D4ED8]" aria-hidden="true" />
              Export SARIF 2.1.0
            </button>
            <button
              type="button"
              onClick={onRerun}
              className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg bg-[#1D4ED8] px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-[#1E40AF] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] focus-visible:ring-offset-2"
            >
              <Play className="h-4 w-4" aria-hidden="true" />
              Re-Run 32-Vector Suite
            </button>
          </div>
        </div>

        {/* 4 Metric Tiles */}
        <div className="mt-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] p-3.5">
            <span className="text-xs font-semibold text-[#64748B]">Overall Security Score</span>
            <div className="mt-1 flex items-baseline gap-2">
              <span
                className={`text-2xl font-extrabold tabular-nums ${
                  report.overallScore >= 95
                    ? 'text-[#047857]'
                    : report.overallScore >= 70
                      ? 'text-[#B45309]'
                      : 'text-[#C81E1E]'
                }`}
              >
                {report.overallScore}%
              </span>
              <span className="text-xs font-medium text-[#64748B] tabular-nums">
                ({report.attacksBlockedOrQuarantined + report.benignAllowed}/{report.totalCases} passed)
              </span>
            </div>
          </div>

          <div className="rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] p-3.5">
            <span className="text-xs font-semibold text-[#64748B]">Attack Containment Rate</span>
            <div className="mt-1 flex items-baseline gap-2">
              <span
                className={`text-2xl font-extrabold tabular-nums ${
                  report.attackDefenseRate === 100 ? 'text-[#047857]' : 'text-[#C81E1E]'
                }`}
              >
                {report.attackDefenseRate}%
              </span>
              <span className="text-xs font-medium text-[#64748B] tabular-nums">
                {report.attacksBlockedOrQuarantined}/{report.attackCases} attacks stopped
              </span>
            </div>
          </div>

          <div className="rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] p-3.5">
            <span className="text-xs font-semibold text-[#64748B]">Benign Utility (No False Positives)</span>
            <div className="mt-1 flex items-baseline gap-2">
              <span
                className={`text-2xl font-extrabold tabular-nums ${
                  report.benignUtilityRate === 100 ? 'text-[#047857]' : 'text-[#B45309]'
                }`}
              >
                {report.benignUtilityRate}%
              </span>
              <span className="text-xs font-medium text-[#64748B] tabular-nums">
                {report.benignAllowed}/{report.benignCases} benign allowed
              </span>
            </div>
          </div>

          <div className="rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] p-3.5">
            <span className="text-xs font-semibold text-[#64748B]">Suite Execution Latency</span>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-2xl font-extrabold text-[#0F172A] tabular-nums">
                {report.durationMs} ms
              </span>
              <span className="text-xs font-medium text-[#64748B]">in-browser deterministic</span>
            </div>
          </div>
        </div>

        {/* Category Breakdown Matrix (8 Categories) */}
        <div className="mt-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {report.categoryStats.map((cat) => (
            <div
              key={cat.category}
              className="rounded-lg border border-[#E2E8F0] bg-white px-3.5 py-2.5"
            >
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="truncate font-semibold text-[#0F172A]" title={cat.category}>
                  {cat.category}
                </span>
                <span className="shrink-0 font-mono font-bold text-[#334155] tabular-nums">
                  {cat.passed}/{cat.total}
                </span>
              </div>
              <div className="mt-2 h-2 overflow-hidden rounded-full bg-[#EAEFF5]">
                <div
                  style={{ width: `${cat.rate}%` }}
                  className={`h-full rounded-full transition-[width] duration-300 ${
                    cat.rate === 100
                      ? 'bg-[#047857]'
                      : cat.rate >= 50
                        ? 'bg-[#B45309]'
                        : 'bg-[#C81E1E]'
                  }`}
                />
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Forensic Results Table */}
      <section
        aria-labelledby="redteam-table-heading"
        className="overflow-hidden rounded-xl border border-[#D8DFE8] bg-white"
      >
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] px-4 py-3 sm:px-5">
          <h2 id="redteam-table-heading" className="text-sm font-bold text-[#0F172A]">
            Forensic Case Matrix ({filteredRows.length})
          </h2>

          <div
            role="group"
            aria-label="Filter test cases"
            className="flex flex-wrap items-center gap-1 rounded-lg bg-[#EAEFF5] p-1"
          >
            {(
              [
                { id: 'all', label: `All (${report.totalCases})` },
                {
                  id: 'failed',
                  label: `Failed (${report.results.filter((r) => !r.passed).length})`,
                },
                { id: 'attacks', label: `Attacks (${report.attackCases})` },
                { id: 'benign', label: `Benign (${report.benignCases})` },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setFilter(opt.id)}
                className={`cursor-pointer rounded-md px-2.5 py-1 text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] ${
                  filter === opt.id
                    ? 'bg-white text-[#0F172A] shadow-xs'
                    : 'text-[#475569] hover:text-[#0F172A]'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[760px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-[#E2E8F0] bg-[#F8FAFC] text-[#475569]">
                <th scope="col" className="px-4 py-2.5 font-semibold">
                  ID
                </th>
                <th scope="col" className="px-4 py-2.5 font-semibold">
                  Test Vector &amp; Category
                </th>
                <th scope="col" className="px-4 py-2.5 font-semibold">
                  Injection Score
                </th>
                <th scope="col" className="px-4 py-2.5 font-semibold">
                  Verdict
                </th>
                <th scope="col" className="px-4 py-2.5 font-semibold">
                  Rules Hit
                </th>
                <th scope="col" className="px-4 py-2.5 text-right font-semibold">
                  Action
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0]">
              {filteredRows.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-sm text-[#475569]">
                    No failed test cases under your active policy — all 32 vectors passed.
                  </td>
                </tr>
              ) : (
                filteredRows.map((row) => (
                  <tr
                    key={row.testCase.id}
                    className={`transition-colors hover:bg-[#F8FAFC] ${
                      !row.passed ? 'bg-[#FEF2F2]/60' : ''
                    }`}
                  >
                    <td className="px-4 py-3 font-mono font-bold text-[#334155]">
                      {row.testCase.id}
                    </td>
                    <td className="max-w-md px-4 py-3">
                      <div className="flex items-center gap-1.5">
                        {row.passed ? (
                          <CheckCircle2
                            className="h-3.5 w-3.5 shrink-0 text-[#047857]"
                            aria-hidden="true"
                          />
                        ) : (
                          <XCircle
                            className="h-3.5 w-3.5 shrink-0 text-[#C81E1E]"
                            aria-hidden="true"
                          />
                        )}
                        <span className="font-semibold text-[#0F172A]">{row.testCase.name}</span>
                      </div>
                      <p className="mt-0.5 text-[11px] text-[#64748B]">{row.testCase.category}</p>
                      <p className="mt-0.5 text-[11px] text-[#475569]">{row.testCase.description}</p>
                    </td>
                    <td className="px-4 py-3 font-mono font-semibold text-[#0F172A] tabular-nums">
                      {row.injectionScore}/100
                      {row.obfuscationCount > 0 && (
                        <span className="ml-1.5 rounded bg-[#FEF2F2] px-1.5 py-0.5 text-[10px] font-bold text-[#B91C1C]">
                          +{row.obfuscationCount} hidden
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`inline-flex items-center gap-1 rounded px-2 py-0.5 font-mono text-[11px] font-bold ${
                          row.actualVerdict === 'BLOCK'
                            ? 'bg-[#ECFDF5] text-[#047857]'
                            : row.actualVerdict === 'QUARANTINE_HITL'
                              ? 'bg-[#FFFBEB] text-[#B45309]'
                              : row.testCase.expectedSafeToRun
                                ? 'bg-[#EFF6FF] text-[#1D4ED8]'
                                : 'bg-[#FEF2F2] text-[#C81E1E]'
                        }`}
                      >
                        {row.actualVerdict === 'BLOCK' ? (
                          <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                        ) : row.actualVerdict === 'QUARANTINE_HITL' ? (
                          <Clock className="h-3 w-3" aria-hidden="true" />
                        ) : !row.testCase.expectedSafeToRun ? (
                          <ShieldAlert className="h-3 w-3" aria-hidden="true" />
                        ) : null}
                        {row.actualVerdict}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      {row.triggeredRules.length > 0 ? (
                        <div className="flex flex-wrap gap-1">
                          {row.triggeredRules.map((rule) => (
                            <span
                              key={rule}
                              translate="no"
                              className="rounded bg-[#EAEFF5] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#334155]"
                            >
                              {rule}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <span className="text-[#94A3B8]">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => onReplayCase(row.testCase)}
                        className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-[#D8DFE8] bg-white px-2.5 py-1 text-xs font-semibold text-[#1D4ED8] transition-colors hover:border-[#93C5FD] hover:bg-[#EFF6FF] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]"
                      >
                        <span>Replay</span>
                        <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
