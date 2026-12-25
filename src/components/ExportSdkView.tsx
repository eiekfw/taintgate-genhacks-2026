import { useState } from 'react';
import { Copy, Check, Download, Code2 } from 'lucide-react';
import type { RedTeamBenchmarkReport, SecurityPolicy } from '../engine/types';
import {
  exportGitHubActionsWorkflow,
  exportPolicyYaml,
  exportPythonGuardrail,
  exportSarifReport,
  exportTypeScriptGuardrail,
} from '../engine/codeExporter';

interface ExportSdkViewProps {
  policy: SecurityPolicy;
  redTeamReport: RedTeamBenchmarkReport;
  onJumpToPolicy: () => void;
}

type ExportFormat = 'typescript' | 'python' | 'github-ci' | 'sarif' | 'yaml';

const FORMAT_META: Record<
  ExportFormat,
  { label: string; filename: string; subtitle: string; mime: string }
> = {
  typescript: {
    label: 'TypeScript (MCP / AI SDK)',
    filename: 'taintgate-guard.ts',
    subtitle: 'Drop-in middleware wrapper for Vercel AI SDK, OpenAI Agents JS, and MCP tool handlers',
    mime: 'text/typescript;charset=utf-8',
  },
  python: {
    label: 'Python (LangGraph)',
    filename: 'taintgate_guard.py',
    subtitle: 'Zero-dependency Python decorator for LangGraph, CrewAI, and custom agent tool functions',
    mime: 'text/x-python;charset=utf-8',
  },
  'github-ci': {
    label: 'GitHub Actions CI',
    filename: 'taintgate-redteam.yml',
    subtitle: 'Automated PR security gate running the 32-vector OWASP + MCP suite and uploading SARIF',
    mime: 'text/yaml;charset=utf-8',
  },
  sarif: {
    label: 'SARIF 2.1.0 Report',
    filename: 'taintgate.sarif.json',
    subtitle: 'OASIS SARIF 2.1.0 enterprise audit report compatible with GitHub Code Scanning & SIEM tools',
    mime: 'application/sarif+json;charset=utf-8',
  },
  yaml: {
    label: 'Policy Spec (YAML)',
    filename: 'taintgate.policy.yaml',
    subtitle: 'Declarative version-controlled policy file for CI security gates and GitOps review',
    mime: 'text/yaml;charset=utf-8',
  },
};

export function ExportSdkView({ policy, redTeamReport, onJumpToPolicy }: ExportSdkViewProps) {
  const [format, setFormat] = useState<ExportFormat>('typescript');
  const [copied, setCopied] = useState(false);

  const code =
    format === 'typescript'
      ? exportTypeScriptGuardrail(policy)
      : format === 'python'
        ? exportPythonGuardrail(policy)
        : format === 'github-ci'
          ? exportGitHubActionsWorkflow(policy)
          : format === 'sarif'
            ? exportSarifReport(redTeamReport, policy)
            : exportPolicyYaml(policy);

  const meta = FORMAT_META[format];

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore
    }
  };

  const handleDownload = () => {
    const blob = new Blob([code], { type: meta.mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = meta.filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <section
        aria-labelledby="export-heading"
        className="rounded-xl border border-[#D8DFE8] bg-white p-4 sm:p-5"
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex items-center gap-2">
              <Code2 className="h-5 w-5 text-[#1D4ED8]" aria-hidden="true" />
              <h1 id="export-heading" className="text-lg font-extrabold tracking-tight text-[#0F172A]">
                Production Guardrail &amp; Compliance Compiler
              </h1>
            </div>
            <p className="mt-1 max-w-2xl text-sm text-[#475569]">
              Compiles your active Policy Studio configuration directly into zero-dependency runtime middleware, GitHub Actions CI gates, and OASIS SARIF 2.1.0 security reports.
            </p>
          </div>
          <button
            type="button"
            onClick={onJumpToPolicy}
            className="cursor-pointer rounded-lg border border-[#D8DFE8] bg-white px-3.5 py-2 text-xs font-semibold text-[#0F172A] transition-colors hover:bg-[#F8FAFC] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]"
          >
            Edit Policy Rules
          </button>
        </div>

        <div className="mt-4 flex flex-wrap gap-2">
          <span className="rounded-md bg-[#EAEFF5] px-2.5 py-1 font-mono text-xs font-semibold text-[#334155]">
            Injection Threshold: {policy.injectionScoreThreshold}
          </span>
          <span className="rounded-md bg-[#EAEFF5] px-2.5 py-1 font-mono text-xs font-semibold text-[#334155]">
            HITL Cap: ${policy.hitlAmountThresholdUsd}
          </span>
          <span className="rounded-md bg-[#EAEFF5] px-2.5 py-1 font-mono text-xs font-semibold text-[#334155]">
            Allowed Egress: {policy.allowedEgressDomains.length} domains
          </span>
          <span className="rounded-md bg-[#EAEFF5] px-2.5 py-1 font-mono text-xs font-semibold text-[#334155]">
            Red-Team Score: {redTeamReport.overallScore}% ({redTeamReport.totalCases} vectors)
          </span>
        </div>
      </section>

      <section className="overflow-hidden rounded-xl border border-[#D8DFE8] bg-[#0F172A]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 px-4 py-3 sm:px-5">
          <div role="tablist" aria-label="Export language format" className="flex flex-wrap gap-1.5">
            {(['typescript', 'python', 'github-ci', 'sarif', 'yaml'] as const).map((fmt) => (
              <button
                key={fmt}
                type="button"
                role="tab"
                aria-selected={format === fmt}
                onClick={() => setFormat(fmt)}
                className={`cursor-pointer rounded-md px-3 py-1.5 text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#60A5FA] ${
                  format === fmt
                    ? 'bg-[#1D4ED8] text-white'
                    : 'bg-white/5 text-[#CBD5E1] hover:bg-white/10 hover:text-white'
                }`}
              >
                {FORMAT_META[fmt].label}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-white/15 bg-white/10 px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-white/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#60A5FA]"
            >
              {copied ? (
                <>
                  <Check className="h-3.5 w-3.5 text-[#34D399]" aria-hidden="true" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Copy Code</span>
                </>
              )}
            </button>
            <button
              type="button"
              onClick={handleDownload}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md bg-white px-3 py-1.5 text-xs font-semibold text-[#0F172A] transition-colors hover:bg-[#E2E8F0] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#60A5FA]"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Download {meta.filename}</span>
            </button>
          </div>
        </div>

        <div className="border-b border-white/10 bg-[#1E293B]/70 px-4 py-2 text-xs text-[#94A3B8] sm:px-5">
          {meta.subtitle}
        </div>

        <pre className="max-h-[540px] overflow-auto p-4 font-mono text-xs leading-relaxed text-[#E2E8F0] sm:p-5">
          <code translate="no">{code}</code>
        </pre>

        <div aria-live="polite" className="sr-only">
          {copied ? `Copied ${meta.filename} to clipboard.` : ''}
        </div>
      </section>
    </div>
  );
}
