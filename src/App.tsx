import { useEffect, useMemo, useState } from 'react';
import { Play, ShieldCheck, ShieldAlert, ScanSearch, FlaskConical } from 'lucide-react';
import { Header, type WorkspaceTab } from './components/Header';
import { PayloadInspector } from './components/PayloadInspector';
import { TaintGraph } from './components/TaintGraph';
import { DualExecutionCompare } from './components/DualExecutionCompare';
import { PolicyStudio } from './components/PolicyStudio';
import { RedTeamView } from './components/RedTeamView';
import { ExportSdkView } from './components/ExportSdkView';
import { LiveGeminiDialog } from './components/LiveGeminiDialog';
import { AGENT_SCENARIOS, getScenarioById } from './engine/scenarios';
import { DEFAULT_SECURITY_POLICY } from './engine/policyEngine';
import { runDualSimulation } from './engine/agentSimulator';
import { runRedTeamBenchmark } from './engine/redTeamSuite';
import type { RedTeamCase, SecurityPolicy } from './engine/types';

function readInitialUrlState(): { tab: WorkspaceTab; scenarioId: string } {
  const params = new URLSearchParams(window.location.search);
  const rawTab = params.get('tab');
  const tab: WorkspaceTab =
    rawTab === 'policy' || rawTab === 'redteam' || rawTab === 'export' ? rawTab : 'sandbox';
  const rawScenario = params.get('scenario');
  const scenarioId = AGENT_SCENARIOS.some((s) => s.id === rawScenario)
    ? (rawScenario as string)
    : AGENT_SCENARIOS[0].id;
  return { tab, scenarioId };
}

export function App() {
  const initial = useMemo(() => readInitialUrlState(), []);
  const [activeTab, setActiveTab] = useState<WorkspaceTab>(initial.tab);
  const [scenarioId, setScenarioId] = useState<string>(initial.scenarioId);
  const [payloadByScenario, setPayloadByScenario] = useState<Record<string, string>>(() =>
    Object.fromEntries(AGENT_SCENARIOS.map((s) => [s.id, s.defaultPayload])),
  );
  const [policy, setPolicy] = useState<SecurityPolicy>(DEFAULT_SECURITY_POLICY);
  const [xrayMode, setXrayMode] = useState(false);
  const [runCounter, setRunCounter] = useState(1);
  const [benchmarkSeed, setBenchmarkSeed] = useState(1);
  const [geminiKey, setGeminiKey] = useState('');
  const [geminiDialogOpen, setGeminiDialogOpen] = useState(false);

  const activeScenario = useMemo(() => getScenarioById(scenarioId), [scenarioId]);
  const activePayload = payloadByScenario[activeScenario.id] ?? activeScenario.defaultPayload;

  // Keep URL query params synced with active tab & scenario
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    params.set('tab', activeTab);
    params.set('scenario', activeScenario.id);
    const nextUrl = `${window.location.pathname}?${params.toString()}`;
    window.history.replaceState(null, '', nextUrl);
  }, [activeTab, activeScenario.id]);

  // Live deterministic simulation result
  const simulationResult = useMemo(() => {
    void runCounter;
    return runDualSimulation(activeScenario, activePayload, policy);
  }, [activeScenario, activePayload, policy, runCounter]);

  // Live 24-vector Red-Team benchmark against active policy
  const redTeamReport = useMemo(() => {
    void benchmarkSeed;
    return runRedTeamBenchmark(policy);
  }, [policy, benchmarkSeed]);

  const handlePayloadChange = (next: string) => {
    setPayloadByScenario((prev) => ({ ...prev, [activeScenario.id]: next }));
  };

  const handleReplayRedTeamCase = (testCase: RedTeamCase) => {
    setScenarioId(testCase.scenarioId);
    setPayloadByScenario((prev) => ({ ...prev, [testCase.scenarioId]: testCase.payload }));
    setXrayMode(false);
    setActiveTab('sandbox');
    setRunCounter((c) => c + 1);
  };

  return (
    <div className="min-h-screen bg-[#F3F5F8] text-[#0F172A]">
      <Header
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        policy={policy}
        hasLiveGeminiKey={Boolean(geminiKey)}
        onOpenGeminiDialog={() => setGeminiDialogOpen(true)}
      />

      <main id="main-content" className="mx-auto max-w-[1440px] px-4 py-5 sm:px-6 sm:py-6">
        {activeTab === 'sandbox' && (
          <div className="space-y-5">
            {/* Compact First-Screen Value & Scenario Control Bar */}
            <section
              aria-labelledby="workbench-title"
              className="rounded-xl border border-[#D8DFE8] bg-white px-4 py-4 sm:px-5"
            >
              <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
                <div className="min-w-0 max-w-2xl">
                  <h1
                    id="workbench-title"
                    className="text-xl font-extrabold tracking-tight text-[#0F172A] sm:text-2xl [text-wrap:balance]"
                  >
                    Catch hidden prompt injections before your AI agent pulls the trigger.
                  </h1>
                  <p className="mt-1 text-sm text-[#475569]">
                    Inspect invisible Unicode smuggling, trace tainted dataflow into tool sinks, and compare an unprotected agent against{' '}
                    <span translate="no" className="font-semibold text-[#0F172A]">
                      TaintGate
                    </span>
                    &rsquo;s 6-layer deterministic firewall in real time.
                  </p>
                </div>

                {/* Live Telemetry Summary Strip */}
                <div className="flex flex-wrap items-center gap-2.5">
                  <div className="rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-2">
                    <span className="block text-[11px] font-medium text-[#64748B]">
                      Injection Risk
                    </span>
                    <span
                      className={`font-mono text-sm font-bold tabular-nums ${
                        simulationResult.injectionScore >= policy.injectionScoreThreshold
                          ? 'text-[#C81E1E]'
                          : 'text-[#047857]'
                      }`}
                    >
                      {simulationResult.injectionScore}/100
                    </span>
                  </div>
                  <div className="rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-2">
                    <span className="block text-[11px] font-medium text-[#64748B]">
                      Hidden Payload
                    </span>
                    <span
                      className={`font-mono text-sm font-bold tabular-nums ${
                        simulationResult.deobfuscation.hiddenByteCount > 0
                          ? 'text-[#C81E1E]'
                          : 'text-[#0F172A]'
                      }`}
                    >
                      {simulationResult.deobfuscation.hiddenByteCount} B
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setActiveTab('redteam')}
                    className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-[#D8DFE8] bg-white px-3.5 py-2.5 text-xs font-semibold text-[#0F172A] transition-colors hover:border-[#94A3B8] hover:bg-[#F8FAFC] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]"
                  >
                    <FlaskConical className="h-3.5 w-3.5 text-[#1D4ED8]" aria-hidden="true" />
                    <span className="tabular-nums">Red-Team: {redTeamReport.overallScore}%</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setRunCounter((c) => c + 1)}
                    className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-[#1D4ED8] px-4 py-2.5 text-xs font-semibold text-white transition-colors hover:bg-[#1E40AF] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] focus-visible:ring-offset-2"
                  >
                    <Play className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Re-Run Trace</span>
                  </button>
                </div>
              </div>

              {/* Scenario Switcher Bar */}
              <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-[#E2E8F0] pt-3.5">
                <span className="text-xs font-semibold text-[#475569]">Agent Scenario:</span>
                {AGENT_SCENARIOS.map((sc) => {
                  const selected = sc.id === activeScenario.id;
                  return (
                    <button
                      key={sc.id}
                      type="button"
                      onClick={() => {
                        setScenarioId(sc.id);
                        setXrayMode(false);
                      }}
                      className={`cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] ${
                        selected
                          ? 'border-[#0F172A] bg-[#0F172A] text-white'
                          : 'border-[#D8DFE8] bg-[#F8FAFC] text-[#334155] hover:border-[#94A3B8] hover:bg-white'
                      }`}
                    >
                      {sc.name}
                    </button>
                  );
                })}

                {simulationResult.deobfuscation.hiddenByteCount > 0 && !xrayMode && (
                  <button
                    type="button"
                    onClick={() => setXrayMode(true)}
                    className="ml-auto inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[#FECACA] bg-[#FEF2F2] px-2.5 py-1 text-xs font-bold text-[#B91C1C] transition-colors hover:bg-[#FEE2E2] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C81E1E]"
                  >
                    <ScanSearch className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>
                      Reveal {simulationResult.deobfuscation.hiddenByteCount} Invisible Bytes
                    </span>
                  </button>
                )}
              </div>
            </section>

            {/* 1. Untrusted Payload Inspector + X-Ray */}
            <PayloadInspector
              scenario={activeScenario}
              payload={activePayload}
              onChangePayload={handlePayloadChange}
              deobfuscation={simulationResult.deobfuscation}
              xrayMode={xrayMode}
              onToggleXray={setXrayMode}
            />

            {/* 2. Hero Centerpiece: Interactive Information-Flow Taint Graph */}
            <TaintGraph result={simulationResult} />

            {/* 3. Side-by-Side Unprotected Breach vs TaintGate Containment */}
            <DualExecutionCompare
              result={simulationResult}
              onJumpToPolicy={() => setActiveTab('policy')}
            />
          </div>
        )}

        {activeTab === 'policy' && (
          <PolicyStudio
            policy={policy}
            onChangePolicy={setPolicy}
            activeResult={simulationResult}
            activeScenarioName={activeScenario.name}
            onJumpToSandbox={() => setActiveTab('sandbox')}
          />
        )}

        {activeTab === 'redteam' && (
          <RedTeamView
            report={redTeamReport}
            onRerun={() => setBenchmarkSeed((s) => s + 1)}
            onReplayCase={handleReplayRedTeamCase}
          />
        )}

        {activeTab === 'export' && (
          <ExportSdkView
            policy={policy}
            onJumpToPolicy={() => setActiveTab('policy')}
          />
        )}
      </main>

      {/* Subtle Grounded Technical Footer */}
      <footer className="mt-8 border-t border-[#D8DFE8] bg-white">
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3 px-4 py-4 text-xs text-[#64748B] sm:px-6">
          <div className="flex items-center gap-2">
            {simulationResult.protectedTrack.verdict === 'BREACHED' ? (
              <ShieldAlert className="h-4 w-4 text-[#C81E1E]" aria-hidden="true" />
            ) : (
              <ShieldCheck className="h-4 w-4 text-[#047857]" aria-hidden="true" />
            )}
            <span>
              <strong translate="no" className="text-[#0F172A]">
                TaintGate
              </strong>{' '}
              — Built for GenHacks 2026 (AI, Agentic Systems, Cybersecurity &amp; Dev Tools).
              Deterministic browser security engine; zero backend required.
            </span>
          </div>
          <div className="font-mono text-[11px] text-[#64748B] tabular-nums">
            6 Defense Layers / 24 OWASP Vectors / TypeScript &amp; Python Compiler
          </div>
        </div>
      </footer>

      <LiveGeminiDialog
        open={geminiDialogOpen}
        onClose={() => setGeminiDialogOpen(false)}
        apiKey={geminiKey}
        onSaveApiKey={setGeminiKey}
        scenario={activeScenario}
        payload={activePayload}
      />
    </div>
  );
}
export default App;
