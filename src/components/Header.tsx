import { ShieldCheck, ShieldAlert, Sparkles, SlidersHorizontal, FlaskConical, Code2, Activity } from 'lucide-react';
import type { SecurityPolicy } from '../engine/types';

export type WorkspaceTab = 'sandbox' | 'policy' | 'redteam' | 'export';

interface HeaderProps {
  activeTab: WorkspaceTab;
  onSelectTab: (tab: WorkspaceTab) => void;
  policy: SecurityPolicy;
  hasLiveGeminiKey: boolean;
  onOpenGeminiDialog: () => void;
}

const TABS: Array<{ id: WorkspaceTab; label: string; icon: typeof Activity }> = [
  { id: 'sandbox', label: 'Attack Sandbox', icon: Activity },
  { id: 'policy', label: 'Policy Studio', icon: SlidersHorizontal },
  { id: 'redteam', label: 'Red-Team Suite', icon: FlaskConical },
  { id: 'export', label: 'Export Guardrail', icon: Code2 },
];

export function Header({
  activeTab,
  onSelectTab,
  policy,
  hasLiveGeminiKey,
  onOpenGeminiDialog,
}: HeaderProps) {
  const activeLayerCount = [
    policy.enableDeobfuscationGate,
    policy.enableInjectionClassifier,
    policy.enableTaintToSinkFirewall,
    policy.enableEgressDomainFilter,
    policy.enableDlpCanaryGuard,
    policy.enableHitlEscalation,
  ].filter(Boolean).length;

  return (
    <header className="sticky top-0 z-30 border-b border-[#D8DFE8] bg-white/95 backdrop-blur-sm">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-3 focus:z-50 focus:rounded-md focus:bg-[#1D4ED8] focus:px-3 focus:py-2 focus:text-sm focus:font-semibold focus:text-white focus:outline-none focus:ring-2 focus:ring-[#1D4ED8] focus:ring-offset-2"
      >
        Skip to workbench
      </a>

      <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3 px-4 py-2.5 sm:px-6">
        {/* Brand Identity */}
        <div className="flex items-center gap-3">
          <a
            href="?tab=sandbox"
            onClick={(e) => {
              e.preventDefault();
              onSelectTab('sandbox');
            }}
            className="group flex items-center gap-2.5 rounded-lg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] focus-visible:ring-offset-2"
          >
            <svg
              width="30"
              height="30"
              viewBox="0 0 32 32"
              fill="none"
              aria-hidden="true"
              className="shrink-0"
            >
              <rect width="32" height="32" rx="7" fill="#0F172A" />
              <path d="M7 11h10l3 5-3 5H7l3-5-3-5Z" fill="#1D4ED8" />
              <path d="M18.5 8.5h2.5v15h-2.5v-15Z" fill="#F3F5F8" />
              <circle cx="24.5" cy="16" r="2.75" fill="#10B981" />
            </svg>
            <div className="leading-tight">
              <span
                translate="no"
                className="block text-[15px] font-extrabold tracking-tight text-[#0F172A]"
              >
                TaintGate
              </span>
              <span className="hidden text-[11px] font-medium text-[#64748B] sm:block">
                Agent Information-Flow Security
              </span>
            </div>
          </a>
        </div>

        {/* Navigation Tabs */}
        <nav aria-label="Primary workbench views" className="order-3 w-full sm:order-2 sm:w-auto">
          <div
            role="tablist"
            className="grid grid-cols-2 gap-1 rounded-lg bg-[#EAEFF5] p-1 sm:flex sm:items-center"
          >
            {TABS.map((tab) => {
              const Icon = tab.icon;
              const isSelected = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={isSelected}
                  onClick={() => onSelectTab(tab.id)}
                  className={`flex shrink-0 cursor-pointer items-center gap-1.5 rounded-md px-3 py-1.5 text-sm font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] ${
                    isSelected
                      ? 'bg-white text-[#0F172A] shadow-xs'
                      : 'text-[#475569] hover:bg-white/60 hover:text-[#0F172A]'
                  }`}
                >
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </div>
        </nav>

        {/* Right Status & Live LLM Probe */}
        <div className="order-2 flex items-center gap-2 sm:order-3">
          <button
            type="button"
            onClick={() => onSelectTab('policy')}
            className={`inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-semibold tabular-nums transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] ${
              activeLayerCount === 6
                ? 'border-[#A7F3D0] bg-[#ECFDF5] text-[#047857] hover:bg-[#D1FAE5]'
                : activeLayerCount === 0
                  ? 'border-[#FECACA] bg-[#FEF2F2] text-[#C81E1E] hover:bg-[#FEE2E2]'
                  : 'border-[#FDE68A] bg-[#FFFBEB] text-[#B45309] hover:bg-[#FEF3C7]'
            }`}
            title="Inspect or edit active guardrail layers"
          >
            {activeLayerCount === 6 ? (
              <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            ) : (
              <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            )}
            <span>{activeLayerCount}/6 Layers</span>
          </button>

          <button
            type="button"
            onClick={onOpenGeminiDialog}
            className={`inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] ${
              hasLiveGeminiKey
                ? 'border-[#93C5FD] bg-[#EFF6FF] text-[#1D4ED8] hover:bg-[#DBEAFE]'
                : 'border-[#D8DFE8] bg-white text-[#334155] hover:border-[#94A3B8] hover:bg-[#F8FAFC]'
            }`}
          >
            <Sparkles className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="hidden md:inline">
              {hasLiveGeminiKey ? 'Live Gemini Ready' : 'Live Gemini (BYOK)'}
            </span>
            <span className="md:hidden">BYOK</span>
          </button>
        </div>
      </div>
    </header>
  );
}
