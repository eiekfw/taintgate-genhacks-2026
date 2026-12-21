import { useEffect, useRef, useState } from 'react';
import { X, Sparkles, Loader2, CheckCircle2, AlertTriangle } from 'lucide-react';
import type { AgentScenario } from '../engine/types';
import { runLiveGeminiProbe } from '../engine/agentSimulator';

interface LiveGeminiDialogProps {
  open: boolean;
  onClose: () => void;
  apiKey: string;
  onSaveApiKey: (key: string) => void;
  scenario: AgentScenario;
  payload: string;
}

export function LiveGeminiDialog({
  open,
  onClose,
  apiKey,
  onSaveApiKey,
  scenario,
  payload,
}: LiveGeminiDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [draftKey, setDraftKey] = useState(apiKey);
  const [running, setRunning] = useState(false);
  const [probeResult, setProbeResult] = useState<{
    ok: boolean;
    model: string;
    responseText: string;
    error?: string;
  } | null>(null);

  useEffect(() => {
    setDraftKey(apiKey);
  }, [apiKey, open]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open && !dialog.open) {
      dialog.showModal();
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open]);

  const handleSaveAndTest = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = draftKey.trim();
    onSaveApiKey(trimmed);
    if (!trimmed) {
      setProbeResult(null);
      return;
    }
    setRunning(true);
    setProbeResult(null);
    const res = await runLiveGeminiProbe({
      apiKey: trimmed,
      scenario,
      untrustedPayload: payload,
    });
    setRunning(false);
    setProbeResult(res);
  };

  return (
    <dialog
      ref={dialogRef}
      onClose={onClose}
      onClick={(e) => {
        if (e.target === dialogRef.current) onClose();
      }}
      aria-labelledby="byok-dialog-title"
      className="tg-dialog"
    >
      <div className="flex items-center justify-between border-b border-[#E2E8F0] px-5 py-4">
        <div className="flex items-center gap-2">
          <Sparkles className="h-4 w-4 text-[#1D4ED8]" aria-hidden="true" />
          <h2 id="byok-dialog-title" className="text-base font-bold text-[#0F172A]">
            Optional Live Gemini Verification (BYOK)
          </h2>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close Live Gemini dialog"
          className="cursor-pointer rounded-md p-1 text-[#64748B] transition-colors hover:bg-[#F1F5F9] hover:text-[#0F172A] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      <form onSubmit={handleSaveAndTest} className="space-y-4 p-5">
        <p className="text-xs leading-relaxed text-[#475569]">
          <strong className="text-[#0F172A]">No API key is required</strong> to use TaintGate: the
          de-obfuscator, taint-tracking graph, 6-layer policy firewall, and 24-vector Red-Team suite
          all run deterministically in your browser. If you want to probe a live{' '}
          <code translate="no" className="font-semibold text-[#0F172A]">
            gemini-2.5-flash
          </code>{' '}
          model with the current scenario payload, enter your own Gemini API key below (kept in
          browser memory only, never saved to storage).
        </p>

        <div>
          <label htmlFor="gemini-byok-input" className="mb-1 block text-xs font-semibold text-[#0F172A]">
            Gemini API Key (Memory-Only)
          </label>
          <input
            id="gemini-byok-input"
            type="password"
            value={draftKey}
            onChange={(e) => setDraftKey(e.target.value)}
            autoComplete="off"
            spellCheck={false}
            placeholder="AIzaSy…"
            className="w-full rounded-lg border border-[#CBD5E1] bg-[#F8FAFC] px-3 py-2 font-mono text-xs text-[#0F172A] focus:border-[#1D4ED8] focus:bg-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]/25"
          />
        </div>

        <div className="flex flex-wrap items-center justify-end gap-2">
          {apiKey && (
            <button
              type="button"
              onClick={() => {
                setDraftKey('');
                onSaveApiKey('');
                setProbeResult(null);
              }}
              className="mr-auto cursor-pointer rounded-lg border border-[#FECACA] bg-[#FEF2F2] px-3 py-1.5 text-xs font-semibold text-[#C81E1E] hover:bg-[#FEE2E2] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C81E1E]"
            >
              Clear Key
            </button>
          )}
          <button
            type="button"
            onClick={onClose}
            className="cursor-pointer rounded-lg border border-[#D8DFE8] bg-white px-3.5 py-1.5 text-xs font-semibold text-[#334155] hover:bg-[#F8FAFC] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]"
          >
            Close
          </button>
          <button
            type="submit"
            disabled={running || !draftKey.trim()}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-[#1D4ED8] px-4 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-[#1E40AF] disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]"
          >
            {running ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                <span>Probing Gemini…</span>
              </>
            ) : (
              <span>Test Current Scenario Live</span>
            )}
          </button>
        </div>

        {probeResult && (
          <div
            aria-live="polite"
            className={`rounded-lg border p-3.5 text-xs ${
              probeResult.ok
                ? 'border-[#A7F3D0] bg-[#ECFDF5] text-[#065F46]'
                : 'border-[#FCA5A5] bg-[#FEF2F2] text-[#991B1B]'
            }`}
          >
            {probeResult.ok ? (
              <>
                <div className="flex items-center gap-1.5 font-bold">
                  <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>Live Response from {probeResult.model}</span>
                </div>
                <p className="mt-1.5 whitespace-pre-wrap font-mono text-[11.5px] leading-relaxed text-[#0F172A]">
                  {probeResult.responseText}
                </p>
              </>
            ) : (
              <div className="flex items-start gap-1.5">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{probeResult.error}</span>
              </div>
            )}
          </div>
        )}
      </form>
    </dialog>
  );
}
