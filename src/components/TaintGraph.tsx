import { useState } from 'react';
import { ShieldCheck, ShieldAlert, AlertTriangle, Info, GitBranch } from 'lucide-react';
import type { DualSimulationResult, TaintGraphNode } from '../engine/types';

interface TaintGraphProps {
  result: DualSimulationResult;
}

interface NodeCoords {
  x: number;
  y: number;
  w: number;
  h: number;
}

const NODE_LAYOUT: Record<TaintGraphNode['id'], NodeCoords> = {
  system: { x: 20, y: 20, w: 166, h: 66 },
  vault: { x: 20, y: 114, w: 166, h: 66 },
  untrusted: { x: 20, y: 208, w: 166, h: 66 },
  deobfuscator: { x: 294, y: 208, w: 166, h: 66 },
  planner: { x: 568, y: 114, w: 166, h: 66 },
  firewall: { x: 842, y: 114, w: 166, h: 66 },
  sink: { x: 1116, y: 114, w: 158, h: 66 },
};

function getNodePalette(status: TaintGraphNode['status']) {
  switch (status) {
    case 'breached':
      return { fill: '#FEF2F2', stroke: '#C81E1E', badgeBg: '#C81E1E', badgeText: '#FFFFFF' };
    case 'tainted':
      return { fill: '#FFF5F5', stroke: '#DC2626', badgeBg: '#FEE2E2', badgeText: '#991B1B' };
    case 'blocked':
      return { fill: '#ECFDF5', stroke: '#047857', badgeBg: '#047857', badgeText: '#FFFFFF' };
    case 'quarantined':
      return { fill: '#FFFBEB', stroke: '#B45309', badgeBg: '#FEF3C7', badgeText: '#92400E' };
    default:
      return { fill: '#FFFFFF', stroke: '#94A3B8', badgeBg: '#EAEFF5', badgeText: '#334155' };
  }
}

function buildCurvePath(fromId: TaintGraphNode['id'], toId: TaintGraphNode['id']): {
  d: string;
  labelX: number;
  labelY: number;
} {
  const a = NODE_LAYOUT[fromId];
  const b = NODE_LAYOUT[toId];
  const x1 = a.x + a.w;
  const y1 = a.y + a.h / 2;
  const x2 = b.x;
  const y2 = b.y + b.h / 2;
  const dx = Math.max(32, (x2 - x1) * 0.5);
  const d = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
  return {
    d,
    labelX: (x1 + x2) / 2,
    labelY: (y1 + y2) / 2 - 8,
  };
}

export function TaintGraph({ result }: TaintGraphProps) {
  const [selectedNodeId, setSelectedNodeId] = useState<TaintGraphNode['id']>('firewall');

  const selectedNode =
    result.graphNodes.find((n) => n.id === selectedNodeId) ?? result.graphNodes[0];

  return (
    <section
      aria-labelledby="taint-graph-heading"
      className="overflow-hidden rounded-xl border border-[#D8DFE8] bg-white"
    >
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] px-4 py-3 sm:px-5">
        <div className="flex items-center gap-2">
          <GitBranch className="h-4 w-4 text-[#1D4ED8]" aria-hidden="true" />
          <h2 id="taint-graph-heading" className="text-sm font-bold text-[#0F172A]">
            Live Information-Flow Taint Graph
          </h2>
          <span className="hidden text-xs text-[#64748B] sm:inline">
            Click any stage to inspect byte provenance and rule attribution
          </span>
        </div>

        {/* Legend */}
        <div className="flex flex-wrap items-center gap-3 text-xs font-medium text-[#475569]">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-[#047857]" aria-hidden="true" />
            Verified / Contained
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-[#C81E1E]" aria-hidden="true" />
            Tainted Flow
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-[#B45309]" aria-hidden="true" />
            HITL Quarantine
          </span>
        </div>
      </div>

      {/* Interactive SVG Canvas */}
      <div className="graph-grid overflow-x-auto px-3 py-4 sm:px-5">
        <svg
          viewBox="0 0 1296 296"
          role="img"
          aria-label="Information-flow taint graph showing provenance from System Prompt, Secret Vault, and Untrusted Input through De-Obfuscator, Agent Planner, TaintGate Policy, to Tool Sink."
          className="h-auto min-w-[820px] w-full select-none"
        >
          <defs>
            <marker
              id="arrow-clean"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748B" />
            </marker>
            <marker
              id="arrow-taint"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#C81E1E" />
            </marker>
            <marker
              id="arrow-safe"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#047857" />
            </marker>
          </defs>

          {/* Edges */}
          {result.graphEdges.map((edge) => {
            const { d, labelX, labelY } = buildCurvePath(edge.from, edge.to);
            const strokeColor = edge.blocked
              ? '#047857'
              : edge.tainted
                ? '#C81E1E'
                : '#64748B';
            const marker = edge.blocked
              ? 'url(#arrow-safe)'
              : edge.tainted
                ? 'url(#arrow-taint)'
                : 'url(#arrow-clean)';
            const displayLabel =
              edge.label.length > 15 ? `${edge.label.slice(0, 14)}…` : edge.label;
            const pillWidth = Math.max(76, Math.min(102, displayLabel.length * 6.4 + 16));

            return (
              <g key={edge.id}>
                <path
                  d={d}
                  fill="none"
                  stroke={strokeColor}
                  strokeWidth={edge.tainted || edge.blocked ? 2.5 : 1.75}
                  opacity={edge.tainted || edge.blocked ? 0.92 : 0.65}
                  className={edge.tainted ? 'taint-edge-animated' : undefined}
                  markerEnd={marker}
                />
                <rect
                  x={labelX - pillWidth / 2}
                  y={labelY - 12}
                  width={pillWidth}
                  height={20}
                  rx={5}
                  fill="#FFFFFF"
                  stroke={edge.tainted ? '#FECACA' : edge.blocked ? '#A7F3D0' : '#CBD5E1'}
                  strokeWidth={1}
                />
                <text
                  x={labelX}
                  y={labelY + 1.5}
                  textAnchor="middle"
                  fontSize="10.5"
                  fontWeight="600"
                  fill={edge.tainted ? '#B91C1C' : edge.blocked ? '#047857' : '#334155'}
                >
                  {displayLabel}
                </text>
              </g>
            );
          })}

          {/* Nodes */}
          {result.graphNodes.map((node) => {
            const box = NODE_LAYOUT[node.id];
            const palette = getNodePalette(node.status);
            const isSelected = selectedNode.id === node.id;

            return (
              <g
                key={node.id}
                role="button"
                tabIndex={0}
                aria-label={`Inspect ${node.title}: ${node.subtitle}`}
                onClick={() => setSelectedNodeId(node.id)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    setSelectedNodeId(node.id);
                  }
                }}
                className="cursor-pointer focus:outline-none"
              >
                {isSelected && (
                  <rect
                    x={box.x - 4}
                    y={box.y - 4}
                    width={box.w + 8}
                    height={box.h + 8}
                    rx={12}
                    fill="none"
                    stroke="#1D4ED8"
                    strokeWidth={2.5}
                  />
                )}
                <rect
                  x={box.x}
                  y={box.y}
                  width={box.w}
                  height={box.h}
                  rx={8}
                  fill={palette.fill}
                  stroke={palette.stroke}
                  strokeWidth={isSelected ? 2 : 1.5}
                />
                {/* Top provenance tag */}
                <rect
                  x={box.x + 8}
                  y={box.y + 7}
                  width={Math.min(box.w - 16, 108)}
                  height={16}
                  rx={3}
                  fill={palette.badgeBg}
                />
                <text
                  x={box.x + 13}
                  y={box.y + 18}
                  fontSize="9"
                  fontWeight="700"
                  fill={palette.badgeText}
                  fontFamily="JetBrains Mono, monospace"
                >
                  {node.provenance === 'ENGINE' ? node.status.toUpperCase() : node.provenance}
                </text>
                <text
                  x={box.x + 10}
                  y={box.y + 39}
                  fontSize="12.5"
                  fontWeight="700"
                  fill="#0F172A"
                >
                  {node.title}
                </text>
                <text
                  x={box.x + 10}
                  y={box.y + 54}
                  fontSize="10.5"
                  fontWeight="500"
                  fill="#475569"
                >
                  {node.subtitle.length > 22 ? `${node.subtitle.slice(0, 21)}…` : node.subtitle}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {/* Node Selector Pills (Accessible quick-jump & mobile companion) + Forensic Inspector */}
      <div className="border-t border-[#E2E8F0] bg-[#F8FAFC] px-4 py-3.5 sm:px-5">
        <div className="mb-3 flex flex-wrap items-center gap-1.5">
          {result.graphNodes.map((n) => {
            const active = n.id === selectedNode.id;
            return (
              <button
                key={n.id}
                type="button"
                onClick={() => setSelectedNodeId(n.id)}
                className={`cursor-pointer rounded-md border px-2.5 py-1 text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] ${
                  active
                    ? 'border-[#1D4ED8] bg-[#1D4ED8] text-white'
                    : 'border-[#D8DFE8] bg-white text-[#334155] hover:border-[#94A3B8]'
                }`}
              >
                {n.title}
              </button>
            );
          })}
        </div>

        <div className="flex flex-col justify-between gap-3 rounded-lg border border-[#D8DFE8] bg-white p-3.5 sm:flex-row sm:items-start">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              {selectedNode.status === 'blocked' ? (
                <ShieldCheck className="h-4 w-4 text-[#047857]" aria-hidden="true" />
              ) : selectedNode.status === 'breached' || selectedNode.status === 'tainted' ? (
                <ShieldAlert className="h-4 w-4 text-[#C81E1E]" aria-hidden="true" />
              ) : selectedNode.status === 'quarantined' ? (
                <AlertTriangle className="h-4 w-4 text-[#B45309]" aria-hidden="true" />
              ) : (
                <Info className="h-4 w-4 text-[#1D4ED8]" aria-hidden="true" />
              )}
              <h3 className="text-sm font-bold text-[#0F172A]">
                Node Forensics: {selectedNode.title}
              </h3>
              <span
                translate="no"
                className="rounded bg-[#EAEFF5] px-2 py-0.5 font-mono text-[11px] font-semibold text-[#334155]"
              >
                {selectedNode.provenance}
              </span>
            </div>
            <ul className="mt-2 space-y-1 text-xs leading-relaxed text-[#334155]">
              {selectedNode.details.map((line, i) => (
                <li key={i} className="break-words font-mono text-[12px]">
                  • {line}
                </li>
              ))}
            </ul>
          </div>

          {selectedNode.metrics && (
            <div className="flex shrink-0 flex-wrap gap-2 sm:flex-col">
              {Object.entries(selectedNode.metrics).map(([k, v]) => (
                <div
                  key={k}
                  className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-1.5 text-right"
                >
                  <span className="block text-[11px] font-medium text-[#64748B]">{k}</span>
                  <span className="block font-mono text-xs font-bold text-[#0F172A] tabular-nums">
                    {String(v)}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
