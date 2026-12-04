"use client";

import { Clock, Lock, ShieldAlert, ShieldCheck, Siren } from "lucide-react";
import type { DashboardSummaryMetrics } from "@/types/security";

export function MetricsStrip({
  metrics,
  onJumpApprovals,
}: {
  metrics: DashboardSummaryMetrics | null;
  onJumpApprovals: () => void;
}) {
  const m = metrics ?? {
    total_events: 0,
    blocked_or_decoy_count: 0,
    pending_approvals: 0,
    atee_suspensions: 0,
    dtde_decoys_delivered: 0,
    allow_count: 0,
    deny_count: 0,
    require_approval_count: 0,
    deny_with_decoy_count: 0,
    latency_p50_ms: 0,
    latency_p95_ms: 0,
    redaction_coverage_pct: 100,
  };

  return (
    <section className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
      <div className="panel-steel p-3.5">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-bold uppercase tracking-wider text-[#17191C]/75">
            Audited Events
          </span>
          <ShieldCheck className="h-4 w-4 text-[#17191C]" />
        </div>
        <div className="mt-2 flex items-baseline gap-2">
          <span className="text-2xl font-bold text-[#17191C] font-mono-tech">{m.total_events}</span>
          <span className="text-[11px] font-semibold text-[#17191C]/75 font-mono-tech">
            {m.redaction_coverage_pct}% REDACTED
          </span>
        </div>
      </div>

      <div className="panel-steel p-3.5">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-bold uppercase tracking-wider text-[#17191C]/75">
            Blocked / Decoyed
          </span>
          <ShieldAlert className="h-4 w-4 text-[#FF4B32]" />
        </div>
        <div className="mt-2 flex items-baseline gap-2">
          <span className="text-2xl font-bold text-[#17191C] font-mono-tech">
            {m.blocked_or_decoy_count}
          </span>
          <span className="bg-[#17191C] px-1.5 py-0.5 text-[10px] font-bold text-[#FF4B32] font-mono-tech">
            DTDE: {m.dtde_decoys_delivered}
          </span>
        </div>
      </div>

      <button
        type="button"
        onClick={onJumpApprovals}
        className="panel-steel p-3.5 text-left transition-transform hover:-translate-y-0.5"
      >
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-bold uppercase tracking-wider text-[#17191C]/75">
            Pending Approvals
          </span>
          <Lock className="h-4 w-4 text-[#FF4B32]" />
        </div>
        <div className="mt-2 flex items-baseline justify-between">
          <span className="text-2xl font-bold text-[#17191C] font-mono-tech">
            {m.pending_approvals}
          </span>
          <span className="border border-[#17191C] bg-[#FF4B32] px-1.5 py-0.5 text-[10px] font-bold text-[#17191C] font-mono-tech">
            OPEN INBOX &rarr;
          </span>
        </div>
      </button>

      <div className="panel-steel p-3.5">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-bold uppercase tracking-wider text-[#17191C]/75">
            ATEE Suspensions
          </span>
          <Siren className="h-4 w-4 text-[#FF4B32]" />
        </div>
        <div className="mt-2 flex items-baseline gap-2">
          <span className="text-2xl font-bold text-[#17191C] font-mono-tech">
            {m.atee_suspensions}
          </span>
          <span className="text-[11px] font-semibold text-[#17191C]/75 font-mono-tech">
            ACTIVE CONTAINMENT
          </span>
        </div>
      </div>

      <div className="panel-steel p-3.5">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-bold uppercase tracking-wider text-[#17191C]/75">
            Gateway Latency
          </span>
          <Clock className="h-4 w-4 text-[#17191C]" />
        </div>
        <div className="mt-2 flex items-baseline gap-2 font-mono-tech">
          <span className="text-2xl font-bold text-[#17191C]">{m.latency_p50_ms}ms</span>
          <span className="text-[11px] font-semibold text-[#17191C]/80">
            p95: {m.latency_p95_ms}ms
          </span>
        </div>
      </div>
    </section>
  );
}
