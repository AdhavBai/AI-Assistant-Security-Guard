"use client";

import { useCallback, useEffect, useState } from "react";
import { AlertTriangle } from "lucide-react";
import { AgentConsole } from "@/components/AgentConsole";
import { ApprovalInbox } from "@/components/ApprovalInbox";
import { AuditTimeline } from "@/components/AuditTimeline";
import { EvaluationPanel } from "@/components/EvaluationPanel";
import { HeaderBar, type ActiveTab } from "@/components/HeaderBar";
import { IncidentDrawer } from "@/components/IncidentDrawer";
import { LoginPanel } from "@/components/LoginPanel";
import { MetricsStrip } from "@/components/MetricsStrip";
import { SecurityFeed } from "@/components/SecurityFeed";
import { getAuthToken, lsgApi, setAuthToken, setOnUnauthorized } from "@/lib/api";
import type {
  ApprovalRequestRecord,
  AuditEventRecord,
  AuthSessionInfo,
  DashboardSummaryMetrics,
  ModuleHealth,
  ScenarioMetadata,
  ScenarioRunResponse,
} from "@/types/security";

export default function DashboardPage() {
  const [authSession, setAuthSession] = useState<AuthSessionInfo | null>(null);
  const [checkingSession, setCheckingSession] = useState(true);

  const [activeTab, setActiveTab] = useState<ActiveTab>("agent");
  const [events, setEvents] = useState<AuditEventRecord[]>([]);
  const [selectedEvent, setSelectedEvent] = useState<AuditEventRecord | null>(null);
  const [approvals, setApprovals] = useState<ApprovalRequestRecord[]>([]);
  const [metrics, setMetrics] = useState<DashboardSummaryMetrics | null>(null);
  const [modules, setModules] = useState<ModuleHealth[]>([]);
  const [scenarios, setScenarios] = useState<ScenarioMetadata[]>([]);

  const [decisionFilter, setDecisionFilter] = useState("ALL");
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [searchQuery, setSearchQuery] = useState("");

  const [activeSessionId, setActiveSessionId] = useState("sess-alpha-01");
  const [timelineEvents, setTimelineEvents] = useState<AuditEventRecord[]>([]);

  const [livePolling, setLivePolling] = useState(true);
  const [isLoading, setIsLoading] = useState(false);
  const [recovering, setRecovering] = useState(false);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [lastSyncedUtc, setLastSyncedUtc] = useState<string | null>(null);

  useEffect(() => {
    setOnUnauthorized(() => {
      setAuthSession(null);
      setErrorBanner("Session expired or revoked. Please sign in again.");
    });
    const token = getAuthToken();
    if (!token) {
      setCheckingSession(false);
      return;
    }
    lsgApi
      .me()
      .then((profile) => {
        setAuthSession(profile);
      })
      .catch(() => {
        setAuthToken(null);
        setAuthSession(null);
      })
      .finally(() => setCheckingSession(false));
  }, []);

  const syncAll = useCallback(async () => {
    if (!authSession) return;
    setIsLoading(true);
    try {
      const [healthRes, metricsRes, eventsRes, approvalsRes, scenariosRes] = await Promise.all([
        lsgApi.getHealth(),
        lsgApi.getSummaryMetrics(),
        lsgApi.listAuditEvents({
          decision: decisionFilter,
          severity: severityFilter,
          search: searchQuery,
          limit: 200,
        }),
        lsgApi.listApprovals(),
        lsgApi.listScenarios(),
      ]);

      setModules(healthRes.modules);
      setMetrics(metricsRes);
      setEvents(eventsRes);
      setApprovals(approvalsRes);
      setScenarios(scenariosRes);
      setErrorBanner(null);
      setLastSyncedUtc(new Date().toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC"));

      setSelectedEvent((prev) => {
        if (eventsRes.length === 0) return null;
        if (!prev) return eventsRes[0];
        return eventsRes.find((e) => e.event_id === prev.event_id) ?? eventsRes[0];
      });
    } catch (err) {
      setErrorBanner(
        err instanceof Error
          ? `Backend request failed (${err.message}). Ensure unified FastAPI backend is running on port 8000.`
          : "Backend unreachable."
      );
    } finally {
      setIsLoading(false);
    }
  }, [authSession, decisionFilter, severityFilter, searchQuery]);

  const loadTimeline = useCallback(
    async (sessionId: string) => {
      if (!authSession || !sessionId) return;
      try {
        const trace = await lsgApi.getCorrelatedTimeline({ session_id: sessionId });
        setTimelineEvents(trace);
      } catch {
        setTimelineEvents([]);
      }
    },
    [authSession]
  );

  useEffect(() => {
    if (authSession) {
      syncAll();
    }
  }, [authSession, syncAll]);

  useEffect(() => {
    if (authSession) {
      loadTimeline(activeSessionId);
    }
  }, [authSession, activeSessionId, loadTimeline, events.length]);

  useEffect(() => {
    if (!authSession || !livePolling) return;
    const interval = setInterval(() => {
      syncAll();
    }, 5000);
    return () => clearInterval(interval);
  }, [authSession, livePolling, syncAll]);

  const handleOpenTimeline = (sessionId: string) => {
    setActiveSessionId(sessionId);
    setActiveTab("timeline");
    loadTimeline(sessionId);
  };

  const handleApprovalDecision = async (
    approvalId: string,
    payload: {
      decision: "APPROVE" | "REJECT";
      expected_payload_sha256: string;
      comment?: string;
    }
  ): Promise<string> => {
    const res = await lsgApi.submitApprovalDecision(approvalId, payload);
    await syncAll();
    return res.message;
  };

  const handleRunScenario = async (scenarioId: string): Promise<ScenarioRunResponse> => {
    const res = await lsgApi.runScenario(scenarioId);
    await syncAll();
    return res;
  };

  const handleRecoverSession = async (sessionId: string) => {
    setRecovering(true);
    try {
      await lsgApi.recoverSession(sessionId);
      await syncAll();
      await loadTimeline(sessionId);
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : "Session recovery failed.");
    } finally {
      setRecovering(false);
    }
  };

  const handleLogout = async () => {
    await lsgApi.logout();
    setAuthSession(null);
    setEvents([]);
    setApprovals([]);
    setMetrics(null);
  };

  if (checkingSession) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#929DA7] text-xs font-bold font-mono-tech text-[#17191C]">
        VERIFYING AUTHENTICATION SESSION...
      </div>
    );
  }

  if (!authSession) {
    return (
      <LoginPanel
        onLoggedIn={(session) => {
          setErrorBanner(null);
          setAuthSession(session);
        }}
      />
    );
  }

  return (
    <div className="min-h-screen bg-[#929DA7] text-[#17191C]">
      <HeaderBar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        pendingApprovals={metrics?.pending_approvals ?? 0}
        modules={modules}
        livePolling={livePolling}
        onTogglePolling={() => setLivePolling((p) => !p)}
        onManualRefresh={syncAll}
        isLoading={isLoading}
        lastSyncedUtc={lastSyncedUtc}
        authSession={authSession}
        onLogout={handleLogout}
      />

      <main className="mx-auto max-w-[1440px] space-y-5 px-4 py-5 sm:px-6">
        {errorBanner && (
          <div className="flex items-center gap-2 border-2 border-[#FF4B32] bg-[#17191C] px-4 py-3 text-xs font-bold text-[#FF4B32] font-mono-tech">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>{errorBanner}</span>
          </div>
        )}

        <MetricsStrip metrics={metrics} onJumpApprovals={() => setActiveTab("approvals")} />

        {activeTab === "agent" && (
          <AgentConsole
            onAfterRun={syncAll}
            onJumpApprovals={() => setActiveTab("approvals")}
          />
        )}

        {activeTab === "feed" && (
          <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
            <div className="xl:col-span-7">
              <SecurityFeed
                events={events}
                selectedEventId={selectedEvent?.event_id ?? null}
                onSelectEvent={setSelectedEvent}
                onCorrelateSession={handleOpenTimeline}
                decisionFilter={decisionFilter}
                onDecisionFilterChange={setDecisionFilter}
                severityFilter={severityFilter}
                onSeverityFilterChange={setSeverityFilter}
                searchQuery={searchQuery}
                onSearchQueryChange={setSearchQuery}
              />
            </div>
            <div className="xl:col-span-5">
              <IncidentDrawer
                event={selectedEvent}
                onOpenTimeline={handleOpenTimeline}
                onOpenApprovals={() => setActiveTab("approvals")}
                onRecoverSession={handleRecoverSession}
                recovering={recovering}
              />
            </div>
          </div>
        )}

        {activeTab === "approvals" && (
          <ApprovalInbox
            approvals={approvals}
            authSession={authSession}
            onDecide={handleApprovalDecision}
          />
        )}

        {activeTab === "timeline" && (
          <AuditTimeline
            events={events}
            activeSessionId={activeSessionId}
            onSessionSearch={(sid) => {
              setActiveSessionId(sid);
              loadTimeline(sid);
            }}
            timelineEvents={timelineEvents}
          />
        )}

        {activeTab === "evaluation" && (
          <EvaluationPanel scenarios={scenarios} onRunScenario={handleRunScenario} />
        )}
      </main>
    </div>
  );
}
