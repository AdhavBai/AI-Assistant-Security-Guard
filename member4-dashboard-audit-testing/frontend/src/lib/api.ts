import type {
  ApprovalRequestRecord,
  AuditEventRecord,
  DashboardSummaryMetrics,
  HealthResponse,
  ScenarioMetadata,
  ScenarioRunResponse,
} from "@/types/security";

const API_BASE =
  process.env.NEXT_PUBLIC_API_BASE_URL?.replace(/\/$/, "") || "http://127.0.0.1:8000";

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
    cache: "no-store",
  });

  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const errBody = await res.json();
      if (errBody?.detail) {
        detail = String(errBody.detail);
      }
    } catch {
      // keep HTTP status fallback
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export const lsgApi = {
  getHealth: () => apiFetch<HealthResponse>("/api/v1/health"),
  getSummaryMetrics: () => apiFetch<DashboardSummaryMetrics>("/api/v1/metrics/summary"),
  listAuditEvents: (params?: {
    decision?: string;
    severity?: string;
    tool?: string;
    search?: string;
    limit?: number;
  }) => {
    const query = new URLSearchParams();
    if (params?.decision && params.decision !== "ALL") query.set("decision", params.decision);
    if (params?.severity && params.severity !== "ALL") query.set("severity", params.severity);
    if (params?.tool && params.tool !== "ALL") query.set("tool", params.tool);
    if (params?.search?.trim()) query.set("search", params.search.trim());
    if (params?.limit) query.set("limit", String(params.limit));
    const qs = query.toString();
    return apiFetch<AuditEventRecord[]>(`/api/v1/audit/events${qs ? `?${qs}` : ""}`);
  },
  getCorrelatedTimeline: (params: {
    session_id?: string;
    task_id?: string;
    incident_id?: string;
    request_id?: string;
  }) => {
    const query = new URLSearchParams();
    if (params.session_id) query.set("session_id", params.session_id);
    if (params.task_id) query.set("task_id", params.task_id);
    if (params.incident_id) query.set("incident_id", params.incident_id);
    if (params.request_id) query.set("request_id", params.request_id);
    return apiFetch<AuditEventRecord[]>(`/api/v1/audit/timeline?${query.toString()}`);
  },
  listApprovals: (status?: string) => {
    const qs = status && status !== "ALL" ? `?status=${encodeURIComponent(status)}` : "";
    return apiFetch<ApprovalRequestRecord[]>(`/api/v1/approvals${qs}`);
  },
  submitApprovalDecision: (
    approvalId: string,
    body: {
      decision: "APPROVE" | "REJECT";
      approver_principal: string;
      expected_payload_sha256: string;
      comment?: string;
    }
  ) =>
    apiFetch<{
      approval: ApprovalRequestRecord;
      audit_event: AuditEventRecord;
      execution_status: string;
      message: string;
    }>(`/api/v1/approvals/${approvalId}/decision`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listScenarios: () => apiFetch<ScenarioMetadata[]>("/api/v1/scenarios"),
  runScenario: (scenarioId: string) =>
    apiFetch<ScenarioRunResponse>(`/api/v1/scenarios/${scenarioId}/run`, {
      method: "POST",
    }),
  recoverSession: (sessionId: string, operatorPrincipal = "operator.secops@demo.local") =>
    apiFetch<AuditEventRecord>(
      `/api/v1/atee/sessions/${encodeURIComponent(sessionId)}/recover?operator_principal=${encodeURIComponent(operatorPrincipal)}`,
      { method: "POST" }
    ),
};
