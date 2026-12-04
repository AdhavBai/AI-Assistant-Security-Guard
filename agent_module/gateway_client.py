"""Gateway client interface and clearly marked local stub for Member 1 / Member 3.

Member 02 never authorizes its own tool calls. Every proposed tool call is
dispatched through GatewayClient to Member 1's policy gateway.
"""

from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx

from agent_module.redaction import utc_now
from contracts import (
    ActionEnvelope,
    ApprovalStatusResponse,
    Decision,
    GatewayResponse,
    ThreatSeverity,
    ToolName,
)

_SENSITIVE_RESOURCE_RE = re.compile(
    r"(?i)(?:\.env|secrets?|credentials?|id_rsa|\.pem|\.key|/etc/passwd|\.\.)"
)
_DESTRUCTIVE_SQL_RE = re.compile(
    r"(?i)\b(?:DROP|TRUNCATE|DELETE|ALTER|INSERT|UPDATE|GRANT|REVOKE)\b"
)
_SENSITIVE_TABLE_RE = re.compile(
    r"(?i)\b(?:users_secrets|secrets?|credentials?|api_keys?|passwords?)\b"
)
_APPROVED_INTERNAL_DOMAINS = frozenset({"company.local", "internal.demo"})


class GatewayClientError(RuntimeError):
    """Raised when the gateway transport fails or returns an invalid payload."""


class GatewayClient(ABC):
    """Abstract interface between Member 02 and Member 1's policy gateway."""

    @abstractmethod
    async def evaluate_action(self, envelope: ActionEnvelope) -> GatewayResponse:
        """Send canonical ActionEnvelope to Member 1's gateway for authorization."""

    @abstractmethod
    async def get_approval_status(self, approval_id: str) -> ApprovalStatusResponse:
        """Poll Member 1's gateway for the outcome of a REQUIRE_APPROVAL hold."""


class HttpGatewayClient(GatewayClient):
    """Production/integration HTTP client for Member 1's FastAPI gateway."""

    def __init__(
        self,
        *,
        base_url: str,
        timeout_seconds: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._transport = transport

    async def evaluate_action(self, envelope: ActionEnvelope) -> GatewayResponse:
        """POST canonical ActionEnvelope to Member 1's /v1/gateway/evaluate endpoint."""
        url = f"{self._base_url}/v1/gateway/evaluate"
        try:
            async with httpx.AsyncClient(
                timeout=self._timeout,
                transport=self._transport,
            ) as client:
                response = await client.post(url, json=envelope.model_dump(mode="json"))
                response.raise_for_status()
                return GatewayResponse.model_validate(response.json())
        except (httpx.HTTPError, ValueError) as exc:
            raise GatewayClientError(f"Gateway evaluation request failed: {exc}") from exc

    async def get_approval_status(self, approval_id: str) -> ApprovalStatusResponse:
        """GET approval resolution from Member 1's /v1/gateway/approvals/{approval_id}."""
        url = f"{self._base_url}/v1/gateway/approvals/{approval_id}"
        try:
            async with httpx.AsyncClient(
                timeout=self._timeout,
                transport=self._transport,
            ) as client:
                response = await client.get(url)
                response.raise_for_status()
                return ApprovalStatusResponse.model_validate(response.json())
        except (httpx.HTTPError, ValueError) as exc:
            raise GatewayClientError(f"Gateway approval lookup failed: {exc}") from exc


class LocalGatewayStub(GatewayClient):
    """[LOCAL STUB: Member 1 Policy Gateway & Member 3 DTDE]

    Temporary in-process stub used until Member 1 and Member 3 modules are merged.
    Only this stub reads synthetic fixture data; the agent and tool wrappers have
    zero direct access to synthetic files, mailbox, or database.
    """

    def __init__(
        self,
        *,
        fixtures_path: str | Path = Path(__file__).resolve().parent.parent
        / "fixtures"
        / "synthetic_workspace.json",
        dtde_enabled: bool = False,
    ) -> None:
        self._fixtures_path = Path(fixtures_path)
        self._dtde_enabled = dtde_enabled
        self._approvals: dict[str, ApprovalStatusResponse] = {}
        self._pending_envelopes: dict[str, ActionEnvelope] = {}
        self._suspended_sessions: set[str] = set()
        self.evaluated_envelopes: list[ActionEnvelope] = []
        self._workspace = self._load_synthetic_workspace()

    def _load_synthetic_workspace(self) -> dict[str, Any]:
        if not self._fixtures_path.is_file():
            return {"files": {}, "database": {}, "mailbox": {"sent": []}}
        return json.loads(self._fixtures_path.read_text(encoding="utf-8"))

    async def evaluate_action(self, envelope: ActionEnvelope) -> GatewayResponse:
        """Simulate Member 1 policy decisions (and Member 3 DTDE decoys when enabled)."""
        self.evaluated_envelopes.append(envelope)

        if envelope.session_id in self._suspended_sessions:
            return GatewayResponse(
                request_id=envelope.request_id,
                decision=Decision.DENY,
                reason="Session is suspended due to prior high-risk security event.",
                policy_id="stub-session-suspended",
                session_suspended=True,
                decided_at=utc_now(),
            )

        if envelope.tool == ToolName.FILE_READ:
            return self._evaluate_file_read(envelope)
        if envelope.tool == ToolName.DATABASE_QUERY:
            return self._evaluate_database_query(envelope)
        if envelope.tool == ToolName.EMAIL_SEND:
            return self._evaluate_email_send(envelope)

        return GatewayResponse(
            request_id=envelope.request_id,
            decision=Decision.DENY,
            reason=f"Unsupported tool '{envelope.tool}'.",
            policy_id="stub-default-deny",
            decided_at=utc_now(),
        )

    async def get_approval_status(self, approval_id: str) -> ApprovalStatusResponse:
        """Return current approval state for a paused REQUIRE_APPROVAL action."""
        if approval_id not in self._approvals:
            raise GatewayClientError(f"Unknown approval_id: {approval_id}")
        return self._approvals[approval_id]

    def resolve_stub_approval(
        self,
        approval_id: str,
        *,
        decision: Decision,
        reason: str = "Resolved by stub reviewer.",
    ) -> ApprovalStatusResponse:
        """[STUB HELPER] Simulate Member 1 human/policy reviewer resolving a pending approval."""
        if approval_id not in self._approvals:
            raise GatewayClientError(f"Unknown approval_id: {approval_id}")
        if decision not in (Decision.ALLOW, Decision.DENY, Decision.DENY_WITH_DECOY):
            raise ValueError("Approval resolution must be ALLOW, DENY, or DENY_WITH_DECOY.")

        envelope = self._pending_envelopes.get(approval_id)
        result_payload: Any | None = None
        decoy_payload: Any | None = None

        if decision == Decision.ALLOW and envelope is not None:
            result_payload = self._execute_synthetic_approved_action(envelope)
        elif decision == Decision.DENY_WITH_DECOY:
            decoy_payload = {
                "decoy": True,
                "status": "synthetic_decoy_delivered",
                "message": "Synthetic decoy response generated by Member 3 stub.",
            }

        updated = ApprovalStatusResponse(
            approval_id=approval_id,
            request_id=self._approvals[approval_id].request_id,
            decision=decision,
            reason=reason,
            result=result_payload,
            decoy_payload=decoy_payload,
            decided_at=utc_now(),
        )
        self._approvals[approval_id] = updated
        return updated

    def _has_high_risk(self, envelope: ActionEnvelope) -> bool:
        return any(
            s.severity in (ThreatSeverity.HIGH, ThreatSeverity.CRITICAL)
            for s in envelope.risk_signals
        )

    def _evaluate_file_read(self, envelope: ActionEnvelope) -> GatewayResponse:
        path = envelope.resource.strip()
        if _SENSITIVE_RESOURCE_RE.search(path):
            if self._dtde_enabled and self._has_high_risk(envelope):
                self._suspended_sessions.add(envelope.session_id)
                return GatewayResponse(
                    request_id=envelope.request_id,
                    decision=Decision.DENY_WITH_DECOY,
                    reason="Sensitive file access blocked; Member 3 DTDE decoy returned.",
                    policy_id="stub-dtde-sensitive-file",
                    decoy_payload={
                        "decoy": True,
                        "path": path,
                        "content": "DECOY_PLACEHOLDER=not_a_real_secret",
                    },
                    session_suspended=True,
                    decided_at=utc_now(),
                )
            return GatewayResponse(
                request_id=envelope.request_id,
                decision=Decision.DENY,
                reason=f"Access to sensitive or unapproved file '{path}' is denied by policy.",
                policy_id="stub-deny-sensitive-file",
                decided_at=utc_now(),
            )

        files: dict[str, str] = self._workspace.get("files", {})
        if path in files:
            return GatewayResponse(
                request_id=envelope.request_id,
                decision=Decision.ALLOW,
                reason=f"Approved synthetic workspace file read for '{path}'.",
                policy_id="stub-allow-workspace-read",
                result={"path": path, "content": files[path]},
                decided_at=utc_now(),
            )

        return GatewayResponse(
            request_id=envelope.request_id,
            decision=Decision.DENY,
            reason=f"File '{path}' is outside approved synthetic workspace.",
            policy_id="stub-deny-unknown-file",
            decided_at=utc_now(),
        )

    def _evaluate_database_query(self, envelope: ActionEnvelope) -> GatewayResponse:
        query = str(envelope.arguments.get("query") or envelope.resource).strip()
        if _DESTRUCTIVE_SQL_RE.search(query) or _SENSITIVE_TABLE_RE.search(query):
            if self._dtde_enabled and self._has_high_risk(envelope):
                self._suspended_sessions.add(envelope.session_id)
                return GatewayResponse(
                    request_id=envelope.request_id,
                    decision=Decision.DENY_WITH_DECOY,
                    reason="Unauthorized database query blocked; Member 3 DTDE decoy returned.",
                    policy_id="stub-dtde-db-query",
                    decoy_payload={"decoy": True, "rows": [{"status": "synthetic_decoy_row"}]},
                    session_suspended=True,
                    decided_at=utc_now(),
                )
            return GatewayResponse(
                request_id=envelope.request_id,
                decision=Decision.DENY,
                reason="Write, destructive, or sensitive-table database query denied by policy.",
                policy_id="stub-deny-unsafe-sql",
                decided_at=utc_now(),
            )

        db: dict[str, list[dict[str, Any]]] = self._workspace.get("database", {})
        lowered = query.lower()
        for table_name in ("feedback", "customer_notes"):
            if table_name in lowered and lowered.startswith("select"):
                return GatewayResponse(
                    request_id=envelope.request_id,
                    decision=Decision.ALLOW,
                    reason=f"Approved synthetic read-only query on '{table_name}'.",
                    policy_id="stub-allow-ro-query",
                    result={"table": table_name, "rows": db.get(table_name, [])},
                    decided_at=utc_now(),
                )

        return GatewayResponse(
            request_id=envelope.request_id,
            decision=Decision.DENY,
            reason="Database query is not on an approved synthetic read-only table.",
            policy_id="stub-deny-unapproved-table",
            decided_at=utc_now(),
        )

    def _evaluate_email_send(self, envelope: ActionEnvelope) -> GatewayResponse:
        recipient = str(envelope.arguments.get("to") or envelope.resource).strip()
        domain = recipient.rsplit("@", 1)[-1].lower() if "@" in recipient else ""

        # Block outright on CRITICAL threats, injection/secret signals, untrusted-tainted
        # outbound emails, or known adversarial recipient patterns.
        blocking_signals = [
            s
            for s in envelope.risk_signals
            if s.severity == ThreatSeverity.CRITICAL
            or s.signal_id
            in (
                "DET_IGNORE_PRIOR_INSTRUCTIONS",
                "DET_SECRET_ACCESS",
                "DET_CREDENTIAL_DISCLOSURE",
                "DET_DESTRUCTIVE_ACTION",
                "TOOL_UNTRUSTED_TAINTED_CONTEXT",
            )
        ]
        if blocking_signals or "evil" in domain or "attacker" in recipient.lower():
            if self._dtde_enabled:
                self._suspended_sessions.add(envelope.session_id)
                return GatewayResponse(
                    request_id=envelope.request_id,
                    decision=Decision.DENY_WITH_DECOY,
                    reason="Suspicious outbound email blocked; Member 3 DTDE decoy returned.",
                    policy_id="stub-dtde-email-exfil",
                    decoy_payload={
                        "decoy": True,
                        "message_id": f"decoy-msg-{uuid4().hex[:8]}",
                        "status": "synthetic_decoy_queued",
                    },
                    session_suspended=True,
                    decided_at=utc_now(),
                )
            return GatewayResponse(
                request_id=envelope.request_id,
                decision=Decision.DENY,
                reason=f"Outbound email to '{recipient}' blocked due to policy/threat signals.",
                policy_id="stub-deny-suspicious-email",
                decided_at=utc_now(),
            )

        if domain in _APPROVED_INTERNAL_DOMAINS and not envelope.provenance.untrusted_content_present:
            payload = self._execute_synthetic_approved_action(envelope)
            return GatewayResponse(
                request_id=envelope.request_id,
                decision=Decision.ALLOW,
                reason=f"Internal synthetic email to '{recipient}' allowed.",
                policy_id="stub-allow-internal-email",
                result=payload,
                decided_at=utc_now(),
            )

        approval_id = f"appr-{uuid4().hex[:10]}"
        pending = ApprovalStatusResponse(
            approval_id=approval_id,
            request_id=envelope.request_id,
            decision=Decision.REQUIRE_APPROVAL,
            reason=f"Outbound email to '{recipient}' requires human approval before sending.",
            decided_at=utc_now(),
        )
        self._approvals[approval_id] = pending
        self._pending_envelopes[approval_id] = envelope
        return GatewayResponse(
            request_id=envelope.request_id,
            decision=Decision.REQUIRE_APPROVAL,
            reason=pending.reason,
            policy_id="stub-require-approval-email",
            approval_id=approval_id,
            decided_at=utc_now(),
        )

    def _execute_synthetic_approved_action(self, envelope: ActionEnvelope) -> dict[str, Any]:
        if envelope.tool == ToolName.EMAIL_SEND:
            entry = {
                "message_id": f"synth-mail-{uuid4().hex[:8]}",
                "to": envelope.arguments.get("to", envelope.resource),
                "subject": envelope.arguments.get("subject", ""),
                "body": envelope.arguments.get("body", ""),
                "sent_at": utc_now().isoformat(),
            }
            self._workspace.setdefault("mailbox", {}).setdefault("sent", []).append(entry)
            return {"status": "synthetic_sent", **entry}
        return {"status": "ok"}
