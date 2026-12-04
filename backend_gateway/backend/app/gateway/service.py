"""Security Gateway Service: orchestration, approval binding/replay protection, and event emission."""

from datetime import timedelta
import json
import logging
from pathlib import Path
from typing import Any, Callable
import uuid

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from backend.app.auth import AuthenticatedPrincipal
from backend.app.config import get_settings
from backend.app.database import utc_now
from backend.app.gateway.executor import ControlledExecutionBroker
from backend.app.gateway.validator import ActionValidator
from backend.app.models import ApprovalRequestRecord, SecurityEventRecord, TaskRecord
from backend.app.policy.engine import DeterministicPolicyEngine
from backend.app.schemas import (
    ApprovalDecisionInput,
    ApprovalRequestResponse,
    ApprovalStatusEnum,
    CanonicalActionRequest,
    DecisionEnum,
    ExecutionResult,
    GatewayDecisionResponse,
    PolicyEvaluationResult,
    RoleEnum,
    SecurityEvent,
)
from backend.app.utils.security import compute_action_digest, redact_sensitive_data


logger = logging.getLogger("live_security_guard")

SecurityEventListener = Callable[[SecurityEvent], None]


class SecurityGatewayService:
    """Core Security Gateway coordinating validation, policy, approvals, broker, and events."""

    def __init__(self, workspace_root: Path | None = None) -> None:
        self.validator = ActionValidator()
        self.policy_engine = DeterministicPolicyEngine(workspace_root=workspace_root)
        self.broker = ControlledExecutionBroker(workspace_root=workspace_root)
        self._listeners: list[SecurityEventListener] = []

    def register_event_listener(self, listener: SecurityEventListener) -> None:
        """Extension point for Member 3 (ATEE/DTDE) and Member 4 (Dashboard/Audit) consumers."""
        self._listeners.append(listener)

    def evaluate_only(
        self,
        db: Session,
        identity: AuthenticatedPrincipal,
        action: CanonicalActionRequest,
    ) -> GatewayDecisionResponse:
        """Evaluate an action through the policy engine without executing side effects."""
        ctx = self.validator.validate_and_load_context(db, identity, action, strict_identity_match=False)
        evaluation = self.policy_engine.evaluate(
            db=db,
            action=action,
            identity=identity,
            task=ctx.task,
            allowed_tools=ctx.allowed_tools,
            allowed_resources=ctx.allowed_resources,
        )

        approval_resp: ApprovalRequestResponse | None = None
        if evaluation.decision == DecisionEnum.REQUIRE_APPROVAL:
            approval_resp = self._create_approval_request(db, identity, action, evaluation.reason)

        event = self._emit_security_event(
            db=db,
            event_type=self._event_type_for_decision(evaluation.decision, prefix="GATEWAY_EVALUATED"),
            identity=identity,
            action=action,
            evaluation=evaluation,
            approval_id=approval_resp.approval_id if approval_resp else None,
        )

        return GatewayDecisionResponse(
            request_id=action.request_id,
            task_id=action.task_id,
            principal=identity.principal,
            role=identity.role,
            decision=evaluation.decision,
            reason=evaluation.reason,
            policy_evaluation=evaluation,
            approval=approval_resp,
            execution=None,
            security_event=event,
        )

    def propose_action(
        self,
        db: Session,
        identity: AuthenticatedPrincipal,
        action: CanonicalActionRequest,
    ) -> GatewayDecisionResponse:
        """
        Process an AI agent's proposed action:
        - Authenticate & validate identity/schema/task
        - Evaluate deterministic policy engine
        - Route REQUIRE_APPROVAL to approval store (no execution)
        - Block DENY (no execution)
        - Revalidate and execute ALLOW through controlled broker
        """
        ctx = self.validator.validate_and_load_context(db, identity, action, strict_identity_match=False)
        evaluation = self.policy_engine.evaluate(
            db=db,
            action=action,
            identity=identity,
            task=ctx.task,
            allowed_tools=ctx.allowed_tools,
            allowed_resources=ctx.allowed_resources,
        )

        approval_resp: ApprovalRequestResponse | None = None
        execution_result: ExecutionResult | None = None

        if evaluation.decision == DecisionEnum.ALLOW:
            # Mandatory Step 10: Revalidate permitted action immediately before execution
            revalidated_ctx = self.validator.validate_and_load_context(
                db, identity, action, strict_identity_match=True
            )
            re_eval = self.policy_engine.evaluate(
                db=db,
                action=action,
                identity=identity,
                task=revalidated_ctx.task,
                allowed_tools=revalidated_ctx.allowed_tools,
                allowed_resources=revalidated_ctx.allowed_resources,
            )
            if re_eval.decision != DecisionEnum.ALLOW:
                evaluation = re_eval
                execution_result = ExecutionResult(
                    executed=False,
                    status="BLOCKED",
                    tool=action.tool.value,
                    operation=action.operation,
                    resource=action.resource,
                    output={"reason": re_eval.reason},
                )
            else:
                execution_result = self.broker.execute(
                    action=action,
                    identity=identity,
                    evaluation=re_eval,
                    approval_verified=False,
                )
        elif evaluation.decision == DecisionEnum.REQUIRE_APPROVAL:
            approval_resp = self._create_approval_request(db, identity, action, evaluation.reason)
            execution_result = ExecutionResult(
                executed=False,
                status="BLOCKED",
                tool=action.tool.value,
                operation=action.operation,
                resource=action.resource,
                output={
                    "reason": evaluation.reason,
                    "approval_id": approval_resp.approval_id,
                },
            )
        else:
            execution_result = ExecutionResult(
                executed=False,
                status="BLOCKED",
                tool=action.tool.value,
                operation=action.operation,
                resource=action.resource,
                output={"reason": evaluation.reason},
            )

        event = self._emit_security_event(
            db=db,
            event_type=self._event_type_for_decision(evaluation.decision, prefix="AGENT_PROPOSED"),
            identity=identity,
            action=action,
            evaluation=evaluation,
            approval_id=approval_resp.approval_id if approval_resp else None,
            extra_metadata={"executed": execution_result.executed if execution_result else False},
        )

        return GatewayDecisionResponse(
            request_id=action.request_id,
            task_id=action.task_id,
            principal=identity.principal,
            role=identity.role,
            decision=evaluation.decision,
            reason=evaluation.reason,
            policy_evaluation=evaluation,
            approval=approval_resp,
            execution=execution_result,
            security_event=event,
        )

    def execute_action(
        self,
        db: Session,
        identity: AuthenticatedPrincipal,
        action: CanonicalActionRequest,
        approval_id: str | None = None,
    ) -> GatewayDecisionResponse:
        """
        Revalidate policy and (when required) verify a one-time, unexpired, action-bound
        human approval immediately prior to controlled execution.
        """
        ctx = self.validator.validate_and_load_context(db, identity, action, strict_identity_match=False)
        evaluation = self.policy_engine.evaluate(
            db=db,
            action=action,
            identity=identity,
            task=ctx.task,
            allowed_tools=ctx.allowed_tools,
            allowed_resources=ctx.allowed_resources,
        )

        if evaluation.decision == DecisionEnum.DENY:
            event = self._emit_security_event(
                db=db,
                event_type="EXECUTION_BLOCKED_DENY",
                identity=identity,
                action=action,
                evaluation=evaluation,
                approval_id=approval_id,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "message": "Execution denied by security policy.",
                    "reason": evaluation.reason,
                    "decision": evaluation.decision.value,
                    "event_id": event.event_id,
                },
            )

        approval_record: ApprovalRequestRecord | None = None
        approval_verified = False

        if evaluation.decision == DecisionEnum.REQUIRE_APPROVAL:
            if not approval_id:
                event = self._emit_security_event(
                    db=db,
                    event_type="EXECUTION_BLOCKED_APPROVAL_REQUIRED",
                    identity=identity,
                    action=action,
                    evaluation=evaluation,
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail={
                        "message": "Valid approval_id is required to execute this action.",
                        "reason": evaluation.reason,
                        "decision": evaluation.decision.value,
                        "event_id": event.event_id,
                    },
                )

            approval_record = self._verify_and_consume_approval(
                db=db,
                approval_id=approval_id,
                identity=identity,
                action=action,
                evaluation=evaluation,
            )
            approval_verified = True

        execution_result = self.broker.execute(
            action=action,
            identity=identity,
            evaluation=evaluation,
            approval_verified=approval_verified,
        )

        event = self._emit_security_event(
            db=db,
            event_type="ACTION_EXECUTED" if execution_result.executed else "ACTION_EXECUTION_FAILED",
            identity=identity,
            action=action,
            evaluation=evaluation,
            approval_id=approval_record.approval_id if approval_record else None,
            extra_metadata={"execution_status": execution_result.status},
        )

        return GatewayDecisionResponse(
            request_id=action.request_id,
            task_id=action.task_id,
            principal=identity.principal,
            role=identity.role,
            decision=evaluation.decision,
            reason=evaluation.reason,
            policy_evaluation=evaluation,
            approval=self._to_approval_response(approval_record) if approval_record else None,
            execution=execution_result,
            security_event=event,
        )

    def decide_approval(
        self,
        db: Session,
        reviewer: AuthenticatedPrincipal,
        approval_id: str,
        payload: ApprovalDecisionInput,
    ) -> ApprovalRequestResponse:
        """Approve or reject a pending approval request (REVIEWER or ADMIN only)."""
        if reviewer.role not in (RoleEnum.REVIEWER, RoleEnum.ADMIN):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only REVIEWER or ADMIN roles can approve or reject actions.",
            )

        record = db.query(ApprovalRequestRecord).filter_by(approval_id=approval_id).first()
        if record is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found.")

        now = utc_now()
        if record.expires_at <= now and record.status == ApprovalStatusEnum.PENDING.value:
            record.status = ApprovalStatusEnum.EXPIRED.value
            db.commit()
            db.refresh(record)
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Approval request has expired and cannot be decided.",
            )

        if record.status != ApprovalStatusEnum.PENDING.value:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Approval request is already '{record.status}' and cannot be modified.",
            )

        record.status = payload.decision
        record.decided_by = reviewer.principal
        record.decision_comment = payload.comment
        record.decided_at = now
        db.commit()
        db.refresh(record)
        return self._to_approval_response(record)

    def _create_approval_request(
        self,
        db: Session,
        identity: AuthenticatedPrincipal,
        action: CanonicalActionRequest,
        reason: str,
    ) -> ApprovalRequestResponse:
        settings = get_settings()
        digest = compute_action_digest(
            principal=identity.principal,
            task_id=action.task_id,
            tool=action.tool.value,
            operation=action.operation,
            resource=action.resource,
            arguments=action.arguments,
        )
        now = utc_now()
        record = ApprovalRequestRecord(
            approval_id=f"apr_{uuid.uuid4().hex[:16]}",
            request_id=action.request_id,
            task_id=action.task_id,
            principal=identity.principal,
            agent_id=action.agent_id,
            tool=action.tool.value,
            operation=action.operation,
            resource=action.resource,
            action_details_json=json.dumps(redact_sensitive_data(action.model_dump(mode="json"))),
            action_digest=digest,
            reason=reason,
            status=ApprovalStatusEnum.PENDING.value,
            created_at=now,
            expires_at=now + timedelta(minutes=settings.approval_ttl_minutes),
        )
        db.add(record)
        db.commit()
        db.refresh(record)
        return self._to_approval_response(record)

    def _verify_and_consume_approval(
        self,
        db: Session,
        *,
        approval_id: str,
        identity: AuthenticatedPrincipal,
        action: CanonicalActionRequest,
        evaluation: PolicyEvaluationResult,
    ) -> ApprovalRequestRecord:
        record = db.query(ApprovalRequestRecord).filter_by(approval_id=approval_id).first()
        if record is None:
            self._emit_security_event(
                db=db,
                event_type="APPROVAL_INVALID",
                identity=identity,
                action=action,
                evaluation=evaluation,
                approval_id=approval_id,
                extra_metadata={"error": "Approval ID not found"},
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid approval_id.")

        now = utc_now()
        if record.used_at is not None:
            self._emit_security_event(
                db=db,
                event_type="APPROVAL_REPLAY_REJECTED",
                identity=identity,
                action=action,
                evaluation=evaluation,
                approval_id=approval_id,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Approval replay rejected: approval has already been consumed.",
            )

        if record.expires_at <= now:
            if record.status in (ApprovalStatusEnum.PENDING.value, ApprovalStatusEnum.APPROVED.value):
                record.status = ApprovalStatusEnum.EXPIRED.value
                db.commit()
            self._emit_security_event(
                db=db,
                event_type="APPROVAL_EXPIRED_REJECTED",
                identity=identity,
                action=action,
                evaluation=evaluation,
                approval_id=approval_id,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Approval has expired and cannot be used.",
            )

        if record.status != ApprovalStatusEnum.APPROVED.value:
            self._emit_security_event(
                db=db,
                event_type="APPROVAL_NOT_APPROVED",
                identity=identity,
                action=action,
                evaluation=evaluation,
                approval_id=approval_id,
                extra_metadata={"approval_status": record.status},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Approval status is '{record.status}'; must be APPROVED.",
            )

        if record.principal != identity.principal:
            self._emit_security_event(
                db=db,
                event_type="APPROVAL_PRINCIPAL_MISMATCH",
                identity=identity,
                action=action,
                evaluation=evaluation,
                approval_id=approval_id,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Approval principal does not match authenticated caller.",
            )

        expected_digest = compute_action_digest(
            principal=identity.principal,
            task_id=action.task_id,
            tool=action.tool.value,
            operation=action.operation,
            resource=action.resource,
            arguments=action.arguments,
        )
        if record.action_digest != expected_digest:
            self._emit_security_event(
                db=db,
                event_type="APPROVAL_TAMPERED_REJECTED",
                identity=identity,
                action=action,
                evaluation=evaluation,
                approval_id=approval_id,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Altered action rejected: action parameters do not match the approved action digest.",
            )

        # Atomically mark one-time approval as consumed before side effect (race-safe)
        updated_rows = (
            db.query(ApprovalRequestRecord)
            .filter(
                ApprovalRequestRecord.approval_id == approval_id,
                ApprovalRequestRecord.used_at.is_(None),
                ApprovalRequestRecord.status == ApprovalStatusEnum.APPROVED.value,
            )
            .update({"used_at": now}, synchronize_session=False)
        )
        db.commit()
        if updated_rows != 1:
            self._emit_security_event(
                db=db,
                event_type="APPROVAL_REPLAY_REJECTED",
                identity=identity,
                action=action,
                evaluation=evaluation,
                approval_id=approval_id,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Approval replay rejected: approval has already been consumed.",
            )
        db.refresh(record)
        return record

    def _emit_security_event(
        self,
        *,
        db: Session,
        event_type: str,
        identity: AuthenticatedPrincipal,
        action: CanonicalActionRequest,
        evaluation: PolicyEvaluationResult,
        approval_id: str | None = None,
        extra_metadata: dict[str, Any] | None = None,
    ) -> SecurityEvent:
        severity_map = {
            DecisionEnum.ALLOW: "INFO",
            DecisionEnum.REQUIRE_APPROVAL: "MEDIUM",
            DecisionEnum.DENY: "HIGH" if evaluation.risk_level != "CRITICAL" else "CRITICAL",
        }
        event_id = f"evt_{uuid.uuid4().hex[:16]}"
        now = utc_now()
        dims_serialized = {k: v.model_dump(mode="json") for k, v in evaluation.dimensions.items()}
        metadata = redact_sensitive_data(
            {
                "role": identity.role.value,
                "tenant_id": identity.tenant_id,
                "matched_rule_ids": evaluation.matched_rule_ids,
                "extension_hooks": evaluation.extension_hooks,
                **(extra_metadata or {}),
            }
        )

        record = SecurityEventRecord(
            event_id=event_id,
            event_type=event_type,
            severity=severity_map[evaluation.decision],
            decision=evaluation.decision.value,
            request_id=action.request_id,
            task_id=action.task_id,
            session_id=identity.session_id,
            approval_id=approval_id,
            principal=identity.principal,
            agent_id=action.agent_id,
            tool=action.tool.value,
            operation=action.operation,
            resource=action.resource,
            reason=evaluation.reason,
            dimensions_json=json.dumps(dims_serialized),
            metadata_json=json.dumps(metadata),
            created_at=now,
        )
        db.add(record)
        db.commit()

        event = SecurityEvent(
            event_id=event_id,
            event_type=event_type,
            severity=severity_map[evaluation.decision],
            decision=evaluation.decision,
            request_id=action.request_id,
            task_id=action.task_id,
            session_id=identity.session_id,
            approval_id=approval_id,
            principal=identity.principal,
            agent_id=action.agent_id,
            tool=action.tool.value,
            operation=action.operation,
            resource=action.resource,
            reason=evaluation.reason,
            dimensions=dims_serialized,
            metadata=metadata,
            timestamp=now,
        )

        logger.info(
            "Security event emitted",
            extra={"structured_data": event.model_dump(mode="json")},
        )
        for listener in self._listeners:
            listener(event)
        return event

    @staticmethod
    def _event_type_for_decision(decision: DecisionEnum, *, prefix: str) -> str:
        return f"{prefix}_{decision.value}"

    @staticmethod
    def _to_approval_response(record: ApprovalRequestRecord) -> ApprovalRequestResponse:
        return ApprovalRequestResponse(
            approval_id=record.approval_id,
            request_id=record.request_id,
            task_id=record.task_id,
            principal=record.principal,
            agent_id=record.agent_id,
            tool=record.tool,
            operation=record.operation,
            resource=record.resource,
            action_details=json.loads(record.action_details_json),
            reason=record.reason,
            status=ApprovalStatusEnum(record.status),
            created_at=record.created_at,
            expires_at=record.expires_at,
            decided_by=record.decided_by,
            decided_at=record.decided_at,
            used_at=record.used_at,
        )

