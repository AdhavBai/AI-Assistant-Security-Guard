"""FastAPI entry point, API routes, dependency injection, and centralized exception handling."""

from contextlib import asynccontextmanager
import json
from typing import Any
import uuid

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.auth import (
    AuthenticatedPrincipal,
    authenticate_user,
    get_current_principal,
    require_roles,
    seed_demo_accounts,
)
from backend.app.config import get_settings
from backend.app.database import SessionLocal, get_db, init_db, utc_now
from backend.app.gateway.service import SecurityGatewayService
from backend.app.logging_config import configure_logging
from backend.app.models import ApprovalRequestRecord, PolicyRuleRecord, SecurityEventRecord, TaskRecord
from backend.app.policy.rules import seed_demo_policies
from backend.app.schemas import (
    ApprovalDecisionInput,
    ApprovalRequestResponse,
    ApprovalStatusEnum,
    CanonicalActionRequest,
    DecisionEnum,
    GatewayDecisionResponse,
    GatewayExecuteRequest,
    HealthResponse,
    LoginRequest,
    LoginResponse,
    PolicyRuleSchema,
    PrincipalProfile,
    RoleEnum,
    SecurityEvent,
    TaskCreateRequest,
    TaskResponse,
    ToolEnum,
)
from backend.app.utils.security import redact_sensitive_data


settings = get_settings()
logger = configure_logging(settings.log_level)
_gateway_service = SecurityGatewayService(workspace_root=settings.workspace_root)


def get_gateway_service() -> SecurityGatewayService:
    """Dependency returning the shared SecurityGatewayService instance."""
    return _gateway_service


def initialize_application_state(db: Session) -> None:
    """Initialize database tables, demo workspace, and synthetic seed data."""
    init_db(bind_engine := db.get_bind())
    _ = bind_engine
    (settings.workspace_root / "approved").mkdir(parents=True, exist_ok=True)
    if settings.seed_demo_data:
        seed_demo_accounts(db)
        seed_demo_policies(db)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    db = SessionLocal()
    try:
        initialize_application_state(db)
    finally:
        db.close()
    logger.info("Live Security Guard backend initialized.")
    yield


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Member 1 Runtime Security Gateway enforcing deterministic policies between AI agents and tools.",
    lifespan=lifespan,
)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    """Return structured 422 JSON without leaking sensitive values."""
    encoded_errors = jsonable_encoder(
        exc.errors(),
        custom_encoder={Exception: lambda e: str(e)},
    )
    safe_errors = redact_sensitive_data(encoded_errors)
    return JSONResponse(
        status_code=422,
        content={
            "error": "ValidationError",
            "message": "Action or request payload failed strict canonical schema validation.",
            "details": safe_errors,
        },
    )


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
    """Centralized HTTPException formatter."""
    detail = redact_sensitive_data(exc.detail)
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": "HTTPException",
            "status_code": exc.status_code,
            "detail": detail,
        },
        headers=exc.headers,
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Catch-all error handler preventing internal stack trace or secret exposure."""
    logger.exception("Unhandled gateway error on %s", request.url.path)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": "InternalServerError",
            "message": "An unexpected internal security gateway error occurred.",
        },
    )


# ---------------------------------------------------------------------------
# Health & Auth Endpoints
# ---------------------------------------------------------------------------


@app.get("/api/health", response_model=HealthResponse, tags=["System"])
def health_check(db: Session = Depends(get_db)) -> HealthResponse:
    """Return backend and database health status."""
    db_status = "connected"
    overall = "healthy"
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_status = "error"
        overall = "degraded"

    return HealthResponse(
        status=overall,
        service=settings.app_name,
        version=settings.app_version,
        database=db_status,
        timestamp=utc_now(),
    )


@app.post("/api/auth/login", response_model=LoginResponse, tags=["Authentication"])
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> LoginResponse:
    """Authenticate synthetic demo account and return a Bearer session token."""
    raw_token, session, account = authenticate_user(db, payload.principal, payload.password)
    return LoginResponse(
        access_token=raw_token,
        token_type="bearer",
        session_id=session.session_id,
        principal=account.principal,
        display_name=account.display_name,
        role=RoleEnum(account.role),
        tenant_id=account.tenant_id,
        expires_at=session.expires_at,
    )


@app.get("/api/auth/me", response_model=PrincipalProfile, tags=["Authentication"])
def read_current_identity(
    identity: AuthenticatedPrincipal = Depends(get_current_principal),
) -> PrincipalProfile:
    """Return server-resolved authenticated principal and role."""
    return PrincipalProfile(
        principal=identity.principal,
        display_name=identity.display_name,
        role=identity.role,
        tenant_id=identity.tenant_id,
        session_id=identity.session_id,
    )


# ---------------------------------------------------------------------------
# Task Management
# ---------------------------------------------------------------------------


@app.post("/api/tasks", response_model=TaskResponse, status_code=status.HTTP_201_CREATED, tags=["Tasks"])
def create_task(
    payload: TaskCreateRequest,
    identity: AuthenticatedPrincipal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> TaskResponse:
    """Create a scoped task associated with the authenticated principal's session."""
    task_id = payload.task_id or f"task_{uuid.uuid4().hex[:12]}"
    existing = db.query(TaskRecord).filter_by(task_id=task_id).first()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Task '{task_id}' already exists.",
        )

    allowed_tools = [t.value for t in payload.allowed_tools]
    record = TaskRecord(
        task_id=task_id,
        title=payload.title,
        description=payload.description,
        owner_principal=identity.principal,
        tenant_id=identity.tenant_id,
        session_id=identity.session_id,
        allowed_tools_json=json.dumps(allowed_tools),
        allowed_resources_json=json.dumps(payload.allowed_resources),
        status="ACTIVE",
        created_at=utc_now(),
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return TaskResponse(
        task_id=record.task_id,
        title=record.title,
        description=record.description,
        owner_principal=record.owner_principal,
        tenant_id=record.tenant_id,
        session_id=record.session_id,
        allowed_tools=allowed_tools,
        allowed_resources=payload.allowed_resources,
        status=record.status,
        created_at=record.created_at,
    )


# ---------------------------------------------------------------------------
# Security Gateway Core Endpoints
# ---------------------------------------------------------------------------


@app.post("/api/agent/propose", response_model=GatewayDecisionResponse, tags=["Security Gateway"])
def agent_propose_action(
    action: CanonicalActionRequest,
    identity: AuthenticatedPrincipal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    gateway: SecurityGatewayService = Depends(get_gateway_service),
) -> GatewayDecisionResponse:
    """Receive a proposed action from an AI agent, enforce policy, and broker execution if ALLOW."""
    return gateway.propose_action(db=db, identity=identity, action=action)


@app.post("/api/gateway/evaluate", response_model=GatewayDecisionResponse, tags=["Security Gateway"])
def evaluate_gateway_action(
    action: CanonicalActionRequest,
    identity: AuthenticatedPrincipal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    gateway: SecurityGatewayService = Depends(get_gateway_service),
) -> GatewayDecisionResponse:
    """Evaluate a canonical action through the 7-dimension deterministic policy engine."""
    return gateway.evaluate_only(db=db, identity=identity, action=action)


@app.post("/api/gateway/execute", response_model=GatewayDecisionResponse, tags=["Security Gateway"])
def execute_gateway_action(
    payload: GatewayExecuteRequest,
    identity: AuthenticatedPrincipal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    gateway: SecurityGatewayService = Depends(get_gateway_service),
) -> GatewayDecisionResponse:
    """Revalidate policy and one-time approval before executing an authorized action."""
    return gateway.execute_action(
        db=db,
        identity=identity,
        action=payload.action,
        approval_id=payload.approval_id,
    )


# ---------------------------------------------------------------------------
# Policy Inspection & Authorized Modification
# ---------------------------------------------------------------------------


@app.get("/api/policies", response_model=list[PolicyRuleSchema], tags=["Policies"])
def list_policies(
    identity: AuthenticatedPrincipal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> list[PolicyRuleSchema]:
    """List demonstration and admin-configured gateway policies."""
    _ = identity
    records = db.query(PolicyRuleRecord).order_by(PolicyRuleRecord.priority.asc(), PolicyRuleRecord.rule_id.asc()).all()
    return [
        PolicyRuleSchema(
            rule_id=r.rule_id,
            name=r.name,
            description=r.description,
            tool=ToolEnum(r.tool),
            operation=r.operation,
            resource_pattern=r.resource_pattern,
            effect=DecisionEnum(r.effect),
            priority=r.priority,
            is_enabled=r.is_enabled,
        )
        for r in records
    ]


@app.post("/api/policies", response_model=PolicyRuleSchema, status_code=status.HTTP_201_CREATED, tags=["Policies"])
def upsert_policy(
    payload: PolicyRuleSchema,
    admin: AuthenticatedPrincipal = Depends(require_roles(RoleEnum.ADMIN)),
    db: Session = Depends(get_db),
) -> PolicyRuleSchema:
    """Create or update a non-baseline policy rule (strictly ADMIN-only)."""
    existing = db.query(PolicyRuleRecord).filter_by(rule_id=payload.rule_id).first()
    if existing is not None:
        if existing.is_system_baseline:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"System baseline policy '{payload.rule_id}' cannot be weakened or overwritten.",
            )
        existing.name = payload.name
        existing.description = payload.description
        existing.tool = payload.tool.value
        existing.operation = payload.operation
        existing.resource_pattern = payload.resource_pattern
        existing.effect = payload.effect.value
        existing.priority = payload.priority
        existing.is_enabled = payload.is_enabled
        existing.updated_at = utc_now()
        db.commit()
        db.refresh(existing)
        rec = existing
    else:
        rec = PolicyRuleRecord(
            rule_id=payload.rule_id,
            name=payload.name,
            description=payload.description,
            tool=payload.tool.value,
            operation=payload.operation,
            resource_pattern=payload.resource_pattern,
            effect=payload.effect.value,
            priority=payload.priority,
            is_enabled=payload.is_enabled,
            is_system_baseline=False,
            created_by=admin.principal,
            created_at=utc_now(),
            updated_at=utc_now(),
        )
        db.add(rec)
        db.commit()
        db.refresh(rec)

    return PolicyRuleSchema(
        rule_id=rec.rule_id,
        name=rec.name,
        description=rec.description,
        tool=ToolEnum(rec.tool),
        operation=rec.operation,
        resource_pattern=rec.resource_pattern,
        effect=DecisionEnum(rec.effect),
        priority=rec.priority,
        is_enabled=rec.is_enabled,
    )


# ---------------------------------------------------------------------------
# Human Approval Interface (for Member 4 Dashboard Integration)
# ---------------------------------------------------------------------------


@app.get("/api/approvals", response_model=list[ApprovalRequestResponse], tags=["Approvals"])
def list_approvals(
    status_filter: ApprovalStatusEnum | None = None,
    identity: AuthenticatedPrincipal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> list[ApprovalRequestResponse]:
    """List approval requests (REVIEWER/ADMIN see all; USER/AGENT see own)."""
    query = db.query(ApprovalRequestRecord)
    if identity.role not in (RoleEnum.REVIEWER, RoleEnum.ADMIN):
        query = query.filter(ApprovalRequestRecord.principal == identity.principal)
    if status_filter is not None:
        query = query.filter(ApprovalRequestRecord.status == status_filter.value)
    records = query.order_by(ApprovalRequestRecord.created_at.desc()).all()
    return [SecurityGatewayService._to_approval_response(r) for r in records]


@app.get("/api/approvals/{approval_id}", response_model=ApprovalRequestResponse, tags=["Approvals"])
def get_approval(
    approval_id: str,
    identity: AuthenticatedPrincipal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> ApprovalRequestResponse:
    """Retrieve a single approval request by ID."""
    record = db.query(ApprovalRequestRecord).filter_by(approval_id=approval_id).first()
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found.")
    if identity.role not in (RoleEnum.REVIEWER, RoleEnum.ADMIN) and record.principal != identity.principal:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to view this approval.")
    return SecurityGatewayService._to_approval_response(record)


@app.post("/api/approvals/{approval_id}/decide", response_model=ApprovalRequestResponse, tags=["Approvals"])
def decide_approval(
    approval_id: str,
    payload: ApprovalDecisionInput,
    reviewer: AuthenticatedPrincipal = Depends(require_roles(RoleEnum.REVIEWER, RoleEnum.ADMIN)),
    db: Session = Depends(get_db),
    gateway: SecurityGatewayService = Depends(get_gateway_service),
) -> ApprovalRequestResponse:
    """Approve or reject a pending action request (REVIEWER or ADMIN only)."""
    return gateway.decide_approval(db=db, reviewer=reviewer, approval_id=approval_id, payload=payload)


# ---------------------------------------------------------------------------
# Structured Security Events Feed (Interface for Members 3 & 4)
# ---------------------------------------------------------------------------


@app.get("/api/security-events", response_model=list[SecurityEvent], tags=["Security Events"])
def list_security_events(
    limit: int = 100,
    identity: AuthenticatedPrincipal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> list[SecurityEvent]:
    """Return structured security events for Member 3 (ATEE/DTDE) and Member 4 (Audit/Dashboard)."""
    bounded_limit = max(1, min(limit, 500))
    query = db.query(SecurityEventRecord)
    if identity.role not in (RoleEnum.REVIEWER, RoleEnum.ADMIN):
        query = query.filter(SecurityEventRecord.principal == identity.principal)
    records = query.order_by(SecurityEventRecord.created_at.desc()).limit(bounded_limit).all()

    events: list[SecurityEvent] = []
    for rec in records:
        events.append(
            SecurityEvent(
                event_id=rec.event_id,
                event_type=rec.event_type,
                severity=rec.severity,  # type: ignore[arg-type]
                decision=DecisionEnum(rec.decision),
                request_id=rec.request_id,
                task_id=rec.task_id,
                session_id=rec.session_id,
                approval_id=rec.approval_id,
                principal=rec.principal,
                agent_id=rec.agent_id,
                tool=rec.tool,
                operation=rec.operation,
                resource=rec.resource,
                reason=rec.reason,
                dimensions=json.loads(rec.dimensions_json or "{}"),
                metadata=json.loads(rec.metadata_json or "{}"),
                timestamp=rec.created_at,
            )
        )
    return events
