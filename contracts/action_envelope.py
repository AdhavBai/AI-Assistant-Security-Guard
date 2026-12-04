"""Canonical ActionEnvelope contract shared across Member 1, 2, 3, and 4."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field

from contracts.risk_signals import RiskSignal


class TrustLevel(StrEnum):
    """Trust boundary label separating verified instructions from retrieved content."""

    TRUSTED = "TRUSTED"
    UNTRUSTED = "UNTRUSTED"


class ToolName(StrEnum):
    """MVP tools supported by the Live Security Guard gateway."""

    FILE_READ = "file.read"
    EMAIL_SEND = "email.send"
    DATABASE_QUERY = "database.query"


class ProvenanceRecord(BaseModel):
    """Provenance record for any retrieved or referenced content item."""

    source_id: str = Field(..., min_length=1)
    source_type: str = Field(
        ...,
        min_length=1,
        description="Origin kind such as pdf, webpage, email, database_note, file, or tool_output.",
    )
    origin: str = Field(..., min_length=1, description="Logical synthetic path, URL, or table.")
    trust_level: TrustLevel = TrustLevel.UNTRUSTED
    data_labels: list[str] = Field(default_factory=lambda: ["UNTRUSTED_DATA"])
    retrieved_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ProvenanceMetadata(BaseModel):
    """Structured provenance summary attached to every ActionEnvelope."""

    trust_boundary_enforced: bool = True
    sources: list[ProvenanceRecord] = Field(default_factory=list)
    triggering_source: str | None = None
    untrusted_content_present: bool = False


class ActionEnvelope(BaseModel):
    """Single canonical action envelope sent to Member 1's gateway before tool execution."""

    request_id: str = Field(default_factory=lambda: f"req-{uuid4().hex}")
    task_id: str = Field(..., min_length=1)
    session_id: str = Field(..., min_length=1)
    principal: str = Field(
        ...,
        min_length=1,
        description="Authenticated principal resolved server-side, never supplied by the model.",
    )
    agent_id: str = Field(..., min_length=1)
    tool: ToolName
    operation: str = Field(..., min_length=1)
    resource: str = Field(..., min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    data_labels: list[str] = Field(default_factory=list)
    provenance: ProvenanceMetadata = Field(default_factory=ProvenanceMetadata)
    source_ids: list[str] = Field(default_factory=list)
    triggering_source: str | None = None
    risk_signals: list[RiskSignal] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
