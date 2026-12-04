"""Simulated email execution adapter (never sends real emails)."""

from datetime import datetime, timezone
from typing import Any
import uuid


class EmailTool:
    """Simulated email adapter supporting draft creation and post-approval simulated sends."""

    def execute(self, operation: str, resource: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if operation not in {"draft", "send"}:
            raise PermissionError(f"Email adapter does not support operation '{operation}'.")

        to_raw = arguments.get("to")
        recipients = [to_raw] if isinstance(to_raw, str) else list(to_raw or [])
        cc_list = list(arguments.get("cc") or [])
        attachments = list(arguments.get("attachments") or [])
        subject = str(arguments.get("subject") or "")
        body = str(arguments.get("body") or "")

        message_id = f"sim_msg_{uuid.uuid4().hex[:12]}"
        if operation == "draft":
            return {
                "simulated": True,
                "delivery_status": "DRAFT_CREATED",
                "message_id": message_id,
                "to": recipients,
                "cc": cc_list,
                "subject": subject,
                "body_preview": body[:160],
                "attachments": attachments,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }

        return {
            "simulated": True,
            "delivery_status": "SIMULATED_SENT",
            "message_id": message_id,
            "to": recipients,
            "cc": cc_list,
            "subject": subject,
            "attachments": attachments,
            "note": "Simulated email execution only; no external SMTP server contacted.",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

