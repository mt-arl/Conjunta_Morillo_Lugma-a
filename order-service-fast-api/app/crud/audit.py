import json
from decimal import Decimal
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.models.audit_event import OrderAuditEvent
from app.schemas.auth import AuthenticatedUser


def _json_default(value: Any) -> str:
    if isinstance(value, (Decimal, UUID)):
        return str(value)
    return str(value)


def record_order_audit(
    db: Session,
    *,
    request_id: str,
    actor: AuthenticatedUser,
    action: str,
    order_id: UUID | None,
    status_code: int,
    details: dict[str, Any] | None = None,
) -> OrderAuditEvent:
    """CWE-778: persiste evento de auditoría sin secretos ni tokens."""
    event = OrderAuditEvent(
        request_id=request_id[:64],
        actor_id=actor.userId,
        actor_roles=",".join(actor.roles)[:120],
        action=action[:80],
        order_id=order_id,
        status_code=status_code,
        details_json=(
            json.dumps(details, default=_json_default, ensure_ascii=False)
            if details is not None
            else None
        ),
    )
    db.add(event)
    db.commit()
    return event
