import json
from decimal import Decimal
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.models.audit_event import ProductAuditEvent
from app.schemas.auth import AuthenticatedUser


def _json_default(value: Any) -> str:
    if isinstance(value, (Decimal, UUID)):
        return str(value)
    return str(value)


def record_audit_event(
    db: Session,
    *,
    request_id: str,
    actor: AuthenticatedUser,
    action: str,
    entity_type: str,
    entity_id: UUID | None,
    status_code: int,
    changes: dict[str, Any] | None = None,
) -> ProductAuditEvent:
    """CWE-778: persiste evento de auditoría sin secretos ni tokens."""
    event = ProductAuditEvent(
        request_id=request_id[:64],
        actor_id=actor.userId,
        actor_roles=",".join(actor.roles)[:120],
        action=action[:80],
        entity_type=entity_type[:40],
        entity_id=entity_id,
        status_code=status_code,
        changes_json=(
            json.dumps(changes, default=_json_default, ensure_ascii=False)
            if changes is not None
            else None
        ),
    )
    db.add(event)
    db.commit()
    return event
