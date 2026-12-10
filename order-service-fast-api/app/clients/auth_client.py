from uuid import UUID

import httpx
from fastapi import HTTPException, status
from pydantic import ValidationError

from app.core.config import settings
from app.schemas.auth import AuthenticatedUser, AuthorizationDecision


async def authorize_order_action(
    client: httpx.AsyncClient,
    *,
    token: str,
    action: str,
    resource_id: UUID | None = None,
    resource_owner_id: UUID | None = None,
    request_id: str | None = None,
) -> AuthenticatedUser:
    """
    CWE-290 / CWE-319 / CWE-269:
    Consulta a AUTH por canal interno HTTPS/TLS 1.3 con ORDER_SERVICE_TOKEN
    para validar identidad RS256, roles vigentes en PostgreSQL y política SoD.
    Fail-closed ante cualquier error o indisponibilidad.
    """
    headers = {
        "X-Service-Token": settings.ORDER_SERVICE_TOKEN,
        "Content-Type": "application/json",
    }
    if request_id:
        headers["X-Request-Id"] = request_id

    payload: dict[str, str | None] = {
        "subject_token": token,
        "action": action,
        "resource_id": str(resource_id) if resource_id else None,
        "resource_owner_id": str(resource_owner_id) if resource_owner_id else None,
    }

    try:
        response = await client.post(
            settings.AUTH_CHECK_PATH,
            headers=headers,
            json=payload,
        )
    except httpx.TimeoutException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="El servicio de autorización no respondió a tiempo",
        )
    except httpx.RequestError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="El servicio de autorización no está disponible",
        )

    if response.status_code == 401:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token inválido o sesión expirada",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if response.status_code == 403:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Acceso denegado por política de autorización",
        )

    if response.status_code == 429 or response.status_code >= 500:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Servicio de autorización temporalmente no disponible",
        )

    if response.status_code != 200:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Respuesta inesperada del servicio de autorización",
        )

    try:
        decision = AuthorizationDecision.model_validate(response.json())
    except (ValueError, ValidationError):
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Respuesta inválida del servicio de autorización",
        )

    # Zero Trust (NIST SP 800-207): validar que la decisión corresponde
    # exactamente a la acción y al recurso solicitados (evita confusión/replay).
    if decision.action != action or decision.resource_id != resource_id:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="La decisión del servicio de autorización no coincide con la acción o recurso solicitado",
        )

    if not decision.allowed:
        if decision.reason == "admin_cannot_create_orders":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="El rol ADMIN tiene prohibido crear pedidos por separación de funciones",
            )
        if decision.reason == "sod_self_approval_forbidden":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Conflicto de segregación de funciones (SoD): no puede aprobar ni rechazar su propia orden",
            )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="No posee los roles requeridos para realizar esta operación",
        )

    return AuthenticatedUser(
        userId=decision.subject_id,
        username=decision.username,
        email=decision.email,
        cedula=decision.cedula,
        full_name=decision.full_name,
        roles=decision.roles,
    )
