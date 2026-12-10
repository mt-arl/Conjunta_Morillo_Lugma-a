from collections.abc import Callable
from uuid import UUID

from fastapi import HTTPException, Request, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.clients.user_service import authorize_action
from app.schemas.auth import AuthenticatedUser

bearer_scheme = HTTPBearer(
    scheme_name="BearerAuth",
    bearerFormat="JWT",
    description="JWT RS256 generado por SecureShop AUTH Service",
    auto_error=False,
)


def require_action(
    action: str,
    resource_id_param: str | None = None,
) -> Callable:
    """
    Dependencia Zero Trust para FastAPI:
    Exige Bearer token y consulta a AUTH sobre TLS 1.3 una decisión vigente
    para la acción solicitada (sin confiar en cabeceras de rol del cliente).
    """

    async def action_dependency(
        request: Request,
        credentials: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
    ) -> AuthenticatedUser:
        if credentials is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Se requiere un token de acceso",
                headers={"WWW-Authenticate": "Bearer"},
            )

        if credentials.scheme.lower() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Esquema de autenticación inválido",
                headers={"WWW-Authenticate": "Bearer"},
            )

        resource_uuid: UUID | None = None
        if resource_id_param and resource_id_param in request.path_params:
            try:
                resource_uuid = UUID(str(request.path_params[resource_id_param]))
            except ValueError:
                resource_uuid = None

        request_id = getattr(request.state, "request_id", None)
        client = request.app.state.user_service_client

        return await authorize_action(
            client=client,
            token=credentials.credentials,
            action=action,
            resource_id=resource_uuid,
            request_id=request_id,
        )

    return action_dependency
