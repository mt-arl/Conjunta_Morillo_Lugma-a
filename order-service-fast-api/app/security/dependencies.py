from collections.abc import Callable

from fastapi import HTTPException, Request, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.clients.auth_client import authorize_order_action
from app.schemas.auth import AuthenticatedUser

bearer_scheme = HTTPBearer(
    scheme_name="BearerAuth",
    bearerFormat="JWT",
    description="JWT RS256 generado por SecureShop AUTH Service",
    auto_error=False,
)


def extract_bearer_token(
    credentials: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
) -> str:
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
    return credentials.credentials


def require_order_action(action: str) -> Callable:
    """Para acciones sin propietario previo (orders.create y listado orders.read)."""

    async def dependency(
        request: Request,
        token: str = Security(extract_bearer_token),
    ) -> AuthenticatedUser:
        return await authorize_order_action(
            request.app.state.auth_client,
            token=token,
            action=action,
            request_id=getattr(request.state, "request_id", None),
        )

    return dependency
