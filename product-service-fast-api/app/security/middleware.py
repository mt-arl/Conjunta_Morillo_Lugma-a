import re
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from uuid import uuid4

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import settings

REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


class RequestIdMiddleware(BaseHTTPMiddleware):
    """CWE-117 / CWE-290: valida formato estricto de X-Request-Id o genera UUID v4."""

    async def dispatch(self, request: Request, call_next):
        received = request.headers.get("X-Request-Id")
        if received and REQUEST_ID_PATTERN.fullmatch(received):
            request_id = received
        else:
            request_id = str(uuid4())

        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["X-Request-Id"] = request_id
        return response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """CWE-693: inyecta cabeceras HTTP defensivas en todas las respuestas."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Cache-Control"] = "no-store"

        # Permitir estilos/scripts locales de Swagger solo en /docs en desarrollo
        if settings.ENVIRONMENT != "production" and request.url.path.startswith(("/docs", "/redoc")):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; img-src 'self' data: https:; "
                "style-src 'self' 'unsafe-inline' https:; script-src 'self' 'unsafe-inline' https:;"
            )
        else:
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
            )
        return response


class RateLimitMiddleware(BaseHTTPMiddleware):
    """CWE-770: limitación de velocidad por IP y tipo de operación (lectura vs escritura)."""

    def __init__(self, app):
        super().__init__(app)
        self._buckets: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    async def dispatch(self, request: Request, call_next):
        if request.url.path == "/health":
            return await call_next(request)

        client_ip = request.client.host if request.client else "unknown"
        bucket_type = "write" if request.method in WRITE_METHODS else "read"
        limit = (
            settings.RATE_LIMIT_WRITE_PER_MIN
            if bucket_type == "write"
            else settings.RATE_LIMIT_READ_PER_MIN
        )
        window_seconds = 60.0
        now = time.monotonic()

        key = (client_ip, bucket_type)
        entries = self._buckets[key]
        while entries and now - entries[0] > window_seconds:
            entries.popleft()

        if len(entries) >= limit:
            retry_after = max(1, int(window_seconds - (now - entries[0])))
            request_id = getattr(request.state, "request_id", None)
            return JSONResponse(
                status_code=429,
                content={
                    "statusCode": 429,
                    "message": "Demasiadas solicitudes; intente nuevamente más tarde",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "path": request.url.path,
                    "requestId": request_id,
                },
                headers={
                    "Retry-After": str(retry_after),
                    "X-RateLimit-Limit": str(limit),
                    "X-RateLimit-Remaining": "0",
                },
            )

        entries.append(now)
        remaining = max(0, limit - len(entries))
        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(limit)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response
