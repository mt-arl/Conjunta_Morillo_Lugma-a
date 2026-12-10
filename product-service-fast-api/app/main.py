import logging
import ssl
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.v1.api import api_router
from app.api.v1.endpoints.internal_stock import router as internal_stock_router
from app.core.config import settings
from app.db.init_db import init_db
from app.db.seed import seed_database
from app.security.middleware import (
    RateLimitMiddleware,
    RequestIdMiddleware,
    SecurityHeadersMiddleware,
)

logger = logging.getLogger("product-service")


def _build_auth_ssl_context() -> ssl.SSLContext:
    """CWE-290 / CWE-319: TLS 1.3 obligatorio con verificación estricta de CA."""
    ca_path = Path(settings.AUTH_CA_CERT_PATH)
    if not ca_path.is_file():
        raise RuntimeError(
            f"No se encontró el certificado CA de AUTH en: {ca_path}"
        )
    ctx = ssl.create_default_context(cafile=str(ca_path))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    return ctx


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()

    if settings.ENABLE_SEED and settings.ENVIRONMENT != "production":
        seed_database()

    if not settings.AUTH_INTERNAL_URL.startswith("https://"):
        raise RuntimeError(
            "AUTH_INTERNAL_URL debe usar HTTPS (TLS 1.3) para comunicación entre servicios"
        )

    timeout = httpx.Timeout(
        settings.AUTH_TIMEOUT_SECONDS,
        connect=2.0,
    )
    ssl_ctx = _build_auth_ssl_context()

    app.state.user_service_client = httpx.AsyncClient(
        base_url=settings.AUTH_INTERNAL_URL.rstrip("/"),
        timeout=timeout,
        verify=ssl_ctx,
        follow_redirects=False,
    )

    try:
        yield
    finally:
        await app.state.user_service_client.aclose()


# CWE-200: desactivar documentación interactiva en producción
is_prod = settings.ENVIRONMENT == "production"
app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Microservicio seguro de gestión de productos y categorías (SecureShop)",
    lifespan=lifespan,
    docs_url=None if is_prod else "/docs",
    redoc_url=None if is_prod else "/redoc",
    openapi_url=None if is_prod else "/openapi.json",
)

# Orden de middlewares: el último añadido se ejecuta primero
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Content-Type", "Accept", "Authorization", "X-Request-Id"],
    max_age=86400,
)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(RequestIdMiddleware)


# ============================================
# Manejadores globales sanitizados (CWE-200)
# ============================================
@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "statusCode": exc.status_code,
            "message": exc.detail,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "path": request.url.path,
            "requestId": getattr(request.state, "request_id", None),
        },
        headers=exc.headers,
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    if is_prod:
        message: str | list[str] = "Datos de entrada inválidos"
    else:
        message = [
            f"{'.'.join(str(p) for p in err.get('loc', ()))}: {err.get('msg', 'inválido')}"
            for err in exc.errors()
        ]
    return JSONResponse(
        status_code=422,
        content={
            "statusCode": 422,
            "message": message,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "path": request.url.path,
            "requestId": getattr(request.state, "request_id", None),
        },
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.error(
        "Error interno en %s %s [requestId=%s]",
        request.method,
        request.url.path,
        getattr(request.state, "request_id", None),
        exc_info=exc,
    )
    return JSONResponse(
        status_code=500,
        content={
            "statusCode": 500,
            "message": "Internal server error",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "path": request.url.path,
            "requestId": getattr(request.state, "request_id", None),
        },
    )


@app.get("/health", tags=["Health"])
def health():
    return {
        "status": "ok",
        "service": settings.APP_NAME,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


app.include_router(api_router, prefix=settings.API_V1_STR)
app.include_router(internal_stock_router)
