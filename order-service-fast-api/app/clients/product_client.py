from decimal import Decimal
from uuid import UUID

import httpx
from fastapi import HTTPException, status
from pydantic import BaseModel, ValidationError

from app.core.config import settings


class QuotedProduct(BaseModel):
    id: UUID
    sku: str
    nombre: str
    precio_venta: Decimal
    stock: int
    estado: bool
    price_updated_by: UUID | None = None


async def quote_products(
    client: httpx.AsyncClient,
    *,
    product_ids: list[UUID],
    request_id: str | None = None,
) -> dict[UUID, QuotedProduct]:
    """Obtiene precios y stock autoritativos desde Product Service (CWE-840)."""
    headers = {
        "X-Service-Token": settings.ORDER_SERVICE_TOKEN,
        "Content-Type": "application/json",
    }
    if request_id:
        headers["X-Request-Id"] = request_id

    try:
        response = await client.post(
            "/internal/products/quote",
            headers=headers,
            json={"product_ids": [str(pid) for pid in product_ids]},
        )
    except httpx.TimeoutException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Product Service no respondió a tiempo al cotizar productos",
        )
    except httpx.RequestError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Product Service no está disponible",
        )

    if response.status_code != 200:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="No se pudo obtener la cotización autoritativa desde Product Service",
        )

    try:
        items = [QuotedProduct.model_validate(raw) for raw in response.json()]
    except (ValueError, ValidationError):
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Respuesta de cotización inválida desde Product Service",
        )

    return {p.id: p for p in items}


async def deduct_stock(
    client: httpx.AsyncClient,
    *,
    order_id: UUID,
    actor_id: UUID,
    items: list[tuple[UUID, int]],
    request_id: str | None = None,
) -> dict:
    """
    Descuenta stock atómicamente en Product Service cuando RECAUDADOR aprueba la orden.
    Zero Trust: autenticado con ORDER_SERVICE_TOKEN sin otorgar escritura al RECAUDADOR.
    """
    headers = {
        "X-Service-Token": settings.ORDER_SERVICE_TOKEN,
        "Content-Type": "application/json",
    }
    if request_id:
        headers["X-Request-Id"] = request_id

    try:
        response = await client.post(
            "/internal/products/deduct-stock",
            headers=headers,
            json={
                "order_id": str(order_id),
                "actor_id": str(actor_id),
                "items": [
                    {"product_id": str(pid), "quantity": qty}
                    for pid, qty in items
                ],
            },
        )
    except httpx.TimeoutException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Product Service no respondió a tiempo al descontar stock",
        )
    except httpx.RequestError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Product Service no está disponible para descontar stock",
        )

    if response.status_code == 409:
        detail = "Stock insuficiente o producto inactivo al aprobar la orden"
        try:
            body = response.json()
            if isinstance(body, dict) and isinstance(body.get("message"), str):
                detail = body["message"]
        except ValueError:
            pass
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=detail)

    if response.status_code != 200:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="No se pudo completar el descuento de stock en Product Service",
        )

    return response.json()
