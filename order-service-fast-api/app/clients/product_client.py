from decimal import Decimal
from uuid import UUID

import httpx
from fastapi import HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.core.config import settings


class QuotedProduct(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    sku: str
    nombre: str
    precio_venta: Decimal
    stock: int
    estado: bool
    price_updated_by: UUID | None = None


class DeductedStockItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    product_id: UUID
    sku: str
    before_stock: int = Field(ge=0)
    after_stock: int = Field(ge=0)
    deducted: int = Field(ge=1)


class DeductStockResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    order_id: UUID
    deducted: bool
    idempotent_replay: bool = False
    items: list[DeductedStockItem] = Field(min_length=1)


class RestoredStockItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    product_id: UUID
    sku: str
    before_stock: int = Field(ge=0)
    after_stock: int = Field(ge=0)
    restored: int = Field(ge=1)


class RestoreStockResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    order_id: UUID
    restored: bool
    idempotent_replay: bool = False
    items: list[RestoredStockItem] = Field(default_factory=list)


async def quote_products(
    client: httpx.AsyncClient,
    *,
    product_ids: list[UUID],
    request_id: str | None = None,
) -> dict[UUID, QuotedProduct]:
    """Obtiene precios y stock autoritativos desde Product Service (CWE-472)."""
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
        raw_body = response.json()
        if not isinstance(raw_body, list):
            raise ValueError("La cotización debe ser una lista JSON")
        items = [QuotedProduct.model_validate(raw) for raw in raw_body]
    except (ValueError, ValidationError):
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Respuesta de cotización inválida desde Product Service",
        )

    requested_ids = set(product_ids)
    quoted: dict[UUID, QuotedProduct] = {}
    for product in items:
        if product.id not in requested_ids:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Product Service devolvió un producto no solicitado en la cotización",
            )
        quoted[product.id] = product

    return quoted


async def deduct_stock(
    client: httpx.AsyncClient,
    *,
    order_id: UUID,
    actor_id: UUID,
    items: list[tuple[UUID, int]],
    request_id: str | None = None,
) -> dict:
    """
    Descuenta stock atómica e idempotentemente en Product Service cuando OPERADOR
    aprueba la orden. Zero Trust: autenticado con ORDER_SERVICE_TOKEN y validación
    estricta del esquema y correspondencia de order_id/ítems en la respuesta.
    """
    headers = {
        "X-Service-Token": settings.ORDER_SERVICE_TOKEN,
        "Content-Type": "application/json",
    }
    if request_id:
        headers["X-Request-Id"] = request_id

    expected_qty: dict[UUID, int] = {}
    for pid, qty in items:
        expected_qty[pid] = expected_qty.get(pid, 0) + qty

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
            if isinstance(body, dict):
                if isinstance(body.get("message"), str):
                    detail = body["message"]
                elif isinstance(body.get("detail"), str):
                    detail = body["detail"]
        except ValueError:
            pass
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=detail)

    if response.status_code != 200:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="No se pudo completar el descuento de stock en Product Service",
        )

    try:
        result = DeductStockResponse.model_validate(response.json())
    except (ValueError, ValidationError):
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Respuesta de descuento de stock inválida desde Product Service",
        )

    returned_qty: dict[UUID, int] = {}
    for item in result.items:
        if item.product_id in returned_qty:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Respuesta de descuento de stock duplicada desde Product Service",
            )
        if item.before_stock - item.deducted != item.after_stock:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Inconsistencia aritmética en el descuento de stock recibido",
            )
        returned_qty[item.product_id] = item.deducted

    if (
        result.order_id != order_id
        or not result.deducted
        or returned_qty != expected_qty
    ):
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="La confirmación de descuento de stock no corresponde a la orden enviada",
        )

    return result.model_dump(mode="json")


async def restore_stock(
    client: httpx.AsyncClient,
    *,
    order_id: UUID,
    actor_id: UUID,
    reason: str,
    request_id: str | None = None,
) -> dict:
    """
    Compensación idempotente de inventario en Product Service cuando falla
    la confirmación final en order-db tras haberse descontado stock.
    """
    headers = {
        "X-Service-Token": settings.ORDER_SERVICE_TOKEN,
        "Content-Type": "application/json",
    }
    if request_id:
        headers["X-Request-Id"] = request_id

    try:
        response = await client.post(
            "/internal/products/restore-stock",
            headers=headers,
            json={
                "order_id": str(order_id),
                "actor_id": str(actor_id),
                "reason": reason,
            },
        )
    except httpx.TimeoutException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Product Service no respondió a tiempo al revertir stock",
        )
    except httpx.RequestError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Product Service no está disponible para revertir stock",
        )

    if response.status_code != 200:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="No se pudo completar la compensación de stock en Product Service",
        )

    try:
        result = RestoreStockResponse.model_validate(response.json())
    except (ValueError, ValidationError):
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Respuesta de compensación de stock inválida desde Product Service",
        )

    if result.order_id != order_id:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="La confirmación de compensación de stock no corresponde a la orden enviada",
        )

    return result.model_dump(mode="json")
