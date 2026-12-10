import hmac
from datetime import datetime, timezone
from decimal import Decimal
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.core.config import settings
from app.crud.audit import record_audit_event
from app.models.product import Product
from app.schemas.auth import AuthenticatedUser

router = APIRouter(
    prefix="/internal/products",
    tags=["Internal Order Integration"],
)


def verify_order_service_token(
    x_service_token: str | None = Header(default=None, alias="X-Service-Token"),
) -> str:
    """CWE-290 / CWE-306: autentica al microservicio ORDER_SERVICE en tiempo constante."""
    if not x_service_token or len(x_service_token) > 512:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Servicio interno no autorizado",
        )
    if not hmac.compare_digest(x_service_token, settings.ORDER_SERVICE_TOKEN):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Servicio interno no autorizado",
        )
    return "ORDER_SERVICE"


class QuoteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    product_ids: list[UUID] = Field(min_length=1, max_length=50)


class QuotedProduct(BaseModel):
    id: UUID
    sku: str
    nombre: str
    precio_venta: Decimal
    stock: int
    estado: bool
    price_updated_by: UUID | None = None

    model_config = ConfigDict(from_attributes=True)


class StockItemRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    product_id: UUID
    quantity: int = Field(ge=1, le=10_000)


class DeductStockRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    order_id: UUID
    actor_id: UUID
    items: list[StockItemRequest] = Field(min_length=1, max_length=50)


@router.post(
    "/quote",
    response_model=list[QuotedProduct],
    status_code=status.HTTP_200_OK,
    summary="Cotización autoritativa de productos para ORDER_SERVICE",
)
def quote_products_endpoint(
    payload: QuoteRequest,
    _service: str = Depends(verify_order_service_token),
    db: Session = Depends(get_db),
):
    unique_ids = list(dict.fromkeys(payload.product_ids))
    stmt = select(Product).where(
        Product.id.in_(unique_ids),
        Product.fecha_eliminacion.is_(None),
    )
    products = db.scalars(stmt).all()
    return [QuotedProduct.model_validate(p) for p in products]


@router.post(
    "/deduct-stock",
    status_code=status.HTTP_200_OK,
    summary="Descuento atómico de stock al aprobar una orden (Zero Trust)",
)
def deduct_stock_endpoint(
    request: Request,
    payload: DeductStockRequest,
    _service: str = Depends(verify_order_service_token),
    db: Session = Depends(get_db),
):
    # Consolidar cantidades por product_id y ordenar por UUID para evitar deadlocks (CWE-362)
    qty_by_product: dict[UUID, int] = {}
    for item in payload.items:
        qty_by_product[item.product_id] = (
            qty_by_product.get(item.product_id, 0) + item.quantity
        )
    ordered_ids = sorted(qty_by_product.keys(), key=str)

    try:
        stmt = (
            select(Product)
            .where(
                Product.id.in_(ordered_ids),
                Product.fecha_eliminacion.is_(None),
            )
            .order_by(Product.id.asc())
            .with_for_update()
        )
        products = list(db.scalars(stmt).all())
        by_id = {p.id: p for p in products}

        changes: list[dict] = []
        now = datetime.now(timezone.utc)

        for pid in ordered_ids:
            product = by_id.get(pid)
            if product is None or not product.estado:
                db.rollback()
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"El producto {pid} no existe o no está activo",
                )
            needed = qty_by_product[pid]
            if product.stock < needed:
                db.rollback()
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        f"Stock insuficiente para {product.sku} ({product.nombre}): "
                        f"disponible {product.stock}, requerido {needed}"
                    ),
                )
            previous_stock = product.stock
            product.stock -= needed
            product.version += 1
            product.updated_by = payload.actor_id
            product.fecha_actualizacion = now
            changes.append(
                {
                    "product_id": str(product.id),
                    "sku": product.sku,
                    "before_stock": previous_stock,
                    "after_stock": product.stock,
                    "deducted": needed,
                }
            )

        db.commit()
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        raise

    # Auditoría inmutable del descuento de stock (CWE-778)
    service_actor = AuthenticatedUser(
        userId=payload.actor_id,
        username="order-service",
        email="order-service@internal.secureshop",
        roles=["RECAUDADOR", "ORDER_SERVICE"],
    )
    record_audit_event(
        db,
        request_id=getattr(request.state, "request_id", "unknown"),
        actor=service_actor,
        action="products.stock.deduct",
        entity_type="order",
        entity_id=payload.order_id,
        status_code=status.HTTP_200_OK,
        changes={"order_id": str(payload.order_id), "items": changes},
    )

    return {
        "order_id": str(payload.order_id),
        "deducted": True,
        "items": changes,
    }
