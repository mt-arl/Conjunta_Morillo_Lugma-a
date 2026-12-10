import hmac
import json
from datetime import datetime, timezone
from decimal import Decimal
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.core.config import settings
from app.crud.audit import record_audit_event
from app.models.product import Product
from app.models.stock_deduction import StockDeduction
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
    items: list[DeductedStockItem]


class RestoreStockRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    order_id: UUID
    actor_id: UUID
    reason: str = Field(min_length=3, max_length=200)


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
    items: list[RestoredStockItem]


def _replay_existing_deduction(
    existing: StockDeduction,
    qty_by_product: dict[UUID, int],
) -> DeductStockResponse:
    if existing.status != "DEDUCTED":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"El descuento de stock de la orden {existing.order_id} ya fue "
                f"revertido ({existing.status}) y no puede reaplicarse"
            ),
        )
    stored_raw = json.loads(existing.items_json)
    stored_items = [DeductedStockItem.model_validate(item) for item in stored_raw]
    stored_qty = {item.product_id: item.deducted for item in stored_items}
    if stored_qty != qty_by_product:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Conflicto de idempotencia: la orden {existing.order_id} ya descontó "
                "stock con ítems o cantidades distintas"
            ),
        )
    return DeductStockResponse(
        order_id=existing.order_id,
        deducted=True,
        idempotent_replay=True,
        items=stored_items,
    )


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
    response_model=DeductStockResponse,
    status_code=status.HTTP_200_OK,
    summary="Descuento atómico e idempotente de stock por order_id (Zero Trust)",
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
        existing = db.scalar(
            select(StockDeduction)
            .where(StockDeduction.order_id == payload.order_id)
            .with_for_update()
        )
        if existing is not None:
            response = _replay_existing_deduction(existing, qty_by_product)
            db.commit()
            return response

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

        db.add(
            StockDeduction(
                order_id=payload.order_id,
                actor_id=payload.actor_id,
                status="DEDUCTED",
                items_json=json.dumps(changes),
            )
        )
        db.commit()
    except HTTPException:
        raise
    except IntegrityError:
        # Condición de carrera simultánea por el mismo order_id: responder de forma idempotente
        db.rollback()
        existing = db.scalar(
            select(StockDeduction).where(StockDeduction.order_id == payload.order_id)
        )
        if existing is None:
            raise
        return _replay_existing_deduction(existing, qty_by_product)
    except Exception:
        db.rollback()
        raise

    # Auditoría inmutable del descuento de stock (CWE-778)
    service_actor = AuthenticatedUser(
        userId=payload.actor_id,
        username="order-service",
        email="order-service@internal.secureshop",
        roles=["OPERADOR", "ORDER_SERVICE"],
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

    return DeductStockResponse(
        order_id=payload.order_id,
        deducted=True,
        idempotent_replay=False,
        items=[DeductedStockItem.model_validate(c) for c in changes],
    )


@router.post(
    "/restore-stock",
    response_model=RestoreStockResponse,
    status_code=status.HTTP_200_OK,
    summary="Compensación idempotente de stock si falla la confirmación de la orden",
)
def restore_stock_endpoint(
    request: Request,
    payload: RestoreStockRequest,
    _service: str = Depends(verify_order_service_token),
    db: Session = Depends(get_db),
):
    try:
        deduction = db.scalar(
            select(StockDeduction)
            .where(StockDeduction.order_id == payload.order_id)
            .with_for_update()
        )
        if deduction is None:
            db.commit()
            return RestoreStockResponse(
                order_id=payload.order_id,
                restored=False,
                idempotent_replay=False,
                items=[],
            )

        stored_raw = json.loads(deduction.items_json)
        if deduction.status == "RESTORED":
            db.commit()
            return RestoreStockResponse(
                order_id=payload.order_id,
                restored=True,
                idempotent_replay=True,
                items=[
                    RestoredStockItem(
                        product_id=UUID(item["product_id"]),
                        sku=item["sku"],
                        before_stock=item["after_stock"],
                        after_stock=item["before_stock"],
                        restored=item["deducted"],
                    )
                    for item in stored_raw
                ],
            )

        ordered_items = sorted(stored_raw, key=lambda item: item["product_id"])
        ordered_ids = [UUID(item["product_id"]) for item in ordered_items]
        stmt = (
            select(Product)
            .where(Product.id.in_(ordered_ids))
            .order_by(Product.id.asc())
            .with_for_update()
        )
        products = {p.id: p for p in db.scalars(stmt).all()}

        now = datetime.now(timezone.utc)
        restored_items: list[dict] = []
        for item in ordered_items:
            pid = UUID(item["product_id"])
            qty = int(item["deducted"])
            product = products.get(pid)
            if product is None:
                continue
            before = product.stock
            product.stock += qty
            product.version += 1
            product.updated_by = payload.actor_id
            product.fecha_actualizacion = now
            restored_items.append(
                {
                    "product_id": str(product.id),
                    "sku": product.sku,
                    "before_stock": before,
                    "after_stock": product.stock,
                    "restored": qty,
                }
            )

        deduction.status = "RESTORED"
        deduction.restored_at = now
        db.commit()
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        raise

    service_actor = AuthenticatedUser(
        userId=payload.actor_id,
        username="order-service",
        email="order-service@internal.secureshop",
        roles=["OPERADOR", "ORDER_SERVICE"],
    )
    record_audit_event(
        db,
        request_id=getattr(request.state, "request_id", "unknown"),
        actor=service_actor,
        action="products.stock.restore",
        entity_type="order",
        entity_id=payload.order_id,
        status_code=status.HTTP_200_OK,
        changes={
            "order_id": str(payload.order_id),
            "reason": payload.reason,
            "items": restored_items,
        },
    )

    return RestoreStockResponse(
        order_id=payload.order_id,
        restored=True,
        idempotent_replay=False,
        items=[RestoredStockItem.model_validate(item) for item in restored_items],
    )
