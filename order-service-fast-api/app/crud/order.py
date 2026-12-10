from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
from uuid import UUID

from sqlalchemy import func, select, text, update
from sqlalchemy.orm import Session, selectinload

from app.clients.product_client import QuotedProduct
from app.core.config import settings
from app.models.order import Order, OrderItem, OrderStatus
from app.schemas.auth import AuthenticatedUser
from app.schemas.order import OrderCreate


class OrderStateConflictError(Exception):
    """Error lanzado ante transición inválida o colisión de versión (CWE-840 / CWE-362)."""


TWO_DECIMALS = Decimal("0.01")


def _money(value: Decimal) -> Decimal:
    return value.quantize(TWO_DECIMALS, rounding=ROUND_HALF_UP)


def _next_invoice_number(db: Session) -> str:
    seq_val = db.execute(text("SELECT nextval('order_invoice_seq')")).scalar_one()
    year = datetime.now(timezone.utc).year
    return f"{settings.INVOICE_PREFIX}-{year}-{int(seq_val):06d}"


def create_order(
    db: Session,
    *,
    payload: OrderCreate,
    client_user: AuthenticatedUser,
    quoted_products: dict[UUID, QuotedProduct],
) -> Order:
    """
    Crea la orden/factura en estado PENDIENTE calculando todos los montos
    exclusivamente en servidor con los precios autoritativos de Product Service.
    """
    order_items: list[OrderItem] = []
    subtotal = Decimal("0.00")

    for req_item in payload.items:
        product = quoted_products[req_item.product_id]
        unit_price = _money(Decimal(product.precio_venta))
        line_total = _money(unit_price * req_item.quantity)
        subtotal += line_total
        order_items.append(
            OrderItem(
                product_id=product.id,
                product_sku=product.sku,
                product_name=product.nombre,
                unit_price=unit_price,
                quantity=req_item.quantity,
                line_total=line_total,
            )
        )

    subtotal = _money(subtotal)
    tax_rate = settings.TAX_RATE
    tax_amount = _money(subtotal * tax_rate)
    total_amount = _money(subtotal + tax_amount)

    invoice_number = _next_invoice_number(db)

    order = Order(
        invoice_number=invoice_number,
        client_id=client_user.userId,
        client_username=client_user.username,
        client_email=client_user.email,
        client_name=client_user.full_name or client_user.username,
        client_identification=client_user.cedula,
        shipping_address=payload.shipping_address,
        subtotal=subtotal,
        tax_rate=tax_rate,
        tax_amount=tax_amount,
        total_amount=total_amount,
        status=OrderStatus.PENDIENTE.value,
        version=1,
        items=order_items,
    )
    try:
        db.add(order)
        db.commit()
    except Exception:
        db.rollback()
        raise
    db.refresh(order)
    return get_order(db, order.id)  # type: ignore[return-value]


def get_order(db: Session, order_id: UUID) -> Order | None:
    stmt = (
        select(Order)
        .options(selectinload(Order.items))
        .where(Order.id == order_id)
    )
    return db.scalar(stmt)


def list_orders(
    db: Session,
    *,
    skip: int = 0,
    limit: int = 20,
    client_id: UUID | None = None,
    status_filter: OrderStatus | None = None,
) -> tuple[list[Order], int]:
    conditions = []
    if client_id is not None:
        conditions.append(Order.client_id == client_id)
    if status_filter is not None:
        conditions.append(Order.status == status_filter.value)

    count_stmt = select(func.count(Order.id))
    if conditions:
        count_stmt = count_stmt.where(*conditions)
    total = int(db.scalar(count_stmt) or 0)

    data_stmt = (
        select(Order)
        .options(selectinload(Order.items))
        .order_by(Order.created_at.desc())
        .offset(skip)
        .limit(limit)
    )
    if conditions:
        data_stmt = data_stmt.where(*conditions)

    rows = list(db.scalars(data_stmt).all())
    return rows, total


def transition_order_status(
    db: Session,
    *,
    order: Order,
    new_status: OrderStatus,
    reviewer_id: UUID,
    expected_version: int | None = None,
    rejection_reason: str | None = None,
    commit: bool = True,
) -> Order:
    """
    CWE-362 / CWE-1288: transición atómica PENDIENTE -> APROBADA/RECHAZADA
    serializada con bloqueo de fila (SELECT ... FOR UPDATE) y control de
    concurrencia optimista (version). Permite commit diferido para coordinar
    con el descuento idempotente de stock en Product Service.
    """
    locked_stmt = (
        select(Order)
        .where(Order.id == order.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    locked_order = db.scalar(locked_stmt)
    if locked_order is None:
        db.rollback()
        raise OrderStateConflictError("La orden no existe o no está disponible")

    if locked_order.status != OrderStatus.PENDIENTE.value:
        db.rollback()
        raise OrderStateConflictError(
            f"La orden {locked_order.invoice_number} ya se encuentra en estado {locked_order.status} y no puede modificarse"
        )

    current_version = locked_order.version
    if expected_version is not None and expected_version != current_version:
        db.rollback()
        raise OrderStateConflictError(
            "Conflicto de concurrencia: la versión de la orden ha cambiado"
        )

    now = datetime.now(timezone.utc)
    stmt = (
        update(Order)
        .where(
            Order.id == locked_order.id,
            Order.status == OrderStatus.PENDIENTE.value,
            Order.version == current_version,
        )
        .values(
            status=new_status.value,
            reviewed_by=reviewer_id,
            reviewed_at=now,
            rejection_reason=rejection_reason,
            version=current_version + 1,
            updated_at=now,
        )
    )
    result = db.execute(stmt)
    if result.rowcount == 0:
        db.rollback()
        raise OrderStateConflictError(
            "Conflicto de concurrencia: la orden fue procesada simultáneamente por otra solicitud"
        )

    if commit:
        db.commit()
        db.expire_all()
        refreshed = get_order(db, locked_order.id)
        assert refreshed is not None
        return refreshed

    db.flush()
    return locked_order
