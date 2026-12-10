import logging
import math
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Security, status
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.clients.auth_client import authorize_order_action
from app.clients.product_client import deduct_stock, quote_products, restore_stock

logger = logging.getLogger("order-service")
from app.crud.audit import record_order_audit
from app.crud.order import (
    OrderStateConflictError,
    create_order,
    get_order,
    list_orders,
    transition_order_status,
)
from app.models.order import OrderStatus
from app.schemas.auth import AuthenticatedUser
from app.schemas.order import (
    OrderApproveRequest,
    OrderCreate,
    OrderListMeta,
    OrderListResponse,
    OrderRead,
    OrderRejectRequest,
)
from app.security.dependencies import extract_bearer_token, require_order_action

router = APIRouter(
    prefix="/orders",
    tags=["Orders (Facturas)"],
)


@router.post(
    "/",
    response_model=OrderRead,
    status_code=status.HTTP_201_CREATED,
    summary="Crear orden / factura",
    description=(
        "Crea una nueva orden en estado PENDIENTE. El cliente solo envía los productos "
        "y cantidades; la identidad proviene de AUTH y los precios/totales se calculan "
        "exclusivamente en servidor consultando Product Service."
    ),
)
async def create_order_endpoint(
    request: Request,
    payload: OrderCreate,
    current_user: AuthenticatedUser = Depends(require_order_action("orders.create")),
    db: Session = Depends(get_db),
):
    request_id = getattr(request.state, "request_id", "unknown")
    product_ids = [item.product_id for item in payload.items]

    quoted = await quote_products(
        request.app.state.product_client,
        product_ids=product_ids,
        request_id=request_id,
    )

    # Verificar existencia, estado activo, stock y regla anti-autocompra tras manipular precio
    for item in payload.items:
        product = quoted.get(item.product_id)
        if product is None or not product.estado:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Producto no encontrado o inactivo: {item.product_id}",
            )
        if (
            product.price_updated_by is not None
            and product.price_updated_by == current_user.userId
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Conflicto de interés (SoD - CWE-269): no puede comprar el producto "
                    f"{product.sku} porque usted mismo modificó su precio como OPERADOR"
                ),
            )
        if product.stock < item.quantity:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"Stock insuficiente para {product.sku} ({product.nombre}): "
                    f"disponible {product.stock}, solicitado {item.quantity}"
                ),
            )

    order = create_order(
        db,
        payload=payload,
        client_user=current_user,
        quoted_products=quoted,
    )

    record_order_audit(
        db,
        request_id=request_id,
        actor=current_user,
        action="orders.create",
        order_id=order.id,
        status_code=status.HTTP_201_CREATED,
        details={
            "invoice_number": order.invoice_number,
            "subtotal": order.subtotal,
            "tax_amount": order.tax_amount,
            "total_amount": order.total_amount,
            "item_count": len(order.items),
        },
    )
    return OrderRead.from_orm_order(order)


@router.get(
    "/",
    response_model=OrderListResponse,
    status_code=status.HTTP_200_OK,
    summary="Listar órdenes / facturas",
    description=(
        "OPERADOR y ADMIN pueden listar todas las órdenes (con filtro opcional por estado). "
        "CLIENTE únicamente visualiza sus propias facturas (anti-BOLA / CWE-639)."
    ),
)
def list_orders_endpoint(
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    order_status: OrderStatus | None = Query(default=None, alias="status"),
    current_user: AuthenticatedUser = Depends(require_order_action("orders.read")),
    db: Session = Depends(get_db),
):
    skip = (page - 1) * limit
    owner_filter = current_user.userId if current_user.is_client_only else None
    rows, total = list_orders(
        db,
        skip=skip,
        limit=limit,
        client_id=owner_filter,
        status_filter=order_status,
    )
    return OrderListResponse(
        data=[OrderRead.from_orm_order(o) for o in rows],
        meta=OrderListMeta(
            page=page,
            limit=limit,
            total=total,
            total_pages=math.ceil(total / limit) if total > 0 else 0,
        ),
    )


@router.get(
    "/{order_id}",
    response_model=OrderRead,
    status_code=status.HTTP_200_OK,
    summary="Consultar detalle de orden / factura",
)
async def get_order_endpoint(
    request: Request,
    order_id: UUID,
    token: str = Security(extract_bearer_token),
    db: Session = Depends(get_db),
):
    request_id = getattr(request.state, "request_id", None)
    order = get_order(db, order_id)

    if order is None:
        # Validar autenticación antes de revelar 404 (evita enumeración de UUIDs)
        await authorize_order_action(
            request.app.state.auth_client,
            token=token,
            action="orders.read",
            request_id=request_id,
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Orden no encontrada",
        )

    await authorize_order_action(
        request.app.state.auth_client,
        token=token,
        action="orders.read",
        resource_id=order.id,
        resource_owner_id=order.client_id,
        request_id=request_id,
    )
    return OrderRead.from_orm_order(order)


@router.post(
    "/{order_id}/approve",
    response_model=OrderRead,
    status_code=status.HTTP_200_OK,
    summary="Aprobar orden (exclusivo OPERADOR)",
    description=(
        "Aprueba una orden en estado PENDIENTE, descuenta atómicamente el stock en "
        "Product Service y registra auditoría. Bloqueado por SoD si el operador es el cliente."
    ),
)
async def approve_order_endpoint(
    request: Request,
    order_id: UUID,
    payload: OrderApproveRequest | None = None,
    token: str = Security(extract_bearer_token),
    db: Session = Depends(get_db),
):
    request_id = getattr(request.state, "request_id", "unknown")
    order = get_order(db, order_id)

    if order is None:
        # Verificar identidad y rol RECAUDADOR antes de devolver 404
        await authorize_order_action(
            request.app.state.auth_client,
            token=token,
            action="orders.approve",
            resource_id=order_id,
            resource_owner_id=uuid4(),
            request_id=request_id,
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Orden no encontrada",
        )

    reviewer = await authorize_order_action(
        request.app.state.auth_client,
        token=token,
        action="orders.approve",
        resource_id=order.id,
        resource_owner_id=order.client_id,
        request_id=request_id,
    )

    expected_version = payload.expected_version if payload else None
    order_items = [(item.product_id, item.quantity) for item in order.items]

    # 1. Bloqueo de fila (SELECT ... FOR UPDATE) + transición pendiente de commit:
    #    serializa aprobaciones/rechazos concurrentes y valida restricciones/triggers
    #    en order-db ANTES de descontar inventario en Product Service (CWE-362).
    try:
        transition_order_status(
            db,
            order=order,
            new_status=OrderStatus.APROBADA,
            reviewer_id=reviewer.userId,
            expected_version=expected_version,
            commit=False,
        )
    except OrderStateConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        )

    # 2. Descuento atómico e idempotente por order_id en Product Service (Zero Trust)
    try:
        stock_result = await deduct_stock(
            request.app.state.product_client,
            order_id=order.id,
            actor_id=reviewer.userId,
            items=order_items,
            request_id=request_id,
        )
    except Exception:
        db.rollback()
        raise

    # 3. Confirmar aprobación en order-db; si el commit falla, compensar stock
    #    en Product Service (restore-stock idempotente) para evitar inventario huérfano.
    try:
        db.commit()
    except Exception:
        db.rollback()
        try:
            await restore_stock(
                request.app.state.product_client,
                order_id=order.id,
                actor_id=reviewer.userId,
                reason="order_approval_commit_failed",
                request_id=request_id,
            )
        except Exception as comp_exc:
            logger.error(
                "Error compensando stock tras fallo de commit order_id=%s requestId=%s: %s",
                order.id,
                request_id,
                type(comp_exc).__name__,
            )
        raise

    db.expire_all()
    approved = get_order(db, order.id)
    assert approved is not None

    record_order_audit(
        db,
        request_id=request_id,
        actor=reviewer,
        action="orders.approve",
        order_id=approved.id,
        status_code=status.HTTP_200_OK,
        details={
            "invoice_number": approved.invoice_number,
            "previous_status": OrderStatus.PENDIENTE.value,
            "new_status": approved.status,
            "total_amount": approved.total_amount,
            "stock_deducted": stock_result.get("items", []),
        },
    )
    return OrderRead.from_orm_order(approved)


@router.post(
    "/{order_id}/reject",
    response_model=OrderRead,
    status_code=status.HTTP_200_OK,
    summary="Rechazar orden (exclusivo OPERADOR)",
    description=(
        "Rechaza una orden en estado PENDIENTE indicando el motivo. No descuenta stock. "
        "Bloqueado por SoD si el operador es el cliente."
    ),
)
async def reject_order_endpoint(
    request: Request,
    order_id: UUID,
    payload: OrderRejectRequest,
    token: str = Security(extract_bearer_token),
    db: Session = Depends(get_db),
):
    request_id = getattr(request.state, "request_id", "unknown")
    order = get_order(db, order_id)

    if order is None:
        await authorize_order_action(
            request.app.state.auth_client,
            token=token,
            action="orders.reject",
            resource_id=order_id,
            resource_owner_id=uuid4(),
            request_id=request_id,
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Orden no encontrada",
        )

    reviewer = await authorize_order_action(
        request.app.state.auth_client,
        token=token,
        action="orders.reject",
        resource_id=order.id,
        resource_owner_id=order.client_id,
        request_id=request_id,
    )

    try:
        rejected = transition_order_status(
            db,
            order=order,
            new_status=OrderStatus.RECHAZADA,
            reviewer_id=reviewer.userId,
            expected_version=payload.expected_version,
            rejection_reason=payload.reason,
        )
    except OrderStateConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        )

    record_order_audit(
        db,
        request_id=request_id,
        actor=reviewer,
        action="orders.reject",
        order_id=rejected.id,
        status_code=status.HTTP_200_OK,
        details={
            "invoice_number": rejected.invoice_number,
            "previous_status": OrderStatus.PENDIENTE.value,
            "new_status": rejected.status,
            "reason": payload.reason,
        },
    )
    return OrderRead.from_orm_order(rejected)
