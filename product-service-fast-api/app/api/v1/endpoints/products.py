from decimal import Decimal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.core.config import settings
from app.crud.audit import record_audit_event
from app.crud.product import (
    OptimisticLockError,
    create_product,
    delete_product,
    get_product,
    get_products,
    update_product,
)
from app.schemas.auth import AuthenticatedUser
from app.schemas.product import (
    ProductCreate,
    ProductPublicRead,
    ProductRead,
    ProductUpdate,
)
from app.security.dependencies import require_action
from app.security.roles import (
    ACTION_PRODUCTS_CREATE,
    ACTION_PRODUCTS_DELETE,
    ACTION_PRODUCTS_READ,
    ACTION_PRODUCTS_UPDATE,
)

router = APIRouter(
    prefix="/products",
    tags=["Products"],
)


def _serialize_product(product, current_user: AuthenticatedUser):
    """CWE-200: filtrar metadatos operativos internos cuando consulta un CLIENTE."""
    if current_user.is_client_only:
        return ProductPublicRead.model_validate(product)
    return ProductRead.model_validate(product)


@router.post(
    "/",
    response_model=ProductRead,
    status_code=status.HTTP_201_CREATED,
)
def create_product_endpoint(
    request: Request,
    payload: ProductCreate,
    current_user: AuthenticatedUser = Depends(require_action(ACTION_PRODUCTS_CREATE)),
    db: Session = Depends(get_db),
):
    try:
        created = create_product(db, payload, actor_id=current_user.userId)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Ya existe un producto con ese SKU",
        )

    record_audit_event(
        db,
        request_id=getattr(request.state, "request_id", "unknown"),
        actor=current_user,
        action=ACTION_PRODUCTS_CREATE,
        entity_type="product",
        entity_id=created.id,
        status_code=status.HTTP_201_CREATED,
        changes={
            "sku": created.sku,
            "precio_venta": created.precio_venta,
            "stock": created.stock,
        },
    )
    return created


@router.get(
    "/",
    response_model=list[ProductRead | ProductPublicRead],
)
def list_products_endpoint(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    current_user: AuthenticatedUser = Depends(require_action(ACTION_PRODUCTS_READ)),
    db: Session = Depends(get_db),
):
    skip = (page - 1) * limit
    products = get_products(db, skip=skip, limit=limit)
    return [_serialize_product(p, current_user) for p in products]


@router.get(
    "/{product_id}",
    response_model=ProductRead | ProductPublicRead,
)
def get_product_endpoint(
    product_id: UUID,
    current_user: AuthenticatedUser = Depends(
        require_action(ACTION_PRODUCTS_READ, resource_id_param="product_id")
    ),
    db: Session = Depends(get_db),
):
    db_obj = get_product(db, product_id)
    if not db_obj:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Producto no encontrado",
        )
    return _serialize_product(db_obj, current_user)


@router.patch(
    "/{product_id}",
    response_model=ProductRead,
)
def update_product_endpoint(
    request: Request,
    product_id: UUID,
    payload: ProductUpdate,
    current_user: AuthenticatedUser = Depends(
        require_action(ACTION_PRODUCTS_UPDATE, resource_id_param="product_id")
    ),
    db: Session = Depends(get_db),
):
    db_obj = get_product(db, product_id)
    if not db_obj:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Producto no encontrado",
        )

    # CWE-840 / CWE-269: limitar rebajas drásticas de precio para OPERADOR sin ser ADMIN
    if payload.precio_venta is not None and not current_user.is_admin:
        old_price = Decimal(db_obj.precio_venta)
        new_price = Decimal(payload.precio_venta)
        if old_price > 0 and new_price < old_price:
            drop_percent = ((old_price - new_price) / old_price) * Decimal("100")
            if drop_percent > settings.MAX_OPERATOR_PRICE_DROP_PERCENT:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=(
                        f"Una rebaja de precio superior al {settings.MAX_OPERATOR_PRICE_DROP_PERCENT}% "
                        "requiere aprobación de rol ADMIN"
                    ),
                )

    before_snapshot = {
        "precio_venta": db_obj.precio_venta,
        "stock": db_obj.stock,
        "stock_minimo": db_obj.stock_minimo,
        "estado": db_obj.estado,
        "version": db_obj.version,
    }

    try:
        updated = update_product(db, db_obj, payload, actor_id=current_user.userId)
    except OptimisticLockError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        )
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Conflicto al actualizar el producto",
        )

    record_audit_event(
        db,
        request_id=getattr(request.state, "request_id", "unknown"),
        actor=current_user,
        action=ACTION_PRODUCTS_UPDATE,
        entity_type="product",
        entity_id=updated.id,
        status_code=status.HTTP_200_OK,
        changes={
            "before": before_snapshot,
            "after": {
                "precio_venta": updated.precio_venta,
                "stock": updated.stock,
                "stock_minimo": updated.stock_minimo,
                "estado": updated.estado,
                "version": updated.version,
            },
        },
    )
    return updated


@router.delete(
    "/{product_id}",
    response_model=ProductRead,
)
def delete_product_endpoint(
    request: Request,
    product_id: UUID,
    current_user: AuthenticatedUser = Depends(
        require_action(ACTION_PRODUCTS_DELETE, resource_id_param="product_id")
    ),
    db: Session = Depends(get_db),
):
    db_obj = get_product(db, product_id)
    if not db_obj:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Producto no encontrado",
        )

    deleted = delete_product(db, db_obj, actor_id=current_user.userId)
    record_audit_event(
        db,
        request_id=getattr(request.state, "request_id", "unknown"),
        actor=current_user,
        action=ACTION_PRODUCTS_DELETE,
        entity_type="product",
        entity_id=deleted.id,
        status_code=status.HTTP_200_OK,
        changes={"sku": deleted.sku, "estado": False, "soft_deleted": True},
    )
    return deleted
