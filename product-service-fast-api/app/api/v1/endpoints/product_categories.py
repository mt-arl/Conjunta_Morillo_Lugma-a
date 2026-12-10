from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.crud.audit import record_audit_event
from app.crud.category import get_category
from app.crud.product import get_product
from app.crud.product_category import (
    create_product_category,
    delete_product_category,
    get_categories_by_product,
    get_product_categories,
    get_product_category,
    get_products_by_category,
    update_product_category,
)
from app.schemas.auth import AuthenticatedUser
from app.schemas.product_category import (
    ProductCategoryCreate,
    ProductCategoryPublicRead,
    ProductCategoryRead,
    ProductCategoryUpdate,
)
from app.security.dependencies import require_action
from app.security.roles import (
    ACTION_PRODUCT_CATEGORIES_DELETE,
    ACTION_PRODUCT_CATEGORIES_READ,
    ACTION_PRODUCT_CATEGORIES_WRITE,
)

router = APIRouter(
    prefix="/product-categories",
    tags=["Product Categories"],
)


def _serialize_relation(relation, current_user: AuthenticatedUser):
    if current_user.is_client_only:
        return ProductCategoryPublicRead.model_validate(relation)
    return ProductCategoryRead.model_validate(relation)


@router.post(
    "/",
    response_model=ProductCategoryRead,
    status_code=status.HTTP_201_CREATED,
    summary="Asignar categoría a producto",
    description="Crea una relación entre un producto y una categoría. Requiere rol ADMIN u OPERADOR.",
)
def create_product_category_endpoint(
    request: Request,
    payload: ProductCategoryCreate,
    current_user: AuthenticatedUser = Depends(
        require_action(ACTION_PRODUCT_CATEGORIES_WRITE)
    ),
    db: Session = Depends(get_db),
):
    if get_product(db, payload.product_id) is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Producto no encontrado",
        )

    if get_category(db, payload.category_id) is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Categoría no encontrada",
        )

    try:
        relation = create_product_category(db, payload, actor_id=current_user.userId)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="La relación entre el producto y la categoría ya existe",
        )

    record_audit_event(
        db,
        request_id=getattr(request.state, "request_id", "unknown"),
        actor=current_user,
        action=ACTION_PRODUCT_CATEGORIES_WRITE,
        entity_type="product_category",
        entity_id=relation.id,
        status_code=status.HTTP_201_CREATED,
        changes={
            "product_id": relation.product_id,
            "category_id": relation.category_id,
        },
    )
    return relation


@router.get(
    "/",
    response_model=list[ProductCategoryRead | ProductCategoryPublicRead],
    status_code=status.HTTP_200_OK,
    summary="Listar relaciones producto-categoría",
)
def list_product_categories_endpoint(
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    current_user: AuthenticatedUser = Depends(
        require_action(ACTION_PRODUCT_CATEGORIES_READ)
    ),
    db: Session = Depends(get_db),
):
    skip = (page - 1) * limit
    relations = get_product_categories(db, skip=skip, limit=limit)
    return [_serialize_relation(r, current_user) for r in relations]


@router.get(
    "/by-product/{product_id}",
    response_model=list[ProductCategoryRead | ProductCategoryPublicRead],
    status_code=status.HTTP_200_OK,
    summary="Consultar categorías de un producto",
)
def get_categories_of_product_endpoint(
    product_id: UUID,
    current_user: AuthenticatedUser = Depends(
        require_action(ACTION_PRODUCT_CATEGORIES_READ, resource_id_param="product_id")
    ),
    db: Session = Depends(get_db),
):
    if get_product(db, product_id) is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Producto no encontrado",
        )
    relations = get_categories_by_product(db, product_id)
    return [_serialize_relation(r, current_user) for r in relations]


@router.get(
    "/by-category/{category_id}",
    response_model=list[ProductCategoryRead | ProductCategoryPublicRead],
    status_code=status.HTTP_200_OK,
    summary="Consultar productos de una categoría",
)
def get_products_of_category_endpoint(
    category_id: UUID,
    current_user: AuthenticatedUser = Depends(
        require_action(ACTION_PRODUCT_CATEGORIES_READ, resource_id_param="category_id")
    ),
    db: Session = Depends(get_db),
):
    if get_category(db, category_id) is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Categoría no encontrada",
        )
    relations = get_products_by_category(db, category_id)
    return [_serialize_relation(r, current_user) for r in relations]


@router.get(
    "/{relation_id}",
    response_model=ProductCategoryRead | ProductCategoryPublicRead,
    status_code=status.HTTP_200_OK,
    summary="Consultar relación producto-categoría",
)
def get_product_category_endpoint(
    relation_id: UUID,
    current_user: AuthenticatedUser = Depends(
        require_action(ACTION_PRODUCT_CATEGORIES_READ, resource_id_param="relation_id")
    ),
    db: Session = Depends(get_db),
):
    relation = get_product_category(db, relation_id)
    if relation is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Relación producto-categoría no encontrada",
        )
    return _serialize_relation(relation, current_user)


@router.patch(
    "/{relation_id}",
    response_model=ProductCategoryRead,
    status_code=status.HTTP_200_OK,
    summary="Actualizar relación producto-categoría",
)
def update_product_category_endpoint(
    request: Request,
    relation_id: UUID,
    payload: ProductCategoryUpdate,
    current_user: AuthenticatedUser = Depends(
        require_action(ACTION_PRODUCT_CATEGORIES_WRITE, resource_id_param="relation_id")
    ),
    db: Session = Depends(get_db),
):
    relation = get_product_category(db, relation_id)
    if relation is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Relación producto-categoría no encontrada",
        )

    before = {"estado": relation.estado}
    try:
        updated = update_product_category(
            db, relation, payload, actor_id=current_user.userId
        )
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="No fue posible actualizar la relación producto-categoría",
        )

    record_audit_event(
        db,
        request_id=getattr(request.state, "request_id", "unknown"),
        actor=current_user,
        action=ACTION_PRODUCT_CATEGORIES_WRITE,
        entity_type="product_category",
        entity_id=updated.id,
        status_code=status.HTTP_200_OK,
        changes={"before": before, "after": {"estado": updated.estado}},
    )
    return updated


@router.delete(
    "/{relation_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Eliminar relación producto-categoría (borrado lógico)",
    description="Realiza eliminación lógica de la relación. Requiere rol ADMIN (CWE-269).",
)
def delete_product_category_endpoint(
    request: Request,
    relation_id: UUID,
    current_user: AuthenticatedUser = Depends(
        require_action(ACTION_PRODUCT_CATEGORIES_DELETE, resource_id_param="relation_id")
    ),
    db: Session = Depends(get_db),
):
    relation = get_product_category(db, relation_id)
    if relation is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Relación producto-categoría no encontrada",
        )

    delete_product_category(db, relation, actor_id=current_user.userId)
    record_audit_event(
        db,
        request_id=getattr(request.state, "request_id", "unknown"),
        actor=current_user,
        action=ACTION_PRODUCT_CATEGORIES_DELETE,
        entity_type="product_category",
        entity_id=relation.id,
        status_code=status.HTTP_204_NO_CONTENT,
        changes={
            "product_id": relation.product_id,
            "category_id": relation.category_id,
            "soft_deleted": True,
        },
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
