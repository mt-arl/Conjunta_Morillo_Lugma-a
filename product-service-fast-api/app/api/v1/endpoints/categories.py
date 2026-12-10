from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.crud.audit import record_audit_event
from app.crud.category import (
    create_category,
    delete_category,
    get_categories,
    get_category,
    update_category,
)
from app.schemas.auth import AuthenticatedUser
from app.schemas.category import (
    CategoryCreate,
    CategoryPublicRead,
    CategoryRead,
    CategoryUpdate,
)
from app.security.dependencies import require_action
from app.security.roles import (
    ACTION_CATEGORIES_DELETE,
    ACTION_CATEGORIES_READ,
    ACTION_CATEGORIES_WRITE,
)

router = APIRouter(
    prefix="/categories",
    tags=["Categories"],
)


def _serialize_category(category, current_user: AuthenticatedUser):
    if current_user.is_client_only:
        return CategoryPublicRead.model_validate(category)
    return CategoryRead.model_validate(category)


@router.post(
    "/",
    response_model=CategoryRead,
    status_code=status.HTTP_201_CREATED,
    summary="Crear categoría",
    description="Crea una nueva categoría. Requiere rol ADMIN.",
)
def create_category_endpoint(
    request: Request,
    payload: CategoryCreate,
    current_user: AuthenticatedUser = Depends(require_action(ACTION_CATEGORIES_WRITE)),
    db: Session = Depends(get_db),
):
    try:
        category = create_category(db, payload, actor_id=current_user.userId)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Ya existe una categoría con ese código",
        )

    record_audit_event(
        db,
        request_id=getattr(request.state, "request_id", "unknown"),
        actor=current_user,
        action=ACTION_CATEGORIES_WRITE,
        entity_type="category",
        entity_id=category.id,
        status_code=status.HTTP_201_CREATED,
        changes={"codigo": category.codigo, "nombre": category.nombre},
    )
    return category


@router.get(
    "/",
    response_model=list[CategoryRead | CategoryPublicRead],
    status_code=status.HTTP_200_OK,
    summary="Listar categorías",
)
def list_categories_endpoint(
    page: int = Query(default=1, ge=1, description="Número de página"),
    limit: int = Query(default=20, ge=1, le=100, description="Máximo por página"),
    current_user: AuthenticatedUser = Depends(require_action(ACTION_CATEGORIES_READ)),
    db: Session = Depends(get_db),
):
    skip = (page - 1) * limit
    categories = get_categories(db, skip=skip, limit=limit)
    return [_serialize_category(c, current_user) for c in categories]


@router.get(
    "/{category_id}",
    response_model=CategoryRead | CategoryPublicRead,
    status_code=status.HTTP_200_OK,
    summary="Consultar categoría",
)
def get_category_endpoint(
    category_id: UUID,
    current_user: AuthenticatedUser = Depends(
        require_action(ACTION_CATEGORIES_READ, resource_id_param="category_id")
    ),
    db: Session = Depends(get_db),
):
    category = get_category(db, category_id)
    if category is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Categoría no encontrada",
        )
    return _serialize_category(category, current_user)


@router.patch(
    "/{category_id}",
    response_model=CategoryRead,
    status_code=status.HTTP_200_OK,
    summary="Actualizar categoría",
    description="Actualiza parcialmente una categoría. Requiere rol ADMIN.",
)
def update_category_endpoint(
    request: Request,
    category_id: UUID,
    payload: CategoryUpdate,
    current_user: AuthenticatedUser = Depends(
        require_action(ACTION_CATEGORIES_WRITE, resource_id_param="category_id")
    ),
    db: Session = Depends(get_db),
):
    category = get_category(db, category_id)
    if category is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Categoría no encontrada",
        )

    before = {"codigo": category.codigo, "nombre": category.nombre, "estado": category.estado}
    try:
        updated = update_category(db, category, payload, actor_id=current_user.userId)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="No fue posible actualizar la categoría. Verifique que el código no esté registrado.",
        )

    record_audit_event(
        db,
        request_id=getattr(request.state, "request_id", "unknown"),
        actor=current_user,
        action=ACTION_CATEGORIES_WRITE,
        entity_type="category",
        entity_id=updated.id,
        status_code=status.HTTP_200_OK,
        changes={
            "before": before,
            "after": {"codigo": updated.codigo, "nombre": updated.nombre, "estado": updated.estado},
        },
    )
    return updated


@router.delete(
    "/{category_id}",
    response_model=CategoryRead,
    status_code=status.HTTP_200_OK,
    summary="Eliminar categoría",
    description="Realiza la eliminación lógica de una categoría. Requiere rol ADMIN.",
)
def delete_category_endpoint(
    request: Request,
    category_id: UUID,
    current_user: AuthenticatedUser = Depends(
        require_action(ACTION_CATEGORIES_DELETE, resource_id_param="category_id")
    ),
    db: Session = Depends(get_db),
):
    category = get_category(db, category_id)
    if category is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Categoría no encontrada",
        )

    deleted = delete_category(db, category, actor_id=current_user.userId)
    record_audit_event(
        db,
        request_id=getattr(request.state, "request_id", "unknown"),
        actor=current_user,
        action=ACTION_CATEGORIES_DELETE,
        entity_type="category",
        entity_id=deleted.id,
        status_code=status.HTTP_200_OK,
        changes={"codigo": deleted.codigo, "soft_deleted": True},
    )
    return deleted
