from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.models.product_category import ProductCategory
from app.schemas.product_category import ProductCategoryCreate, ProductCategoryUpdate


def create_product_category(
    db: Session,
    obj_in: ProductCategoryCreate,
    *,
    actor_id: UUID,
) -> ProductCategory:
    db_obj = ProductCategory(
        **obj_in.model_dump(),
        created_by=actor_id,
        updated_by=actor_id,
    )
    db.add(db_obj)
    db.commit()
    db.refresh(db_obj)
    return db_obj


def get_product_category(db: Session, relation_id: UUID) -> ProductCategory | None:
    stmt = (
        select(ProductCategory)
        .options(
            joinedload(ProductCategory.product),
            joinedload(ProductCategory.category),
        )
        .where(
            ProductCategory.id == relation_id,
            ProductCategory.fecha_eliminacion.is_(None),
        )
    )
    return db.scalar(stmt)


def get_product_categories(db: Session, skip: int = 0, limit: int = 20):
    stmt = (
        select(ProductCategory)
        .options(
            joinedload(ProductCategory.product),
            joinedload(ProductCategory.category),
        )
        .where(ProductCategory.fecha_eliminacion.is_(None))
        .offset(skip)
        .limit(limit)
        .order_by(ProductCategory.fecha_creacion.desc())
    )
    return db.scalars(stmt).all()


def get_categories_by_product(db: Session, product_id: UUID):
    stmt = (
        select(ProductCategory)
        .options(
            joinedload(ProductCategory.product),
            joinedload(ProductCategory.category),
        )
        .where(
            ProductCategory.product_id == product_id,
            ProductCategory.fecha_eliminacion.is_(None),
        )
    )
    return db.scalars(stmt).all()


def get_products_by_category(db: Session, category_id: UUID):
    stmt = (
        select(ProductCategory)
        .options(
            joinedload(ProductCategory.product),
            joinedload(ProductCategory.category),
        )
        .where(
            ProductCategory.category_id == category_id,
            ProductCategory.fecha_eliminacion.is_(None),
        )
    )
    return db.scalars(stmt).all()


def update_product_category(
    db: Session,
    db_obj: ProductCategory,
    obj_in: ProductCategoryUpdate,
    *,
    actor_id: UUID,
) -> ProductCategory:
    update_data = obj_in.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(db_obj, field, value)
    db_obj.updated_by = actor_id
    db.commit()
    db.refresh(db_obj)
    return db_obj


def delete_product_category(
    db: Session,
    db_obj: ProductCategory,
    *,
    actor_id: UUID,
) -> ProductCategory:
    """CWE-269: borrado lógico en lugar de borrado físico destructivo."""
    db_obj.estado = False
    db_obj.fecha_eliminacion = datetime.now(timezone.utc)
    db_obj.updated_by = actor_id
    db.commit()
    db.refresh(db_obj)
    return db_obj
