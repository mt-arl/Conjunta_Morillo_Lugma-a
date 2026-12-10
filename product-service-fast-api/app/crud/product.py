from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.models.product import Product
from app.schemas.product import ProductCreate, ProductUpdate


class OptimisticLockError(Exception):
    """Error lanzado cuando la versión esperada no coincide (CWE-362)."""


def create_product(
    db: Session,
    obj_in: ProductCreate,
    *,
    actor_id: UUID,
) -> Product:
    db_obj = Product(
        **obj_in.model_dump(),
        version=1,
        created_by=actor_id,
        updated_by=actor_id,
    )
    db.add(db_obj)
    db.commit()
    db.refresh(db_obj)
    return db_obj


def get_product(db: Session, product_id: UUID) -> Product | None:
    stmt = select(Product).where(
        Product.id == product_id,
        Product.fecha_eliminacion.is_(None),
    )
    return db.scalar(stmt)


def get_products(db: Session, skip: int = 0, limit: int = 20):
    stmt = (
        select(Product)
        .where(Product.fecha_eliminacion.is_(None))
        .offset(skip)
        .limit(limit)
        .order_by(Product.nombre.asc())
    )
    return db.scalars(stmt).all()


def update_product(
    db: Session,
    db_obj: Product,
    obj_in: ProductUpdate,
    *,
    actor_id: UUID,
) -> Product:
    """
    CWE-362: actualización atómica con concurrencia optimista (WHERE version = expected).
    """
    update_data = obj_in.model_dump(exclude_unset=True)
    expected_version = update_data.pop("expected_version", None)
    current_version = db_obj.version

    if expected_version is not None and expected_version != current_version:
        raise OptimisticLockError(
            "Conflicto de concurrencia: la versión del producto ha cambiado"
        )

    now = datetime.now(timezone.utc)
    values = {
        **update_data,
        "version": current_version + 1,
        "updated_by": actor_id,
        "fecha_actualizacion": now,
    }
    # CWE-840 / CWE-269: registrar quién alteró precio_venta para impedir autocompra fraudulenta
    if "precio_venta" in update_data and update_data["precio_venta"] != db_obj.precio_venta:
        values["price_updated_by"] = actor_id
        values["price_updated_at"] = now

    stmt = (
        update(Product)
        .where(
            Product.id == db_obj.id,
            Product.version == current_version,
            Product.fecha_eliminacion.is_(None),
        )
        .values(**values)
    )
    result = db.execute(stmt)
    if result.rowcount == 0:
        db.rollback()
        raise OptimisticLockError(
            "Conflicto de concurrencia: el producto fue modificado por otra operación"
        )

    db.commit()
    refreshed = get_product(db, db_obj.id)
    assert refreshed is not None
    return refreshed


def delete_product(
    db: Session,
    db_obj: Product,
    *,
    actor_id: UUID,
) -> Product:
    db_obj.estado = False
    db_obj.fecha_eliminacion = datetime.now(timezone.utc)
    db_obj.updated_by = actor_id
    db_obj.version += 1
    db.commit()
    db.refresh(db_obj)
    return db_obj
