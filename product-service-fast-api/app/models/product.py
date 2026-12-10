from datetime import datetime
from decimal import Decimal
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Integer,
    Numeric,
    String,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base_class import Base

if TYPE_CHECKING:
    from app.models.product_category import ProductCategory


class Product(Base):
    __tablename__ = "products"

    __table_args__ = (
        CheckConstraint(
            "precio_venta > 0 AND precio_venta <= 99999999.99",
            name="chk_product_precio_venta",
        ),
        CheckConstraint(
            "stock >= 0 AND stock <= 1000000",
            name="chk_product_stock",
        ),
        CheckConstraint(
            "stock_minimo >= 0 AND stock_minimo <= 1000000",
            name="chk_product_stock_minimo",
        ),
        CheckConstraint("version >= 1", name="chk_product_version"),
        CheckConstraint("char_length(trim(sku)) >= 2", name="chk_product_sku_len"),
        CheckConstraint("char_length(trim(nombre)) >= 2", name="chk_product_nombre_len"),
    )

    id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )

    sku: Mapped[str] = mapped_column(
        String(50),
        unique=True,
        nullable=False,
        index=True,
    )

    nombre: Mapped[str] = mapped_column(String(150), nullable=False)
    descripcion: Mapped[str | None] = mapped_column(Text, nullable=True)
    marca: Mapped[str | None] = mapped_column(String(100), nullable=True)

    precio_venta: Mapped[Decimal] = mapped_column(Numeric(10, 2), nullable=False)
    stock: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    stock_minimo: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    estado: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # CWE-362: concurrencia optimista
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)

    # CWE-778 y CWE-840/CWE-269: trazabilidad de autoría y último editor de precio
    created_by: Mapped[UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    updated_by: Mapped[UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    price_updated_by: Mapped[UUID | None] = mapped_column(
        PGUUID(as_uuid=True), nullable=True
    )
    price_updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    fecha_creacion: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    fecha_actualizacion: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    fecha_eliminacion: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    categories: Mapped[list["ProductCategory"]] = relationship(
        "ProductCategory",
        back_populates="product",
        cascade="all, delete-orphan",
    )
