from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    Numeric,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base_class import Base


class OrderStatus(StrEnum):
    PENDIENTE = "PENDIENTE"
    APROBADA = "APROBADA"
    RECHAZADA = "RECHAZADA"


class Order(Base):
    """Cabecera de Orden / Factura de SecureShop con defensa en profundidad SQL."""

    __tablename__ = "orders"

    __table_args__ = (
        CheckConstraint(
            "invoice_number ~ '^[A-Z]{2,10}-[0-9]{4}-[0-9]{6,}$'",
            name="chk_order_invoice_format",
        ),
        CheckConstraint(
            "client_identification ~ '^[0-9]{10}$'",
            name="chk_order_client_cedula",
        ),
        CheckConstraint(
            "client_email ~* '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$'",
            name="chk_order_client_email",
        ),
        CheckConstraint("char_length(trim(client_name)) >= 2", name="chk_order_client_name"),
        CheckConstraint(
            "char_length(trim(shipping_address)) >= 5",
            name="chk_order_shipping_address",
        ),
        CheckConstraint("subtotal > 0", name="chk_order_subtotal"),
        CheckConstraint("tax_rate >= 0 AND tax_rate <= 0.50", name="chk_order_tax_rate"),
        CheckConstraint("tax_amount >= 0", name="chk_order_tax_amount"),
        CheckConstraint(
            "total_amount = ROUND(subtotal + tax_amount, 2)",
            name="chk_order_total_math",
        ),
        CheckConstraint("version >= 1", name="chk_order_version"),
        # CWE-269 a nivel de BD: nadie puede aprobar ni rechazar su propia orden
        CheckConstraint(
            "reviewed_by IS NULL OR reviewed_by <> client_id",
            name="chk_order_sod_no_self_review",
        ),
        # CWE-840 a nivel de BD: máquina de estados y campos obligatorios por estado
        CheckConstraint(
            "(status = 'PENDIENTE' AND reviewed_by IS NULL AND reviewed_at IS NULL) "
            "OR (status = 'APROBADA' AND reviewed_by IS NOT NULL AND reviewed_at IS NOT NULL) "
            "OR (status = 'RECHAZADA' AND reviewed_by IS NOT NULL AND reviewed_at IS NOT NULL "
            "    AND rejection_reason IS NOT NULL AND char_length(trim(rejection_reason)) >= 5)",
            name="chk_order_status_integrity",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )

    invoice_number: Mapped[str] = mapped_column(
        String(30),
        unique=True,
        nullable=False,
        index=True,
    )

    client_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        nullable=False,
        index=True,
    )
    client_username: Mapped[str] = mapped_column(String(50), nullable=False)
    client_email: Mapped[str] = mapped_column(String(150), nullable=False)
    client_name: Mapped[str] = mapped_column(String(200), nullable=False)
    client_identification: Mapped[str] = mapped_column(String(10), nullable=False)
    shipping_address: Mapped[str] = mapped_column(String(300), nullable=False)

    subtotal: Mapped[Decimal] = mapped_column(Numeric(12, 2), nullable=False)
    tax_rate: Mapped[Decimal] = mapped_column(Numeric(5, 4), nullable=False)
    tax_amount: Mapped[Decimal] = mapped_column(Numeric(12, 2), nullable=False)
    total_amount: Mapped[Decimal] = mapped_column(Numeric(12, 2), nullable=False)

    status: Mapped[str] = mapped_column(
        String(20),
        default=OrderStatus.PENDIENTE.value,
        nullable=False,
        index=True,
    )
    reviewed_by: Mapped[UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    rejection_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)

    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    items: Mapped[list["OrderItem"]] = relationship(
        "OrderItem",
        back_populates="order",
        cascade="all, delete-orphan",
        order_by="OrderItem.product_sku.asc()",
    )


class OrderItem(Base):
    """Detalle de la Orden / Líneas de Factura con validación aritmética SQL."""

    __tablename__ = "order_items"

    __table_args__ = (
        UniqueConstraint("order_id", "product_id", name="uq_order_item_product"),
        CheckConstraint("unit_price > 0", name="chk_order_item_unit_price"),
        CheckConstraint("quantity > 0 AND quantity <= 10000", name="chk_order_item_quantity"),
        CheckConstraint(
            "line_total = ROUND(unit_price * quantity, 2)",
            name="chk_order_item_line_math",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )

    order_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("orders.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    product_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    product_sku: Mapped[str] = mapped_column(String(50), nullable=False)
    product_name: Mapped[str] = mapped_column(String(150), nullable=False)
    unit_price: Mapped[Decimal] = mapped_column(Numeric(10, 2), nullable=False)
    quantity: Mapped[int] = mapped_column(Integer, nullable=False)
    line_total: Mapped[Decimal] = mapped_column(Numeric(12, 2), nullable=False)

    order: Mapped["Order"] = relationship("Order", back_populates="items")
