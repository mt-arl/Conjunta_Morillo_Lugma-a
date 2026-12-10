from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, String, Text, func
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base_class import Base


class StockDeduction(Base):
    """
    Registro idempotente de descuentos de stock por order_id (CWE-362).
    Garantiza a nivel de clave primaria en PostgreSQL que una misma orden
    nunca pueda descontar inventario más de una vez y permite compensación
    controlada (restore-stock) si la confirmación de la orden falla.
    """

    __tablename__ = "stock_deductions"

    __table_args__ = (
        CheckConstraint(
            "status IN ('DEDUCTED', 'RESTORED')",
            name="chk_stock_deduction_status",
        ),
    )

    order_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        primary_key=True,
    )
    actor_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        nullable=False,
    )
    status: Mapped[str] = mapped_column(
        String(20),
        default="DEDUCTED",
        nullable=False,
    )
    items_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    restored_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
