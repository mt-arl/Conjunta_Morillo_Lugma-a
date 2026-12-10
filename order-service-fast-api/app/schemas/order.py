from datetime import datetime
from decimal import Decimal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.config import settings
from app.models.order import OrderStatus


class OrderItemCreate(BaseModel):
    """Solo acepta product_id y quantity; el precio sale siempre de Product Service (CWE-840)."""

    model_config = ConfigDict(extra="forbid")

    product_id: UUID
    quantity: int = Field(ge=1, le=10_000)


class OrderCreate(BaseModel):
    """
    CWE-915 / CWE-840: rechaza campos extra como client_id, client_name,
    client_identification, total_amount, unit_price o status (extra='forbid').
    Los datos del cliente (ID, cédula, nombre, correo) provienen exclusivamente
    de AUTH tras verificar que existe en user_db.
    """

    model_config = ConfigDict(extra="forbid")

    shipping_address: str = Field(min_length=5, max_length=300)
    items: list[OrderItemCreate] = Field(min_length=1, max_length=settings.MAX_ITEMS_PER_ORDER)

    @field_validator("shipping_address")
    @classmethod
    def strip_text(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 5:
            raise ValueError("La dirección de envío debe tener al menos 5 caracteres")
        return cleaned

    @field_validator("items")
    @classmethod
    def unique_products(cls, items: list[OrderItemCreate]) -> list[OrderItemCreate]:
        seen: set[UUID] = set()
        for item in items:
            if item.product_id in seen:
                raise ValueError(
                    f"Producto duplicado en el detalle de la orden: {item.product_id}"
                )
            seen.add(item.product_id)
        return items


class OrderApproveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_version: int | None = Field(default=None, ge=1)


class OrderRejectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=5, max_length=500)
    expected_version: int | None = Field(default=None, ge=1)

    @field_validator("reason")
    @classmethod
    def strip_reason(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 5:
            raise ValueError("El motivo de rechazo debe tener al menos 5 caracteres")
        return cleaned


class OrderItemRead(BaseModel):
    id: UUID
    product_id: UUID
    product_sku: str
    product_name: str
    unit_price: Decimal
    quantity: int
    line_total: Decimal

    model_config = ConfigDict(from_attributes=True)


class ClientInvoiceData(BaseModel):
    client_id: UUID
    username: str
    email: str
    name: str
    identification: str
    shipping_address: str


class OrderRead(BaseModel):
    """Representación de Factura / Orden con cabecera, cliente, totales y detalle."""

    id: UUID
    invoice_number: str
    client: ClientInvoiceData
    subtotal: Decimal
    tax_rate: Decimal
    tax_amount: Decimal
    total_amount: Decimal
    status: OrderStatus
    reviewed_by: UUID | None = None
    reviewed_at: datetime | None = None
    rejection_reason: str | None = None
    version: int
    created_at: datetime
    updated_at: datetime
    items: list[OrderItemRead]

    @classmethod
    def from_orm_order(cls, order) -> "OrderRead":
        return cls(
            id=order.id,
            invoice_number=order.invoice_number,
            client=ClientInvoiceData(
                client_id=order.client_id,
                username=order.client_username,
                email=order.client_email,
                name=order.client_name,
                identification=order.client_identification,
                shipping_address=order.shipping_address,
            ),
            subtotal=order.subtotal,
            tax_rate=order.tax_rate,
            tax_amount=order.tax_amount,
            total_amount=order.total_amount,
            status=OrderStatus(order.status),
            reviewed_by=order.reviewed_by,
            reviewed_at=order.reviewed_at,
            rejection_reason=order.rejection_reason,
            version=order.version,
            created_at=order.created_at,
            updated_at=order.updated_at,
            items=[OrderItemRead.model_validate(i) for i in order.items],
        )


class OrderListMeta(BaseModel):
    page: int
    limit: int
    total: int
    total_pages: int


class OrderListResponse(BaseModel):
    data: list[OrderRead]
    meta: OrderListMeta
