from datetime import datetime
from decimal import Decimal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class ProductBase(BaseModel):
    sku: str = Field(min_length=2, max_length=50)
    nombre: str = Field(min_length=2, max_length=150)
    descripcion: str | None = Field(default=None, max_length=1000)
    marca: str | None = Field(default=None, max_length=100)
    precio_venta: Decimal = Field(
        gt=Decimal("0"),
        le=Decimal("99999999.99"),
        max_digits=10,
        decimal_places=2,
    )
    stock: int = Field(ge=0, le=1_000_000)
    stock_minimo: int = Field(ge=0, le=1_000_000)
    estado: bool = True


class ProductCreate(ProductBase):
    # CWE-915 / CWE-840: rechazar propiedades no declaradas (Mass Assignment)
    model_config = ConfigDict(extra="forbid")


class ProductUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sku: str | None = Field(default=None, min_length=2, max_length=50)
    nombre: str | None = Field(default=None, min_length=2, max_length=150)
    descripcion: str | None = Field(default=None, max_length=1000)
    marca: str | None = Field(default=None, max_length=100)
    precio_venta: Decimal | None = Field(
        default=None,
        gt=Decimal("0"),
        le=Decimal("99999999.99"),
        max_digits=10,
        decimal_places=2,
    )
    stock: int | None = Field(default=None, ge=0, le=1_000_000)
    stock_minimo: int | None = Field(default=None, ge=0, le=1_000_000)
    estado: bool | None = None
    # CWE-362: versión esperada para concurrencia optimista
    expected_version: int | None = Field(default=None, ge=1)


class ProductPublicRead(BaseModel):
    """CWE-200: vista filtrada para rol CLIENTE sin campos operativos internos."""

    id: UUID
    sku: str
    nombre: str
    descripcion: str | None = None
    marca: str | None = None
    precio_venta: Decimal
    stock: int
    estado: bool

    model_config = ConfigDict(from_attributes=True)


class ProductRead(ProductBase):
    """Vista operativa para roles ADMIN y OPERADOR."""

    id: UUID
    version: int
    created_by: UUID | None = None
    updated_by: UUID | None = None
    fecha_creacion: datetime
    fecha_actualizacion: datetime
    fecha_eliminacion: datetime | None = None

    model_config = ConfigDict(from_attributes=True)
