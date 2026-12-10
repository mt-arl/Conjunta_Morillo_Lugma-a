from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from app.schemas.category import CategoryPublicRead, CategoryRead
from app.schemas.product import ProductPublicRead, ProductRead


class ProductCategoryCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    product_id: UUID
    category_id: UUID
    estado: bool = True


class ProductCategoryUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    estado: bool | None = None


class ProductCategoryPublicRead(BaseModel):
    id: UUID
    product_id: UUID
    category_id: UUID
    estado: bool
    product: ProductPublicRead | None = None
    category: CategoryPublicRead | None = None

    model_config = ConfigDict(from_attributes=True)


class ProductCategoryRead(BaseModel):
    id: UUID
    product_id: UUID
    category_id: UUID
    estado: bool
    created_by: UUID | None = None
    updated_by: UUID | None = None
    fecha_creacion: datetime
    fecha_actualizacion: datetime
    fecha_eliminacion: datetime | None = None

    product: ProductRead | None = None
    category: CategoryRead | None = None

    model_config = ConfigDict(from_attributes=True)
