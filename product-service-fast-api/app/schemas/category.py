from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class CategoryBase(BaseModel):
    codigo: str = Field(min_length=2, max_length=50)
    nombre: str = Field(min_length=2, max_length=150)
    descripcion: str | None = Field(default=None, max_length=1000)
    estado: bool = True


class CategoryCreate(CategoryBase):
    model_config = ConfigDict(extra="forbid")


class CategoryUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    codigo: str | None = Field(default=None, min_length=2, max_length=50)
    nombre: str | None = Field(default=None, min_length=2, max_length=150)
    descripcion: str | None = Field(default=None, max_length=1000)
    estado: bool | None = None


class CategoryPublicRead(BaseModel):
    """CWE-200: vista pública para rol CLIENTE."""

    id: UUID
    codigo: str
    nombre: str
    descripcion: str | None = None
    estado: bool

    model_config = ConfigDict(from_attributes=True)


class CategoryRead(CategoryBase):
    id: UUID
    created_by: UUID | None = None
    updated_by: UUID | None = None
    fecha_creacion: datetime
    fecha_actualizacion: datetime
    fecha_eliminacion: datetime | None = None

    model_config = ConfigDict(from_attributes=True)
