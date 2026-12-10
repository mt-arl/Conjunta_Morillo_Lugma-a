from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator


class AuthenticatedUser(BaseModel):
    userId: UUID
    username: str
    email: str
    cedula: str = ""
    full_name: str = ""
    roles: list[str] = Field(default_factory=list)

    @field_validator("roles")
    @classmethod
    def normalize_roles(cls, values: list[str]) -> list[str]:
        return sorted({role.strip().upper() for role in values if role.strip()})

    @property
    def is_admin(self) -> bool:
        return "ADMIN" in self.roles

    @property
    def is_operator(self) -> bool:
        return "OPERADOR" in self.roles

    @property
    def is_client_only(self) -> bool:
        return "CLIENTE" in self.roles and not (self.is_admin or self.is_operator)


class AuthorizationDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    subject_id: UUID
    username: str
    email: str
    cedula: str = ""
    full_name: str = ""
    roles: list[str] = Field(default_factory=list)
    action: str
    resource_id: UUID | None = None
    allowed: bool
    reason: str
