from decimal import Decimal
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_NAME: str = "order-service"
    APP_VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"
    ENVIRONMENT: Literal["development", "test", "production"] = "development"

    CORS_ORIGINS: str = "http://localhost:3000"
    AUTO_CREATE_SCHEMA: bool = False

    # PostgreSQL (CWE-798 / CWE-319)
    DB_HOST: str
    DB_PORT: int = 5436
    DB_NAME: str
    DB_USER: str
    DB_PASSWORD: str = Field(min_length=12)
    DB_SSL_MODE: Literal["disable", "prefer", "require", "verify-ca", "verify-full"] = "prefer"

    # Integración Zero Trust con AUTH (TLS 1.3 + X-Service-Token)
    AUTH_INTERNAL_URL: str = "https://127.0.0.1:3443"
    AUTH_CHECK_PATH: str = "/internal/authorization/check"
    AUTH_CA_CERT_PATH: str = "secrets/ca.crt"
    ORDER_SERVICE_TOKEN: str = Field(pattern=r"^[a-f0-9]{64,}$")
    AUTH_TIMEOUT_SECONDS: float = 3.0

    # Integración con Product Service
    PRODUCT_SERVICE_URL: str = "http://127.0.0.1:8000"
    PRODUCT_TIMEOUT_SECONDS: float = 4.0

    # Facturación y límites (CWE-840 / CWE-770)
    INVOICE_PREFIX: str = Field(default="FAC", min_length=2, max_length=10)
    TAX_RATE: Decimal = Field(
        default=Decimal("0.15"),
        ge=Decimal("0.00"),
        le=Decimal("0.50"),
    )
    MAX_ITEMS_PER_ORDER: int = Field(default=50, ge=1, le=200)
    RATE_LIMIT_READ_PER_MIN: int = Field(default=100, ge=1)
    RATE_LIMIT_WRITE_PER_MIN: int = Field(default=30, ge=1)

    model_config = SettingsConfigDict(
        env_file=".env",
        case_sensitive=True,
        extra="ignore",
    )

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def DATABASE_URL(self) -> str:
        return (
            f"postgresql+psycopg://"
            f"{self.DB_USER}:"
            f"{self.DB_PASSWORD}"
            f"@{self.DB_HOST}:"
            f"{self.DB_PORT}/"
            f"{self.DB_NAME}"
            f"?sslmode={self.DB_SSL_MODE}"
        )


settings = Settings()
