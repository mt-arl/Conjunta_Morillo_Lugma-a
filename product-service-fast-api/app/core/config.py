from decimal import Decimal
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_NAME: str = "product-service"
    APP_VERSION: str = "2.0.0"
    API_V1_STR: str = "/api/v1"
    ENVIRONMENT: Literal["development", "test", "production"] = "development"

    CORS_ORIGINS: str = "http://localhost:3000"
    AUTO_CREATE_SCHEMA: bool = False
    ENABLE_SEED: bool = False

    # ==========================================
    # PostgreSQL (CWE-798 / CWE-319)
    # ==========================================
    DB_HOST: str
    DB_PORT: int = 5435
    DB_NAME: str
    DB_USER: str
    DB_PASSWORD: str = Field(min_length=12)
    DB_SSL_MODE: Literal["disable", "prefer", "require", "verify-ca", "verify-full"] = "prefer"

    # ==========================================
    # Autorización Zero Trust con AUTH (CWE-290 / CWE-319)
    # ==========================================
    AUTH_INTERNAL_URL: str = "https://127.0.0.1:3443"
    AUTH_CHECK_PATH: str = "/internal/authorization/check"
    AUTH_CA_CERT_PATH: str = "secrets/ca.crt"
    AUTH_SERVICE_TOKEN: str = Field(pattern=r"^[a-f0-9]{64,}$")
    ORDER_SERVICE_TOKEN: str = Field(pattern=r"^[a-f0-9]{64,}$")
    AUTH_TIMEOUT_SECONDS: float = 3.0

    # ==========================================
    # Rate Limiting (CWE-770) y Reglas de Negocio (CWE-840)
    # ==========================================
    RATE_LIMIT_READ_PER_MIN: int = Field(default=100, ge=1)
    RATE_LIMIT_WRITE_PER_MIN: int = Field(default=30, ge=1)
    MAX_OPERATOR_PRICE_DROP_PERCENT: Decimal = Field(
        default=Decimal("20"),
        ge=Decimal("0"),
        le=Decimal("100"),
    )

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
