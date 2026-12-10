from sqlalchemy import text

from app.core.config import settings
from app.db.base_class import Base
from app.db.session import engine
from app.models.audit_event import ProductAuditEvent  # noqa: F401
from app.models.category import Category  # noqa: F401
from app.models.product import Product  # noqa: F401
from app.models.product_category import ProductCategory  # noqa: F401
from app.models.stock_deduction import StockDeduction  # noqa: F401


def _apply_db_hardening() -> None:
    """
    Defensa en profundidad a nivel de Base de Datos (product_db):
     - Asegura columnas price_updated_by/at y tabla stock_deductions en volúmenes existentes.
     - Trigger BEFORE UPDATE OR DELETE sobre product_audit_events para
       impedir borrado o alteración de logs directo en SQL (CWE-778).
    """
    with engine.begin() as conn:
        conn.execute(
            text(
                """
                ALTER TABLE products
                  ADD COLUMN IF NOT EXISTS price_updated_by uuid NULL,
                  ADD COLUMN IF NOT EXISTS price_updated_at timestamptz NULL;
                CREATE TABLE IF NOT EXISTS stock_deductions (
                  order_id uuid PRIMARY KEY,
                  actor_id uuid NOT NULL,
                  status varchar(20) NOT NULL DEFAULT 'DEDUCTED',
                  items_json text NOT NULL,
                  created_at timestamptz NOT NULL DEFAULT now(),
                  restored_at timestamptz NULL,
                  CONSTRAINT chk_stock_deduction_status CHECK (status IN ('DEDUCTED', 'RESTORED'))
                );
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE OR REPLACE FUNCTION prevent_product_audit_tampering()
                RETURNS trigger AS $$
                BEGIN
                  RAISE EXCEPTION 'Los registros de auditoría product_audit_events son inmutables (CWE-778)';
                END;
                $$ LANGUAGE plpgsql;

                DROP TRIGGER IF EXISTS trg_product_audit_immutable ON product_audit_events;
                CREATE TRIGGER trg_product_audit_immutable
                BEFORE UPDATE OR DELETE ON product_audit_events
                FOR EACH ROW EXECUTE FUNCTION prevent_product_audit_tampering();
                """
            )
        )


def init_db() -> None:
    """
    CWE-284: no ejecutar create_all en producción.
    En desarrollo/test con AUTO_CREATE_SCHEMA=true inicializa tablas y triggers SQL.
    """
    if settings.ENVIRONMENT == "production":
        return
    if settings.AUTO_CREATE_SCHEMA:
        Base.metadata.create_all(bind=engine)
        _apply_db_hardening()
