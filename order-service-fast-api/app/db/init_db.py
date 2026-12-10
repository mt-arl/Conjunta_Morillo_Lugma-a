from sqlalchemy import text

from app.core.config import settings
from app.db.base_class import Base
from app.db.session import engine
from app.models.audit_event import OrderAuditEvent  # noqa: F401
from app.models.order import Order, OrderItem  # noqa: F401


def _apply_db_hardening() -> None:
    """
    Defensa en profundidad a nivel de Base de Datos (order_db):
     - Secuencia atómica para numeración secuencial de facturas.
     - Trigger BEFORE UPDATE en orders que impide modificar órdenes ya
       APROBADA/RECHAZADA y prohíbe alterar montos, invoice_number o client_id.
     - Trigger BEFORE UPDATE OR DELETE en order_audit_events (logs inmutables - CWE-778).
    """
    with engine.begin() as conn:
        conn.execute(text("CREATE SEQUENCE IF NOT EXISTS order_invoice_seq START 1"))
        conn.execute(
            text(
                """
                CREATE OR REPLACE FUNCTION enforce_order_immutability()
                RETURNS trigger AS $$
                BEGIN
                  IF OLD.status <> 'PENDIENTE' THEN
                    RAISE EXCEPTION 'Una orden en estado % es inmutable y no puede modificarse (CWE-840)', OLD.status;
                  END IF;
                  IF NEW.client_id <> OLD.client_id
                     OR NEW.invoice_number <> OLD.invoice_number
                     OR NEW.subtotal <> OLD.subtotal
                     OR NEW.tax_amount <> OLD.tax_amount
                     OR NEW.total_amount <> OLD.total_amount THEN
                    RAISE EXCEPTION 'Los datos fiscales y montos de la factura son inmutables tras su emisión (CWE-840)';
                  END IF;
                  RETURN NEW;
                END;
                $$ LANGUAGE plpgsql;

                DROP TRIGGER IF EXISTS trg_orders_immutability ON orders;
                CREATE TRIGGER trg_orders_immutability
                BEFORE UPDATE ON orders
                FOR EACH ROW EXECUTE FUNCTION enforce_order_immutability();

                CREATE OR REPLACE FUNCTION prevent_order_audit_tampering()
                RETURNS trigger AS $$
                BEGIN
                  RAISE EXCEPTION 'Los registros de auditoría order_audit_events son inmutables (CWE-778)';
                END;
                $$ LANGUAGE plpgsql;

                DROP TRIGGER IF EXISTS trg_order_audit_immutable ON order_audit_events;
                CREATE TRIGGER trg_order_audit_immutable
                BEFORE UPDATE OR DELETE ON order_audit_events
                FOR EACH ROW EXECUTE FUNCTION prevent_order_audit_tampering();
                """
            )
        )


def init_db() -> None:
    """CWE-284: no modificar automáticamente el esquema en producción."""
    if settings.ENVIRONMENT == "production":
        return
    if settings.AUTO_CREATE_SCHEMA:
        Base.metadata.create_all(bind=engine)
        _apply_db_hardening()
