"""
Bootstrap de esquema y triggers de seguridad en order-db.
Ejecutado con la cuenta administrativa únicamente al iniciar el stack,
separando privilegios DDL del rol DML mínimo (order_app_user) que usa order-service.
"""

from app.db.init_db import _apply_db_hardening
from app.db.base_class import Base
from app.db.session import engine
from app.models.audit_event import OrderAuditEvent  # noqa: F401
from app.models.order import Order, OrderItem  # noqa: F401


def main() -> None:
    print("[order-db-bootstrap] Creando esquema, restricciones CHECK y triggers en order-db...")
    Base.metadata.create_all(bind=engine)
    _apply_db_hardening()
    print("[order-db-bootstrap] Esquema y triggers de order-db listos.")


if __name__ == "__main__":
    main()
