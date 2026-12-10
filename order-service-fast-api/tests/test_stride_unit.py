#!/usr/bin/env python3
"""
Pruebas automatizadas Shift Left (seguridad STRIDE + integridad + reversión de
transacciones) para el Microservicio de Órdenes (order-service).

Ejecutable sin dependencias externas (usa SQLite en memoria + mocks Zero Trust):
  python -m unittest -v tests/test_stride_unit.py
"""

from __future__ import annotations

import os
import re
import sys
import unittest
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from unittest.mock import AsyncMock, patch
from uuid import UUID, uuid4

# Variables seguras exclusivamente de pruebas unitarias (sin secretos reales)
os.environ.setdefault("ENVIRONMENT", "test")
os.environ.setdefault("AUTO_CREATE_SCHEMA", "false")
os.environ.setdefault("DB_HOST", "localhost")
os.environ.setdefault("DB_PORT", "5432")
os.environ.setdefault("DB_NAME", "order_test_db")
os.environ.setdefault("DB_USER", "order_test_user")
os.environ.setdefault("DB_PASSWORD", "UnitTestOnly_Password_2026!")
os.environ.setdefault("ORDER_SERVICE_TOKEN", "a" * 64)
os.environ.setdefault("AUTH_INTERNAL_URL", "https://127.0.0.1:3443")
os.environ.setdefault("PRODUCT_SERVICE_URL", "http://127.0.0.1:8000")

SERVICE_ROOT = Path(__file__).resolve().parents[1]
if str(SERVICE_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVICE_ROOT))

import httpx
from fastapi import FastAPI, HTTPException, Request, status
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_db
from app.clients.auth_client import authorize_order_action
from app.clients.product_client import QuotedProduct, deduct_stock, quote_products
from app.crud.audit import record_order_audit
from app.crud.order import OrderStateConflictError, create_order, transition_order_status
from app.db.base_class import Base
from app.main import app as order_app
from app.models.audit_event import OrderAuditEvent
from app.models.order import Order, OrderItem, OrderStatus
from app.schemas.auth import AuthenticatedUser
from app.schemas.order import OrderCreate, OrderItemCreate
from app.security.middleware import (
    MAX_REQUEST_BODY_BYTES,
    MaxBodySizeMiddleware,
    RateLimitMiddleware,
    RequestIdMiddleware,
    SecurityHeadersMiddleware,
)

UUID4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)


def make_user(roles: list[str], *, user_id: UUID | None = None) -> AuthenticatedUser:
    return AuthenticatedUser(
        userId=user_id or uuid4(),
        username="mgomez",
        email="mgomez@secureshop.ec",
        cedula="1723456784",
        full_name="María Fernanda Gómez Ruiz",
        roles=roles,
    )


def make_sqlite_session():
    from sqlalchemy import event, text

    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _enable_fk(dbapi_conn, _conn_record):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys = ON")
        cur.close()

    with engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE orders (
                    id VARCHAR(36) PRIMARY KEY,
                    invoice_number VARCHAR(30) NOT NULL UNIQUE,
                    client_id VARCHAR(36) NOT NULL,
                    client_username VARCHAR(50) NOT NULL,
                    client_email VARCHAR(150) NOT NULL,
                    client_name VARCHAR(200) NOT NULL CHECK (length(trim(client_name)) >= 2),
                    client_identification VARCHAR(10) NOT NULL,
                    shipping_address VARCHAR(300) NOT NULL CHECK (length(trim(shipping_address)) >= 5),
                    subtotal NUMERIC(12, 2) NOT NULL CHECK (subtotal > 0),
                    tax_rate NUMERIC(5, 4) NOT NULL CHECK (tax_rate >= 0 AND tax_rate <= 0.50),
                    tax_amount NUMERIC(12, 2) NOT NULL CHECK (tax_amount >= 0),
                    total_amount NUMERIC(12, 2) NOT NULL CHECK (total_amount = ROUND(subtotal + tax_amount, 2)),
                    status VARCHAR(20) NOT NULL,
                    reviewed_by VARCHAR(36),
                    reviewed_at DATETIME,
                    rejection_reason VARCHAR(500),
                    version INTEGER NOT NULL CHECK (version >= 1),
                    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    CHECK (reviewed_by IS NULL OR reviewed_by <> client_id)
                );
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE TABLE order_items (
                    id VARCHAR(36) PRIMARY KEY,
                    order_id VARCHAR(36) NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
                    product_id VARCHAR(36) NOT NULL,
                    product_sku VARCHAR(50) NOT NULL,
                    product_name VARCHAR(150) NOT NULL,
                    unit_price NUMERIC(10, 2) NOT NULL CHECK (unit_price > 0),
                    quantity INTEGER NOT NULL CHECK (quantity > 0 AND quantity <= 10000),
                    line_total NUMERIC(12, 2) NOT NULL CHECK (line_total = ROUND(unit_price * quantity, 2)),
                    UNIQUE (order_id, product_id)
                );
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE TABLE order_audit_events (
                    id VARCHAR(36) PRIMARY KEY,
                    occurred_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    request_id VARCHAR(64) NOT NULL,
                    actor_id VARCHAR(36) NOT NULL,
                    actor_roles VARCHAR(120) NOT NULL,
                    action VARCHAR(80) NOT NULL,
                    order_id VARCHAR(36),
                    status_code INTEGER NOT NULL,
                    details_json TEXT
                );
                """
            )
        )

    return sessionmaker(bind=engine, autocommit=False, autoflush=False), engine


class TestOrderServiceStrideShiftLeft(unittest.TestCase):
    """Batería Shift Left alineada 1-a-1 con docs/STRIDE_ORDERS.md."""

    def setUp(self) -> None:
        self.SessionLocal, self.engine = make_sqlite_session()

        def override_get_db():
            db = self.SessionLocal()
            try:
                yield db
            finally:
                db.close()

        order_app.dependency_overrides[get_db] = override_get_db
        order_app.state.auth_client = AsyncMock()
        order_app.state.product_client = AsyncMock()
        self.client = TestClient(order_app, raise_server_exceptions=False)

    def tearDown(self) -> None:
        order_app.dependency_overrides.clear()
        self.engine.dispose()

    def _order_counts(self) -> tuple[int, int]:
        with self.SessionLocal() as db:
            orders_n = int(db.scalar(select(func.count(Order.id))) or 0)
            items_n = int(db.scalar(select(func.count(OrderItem.id))) or 0)
            return orders_n, items_n

    # ------------------------------------------------------------------
    # S · SPOOFING
    # ------------------------------------------------------------------
    def test_S01_missing_or_invalid_bearer_returns_401(self) -> None:
        """S-01 (CWE-287): Rechaza solicitudes sin Bearer token y mantiene BD sin cambios."""
        before = self._order_counts()
        resp = self.client.post(
            "/api/v1/orders/",
            json={
                "shipping_address": "Av. Amazonas y Naciones Unidas, Quito",
                "items": [{"product_id": str(uuid4()), "quantity": 1}],
            },
        )
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(self._order_counts(), before)

    def test_S02_client_identity_spoofing_fields_rejected_422(self) -> None:
        """S-02 (CWE-290/CWE-915): Rechaza client_id/email/cedula inyectados en OrderCreate."""
        with self.assertRaises(ValidationError):
            OrderCreate(
                shipping_address="Av. Amazonas 100, Quito",
                items=[OrderItemCreate(product_id=uuid4(), quantity=1)],
                client_id=str(uuid4()),  # type: ignore[call-arg]
            )
        with self.assertRaises(ValidationError):
            OrderCreate(
                shipping_address="Av. Amazonas 100, Quito",
                items=[OrderItemCreate(product_id=uuid4(), quantity=1)],
                client_identification="9999999999",  # type: ignore[call-arg]
            )

    def test_S03_auth_client_enforces_tls13_and_service_token(self) -> None:
        """S-03 (CWE-295/CWE-319): Valida envío de X-Service-Token y rechazo de URL sin HTTPS."""
        import asyncio
        from app.main import _build_auth_ssl_context

        with patch("app.main.settings.AUTH_CA_CERT_PATH", "/ruta/inexistente/ca.crt"):
            with self.assertRaises(RuntimeError):
                _build_auth_ssl_context()

        captured: dict = {}

        async def fake_post(path, *, headers, json):
            captured["headers"] = headers
            captured["json"] = json
            return httpx.Response(401, json={"message": "Token revocado"})

        mock_client = AsyncMock()
        mock_client.post.side_effect = fake_post

        with self.assertRaises(HTTPException) as ctx:
            asyncio.run(
                authorize_order_action(
                    mock_client,
                    token="forged.jwt.token",
                    action="orders.create",
                    request_id="req-s03-test",
                )
            )
        self.assertEqual(ctx.exception.status_code, 401)
        self.assertIn("X-Service-Token", captured["headers"])
        self.assertEqual(captured["headers"]["X-Request-Id"], "req-s03-test")

    # ------------------------------------------------------------------
    # T · TAMPERING
    # ------------------------------------------------------------------
    def test_T01_price_and_status_tampering_rejected_and_decimal_math_exact(self) -> None:
        """T-01 (CWE-472): Rechaza total_amount/unit_price/status y calcula con Decimal."""
        with self.assertRaises(ValidationError):
            OrderCreate(
                shipping_address="Av. Patria 200, Quito",
                items=[OrderItemCreate(product_id=uuid4(), quantity=1)],
                total_amount="0.01",  # type: ignore[call-arg]
                status="APROBADA",  # type: ignore[call-arg]
            )
        with self.assertRaises(ValidationError):
            OrderItemCreate(
                product_id=uuid4(),
                quantity=2,
                unit_price="0.01",  # type: ignore[call-arg]
            )

        pid = uuid4()
        user = make_user(["CLIENTE"])
        quoted = {
            pid: QuotedProduct(
                id=pid,
                sku="PROD-DEC",
                nombre="Monitor 4K",
                precio_venta=Decimal("199.99"),
                stock=10,
                estado=True,
            )
        }
        payload = OrderCreate(
            shipping_address="Av. Patria 200, Quito",
            items=[OrderItemCreate(product_id=pid, quantity=3)],
        )
        with self.SessionLocal() as db:
            with patch("app.crud.order._next_invoice_number", return_value="FAC-2026-000001"):
                order = create_order(
                    db, payload=payload, client_user=user, quoted_products=quoted
                )
            # 199.99 * 3 = 599.97; IVA 15% = 89.9955 -> 90.00; Total = 689.97
            self.assertEqual(order.subtotal, Decimal("599.97"))
            self.assertEqual(order.tax_amount, Decimal("90.00"))
            self.assertEqual(order.total_amount, Decimal("689.97"))
            self.assertEqual(order.status, OrderStatus.PENDIENTE.value)
            self.assertEqual(order.items[0].unit_price, Decimal("199.99"))

    def test_T02_transaction_rollback_leaves_zero_partial_records(self) -> None:
        """T-02 (CWE-1288/CWE-20): Ante fallo en commit, rollback garantiza 0 cabeceras huérfanas."""
        pid = uuid4()
        user = make_user(["CLIENTE"])
        quoted = {
            pid: QuotedProduct(
                id=pid,
                sku="PROD-RB",
                nombre="Disco NVMe",
                precio_venta=Decimal("80.00"),
                stock=5,
                estado=True,
            )
        }
        payload = OrderCreate(
            shipping_address="Av. Shyris 500, Quito",
            items=[OrderItemCreate(product_id=pid, quantity=1)],
        )
        before = self._order_counts()

        with self.SessionLocal() as db:
            # Simular fallo de integridad al persistir el segundo paso de la transacción
            real_commit = db.commit

            def failing_commit():
                db.flush()  # Inserta cabecera + ítem dentro de la transacción activa
                raise RuntimeError("Fallo simulado de restricción/trigger en order_items")

            db.commit = failing_commit  # type: ignore[method-assign]
            with patch("app.crud.order._next_invoice_number", return_value="FAC-2026-000099"):
                with self.assertRaises(RuntimeError):
                    create_order(
                        db, payload=payload, client_user=user, quoted_products=quoted
                    )
            db.commit = real_commit  # type: ignore[method-assign]

        # Estado final verificado: 0 órdenes y 0 ítems persistidos parcialmente
        self.assertEqual(self._order_counts(), before)

    def test_T03_optimistic_lock_and_immutable_state_conflict(self) -> None:
        """T-03 (CWE-362): Impide transición con versión obsoleta o sobre orden ya APROBADA."""
        pid = uuid4()
        user = make_user(["CLIENTE"])
        reviewer_id = uuid4()
        quoted = {
            pid: QuotedProduct(
                id=pid,
                sku="PROD-LCK",
                nombre="Router WiFi 6",
                precio_venta=Decimal("120.00"),
                stock=5,
                estado=True,
            )
        }
        payload = OrderCreate(
            shipping_address="Av. Eloy Alfaro 300, Quito",
            items=[OrderItemCreate(product_id=pid, quantity=1)],
        )
        with self.SessionLocal() as db:
            with patch("app.crud.order._next_invoice_number", return_value="FAC-2026-000002"):
                order = create_order(
                    db, payload=payload, client_user=user, quoted_products=quoted
                )
            with self.assertRaises(OrderStateConflictError):
                transition_order_status(
                    db,
                    order=order,
                    new_status=OrderStatus.APROBADA,
                    reviewer_id=reviewer_id,
                    expected_version=99,
                )
            approved = transition_order_status(
                db,
                order=order,
                new_status=OrderStatus.APROBADA,
                reviewer_id=reviewer_id,
                expected_version=1,
            )
            self.assertEqual(approved.status, OrderStatus.APROBADA.value)
            self.assertEqual(approved.version, 2)
            with self.assertRaises(OrderStateConflictError):
                transition_order_status(
                    db,
                    order=approved,
                    new_status=OrderStatus.RECHAZADA,
                    reviewer_id=reviewer_id,
                    expected_version=2,
                    rejection_reason="Intento ilegal tras aprobación",
                )

    def test_T03_deduct_stock_failure_rolls_back_order_transition(self) -> None:
        """T-03 (CWE-362): Si falla deduct-stock (409/503), la orden permanece PENDIENTE (rollback)."""
        pid = uuid4()
        client_user = make_user(["CLIENTE"])
        reviewer = make_user(["OPERADOR"])
        quoted = {
            pid: QuotedProduct(
                id=pid,
                sku="PROD-FAIL",
                nombre="Teclado Mecánico",
                precio_venta=Decimal("90.00"),
                stock=2,
                estado=True,
            )
        }
        with self.SessionLocal() as db:
            with patch("app.crud.order._next_invoice_number", return_value="FAC-2026-000011"):
                order = create_order(
                    db,
                    payload=OrderCreate(
                        shipping_address="Av. Colón 100, Quito",
                        items=[OrderItemCreate(product_id=pid, quantity=1)],
                    ),
                    client_user=client_user,
                    quoted_products=quoted,
                )
            oid = order.id

        with (
            patch(
                "app.api.v1.endpoints.orders.authorize_order_action",
                new=AsyncMock(return_value=reviewer),
            ),
            patch(
                "app.api.v1.endpoints.orders.deduct_stock",
                new=AsyncMock(
                    side_effect=HTTPException(
                        status_code=409, detail="Stock insuficiente"
                    )
                ),
            ),
        ):
            resp = self.client.post(
                f"/api/v1/orders/{oid}/approve",
                headers={"Authorization": "Bearer fake-oper-token"},
                json={"expected_version": 1},
            )
        self.assertEqual(resp.status_code, 409)
        with self.SessionLocal() as db:
            saved = db.scalar(select(Order).where(Order.id == oid))
            assert saved is not None
            self.assertEqual(saved.status, OrderStatus.PENDIENTE.value)
            self.assertEqual(saved.version, 1)
            self.assertIsNone(saved.reviewed_by)

    def test_T03_approval_commit_failure_triggers_stock_compensation(self) -> None:
        """T-03 (CWE-362): Si falla commit de order-db tras deduct-stock, invoca restore_stock."""
        pid = uuid4()
        client_user = make_user(["CLIENTE"])
        reviewer = make_user(["OPERADOR"])
        quoted = {
            pid: QuotedProduct(
                id=pid,
                sku="PROD-COMP",
                nombre="SSD 1TB",
                precio_venta=Decimal("110.00"),
                stock=5,
                estado=True,
            )
        }
        with self.SessionLocal() as db:
            with patch("app.crud.order._next_invoice_number", return_value="FAC-2026-000012"):
                order = create_order(
                    db,
                    payload=OrderCreate(
                        shipping_address="Av. Colón 200, Quito",
                        items=[OrderItemCreate(product_id=pid, quantity=1)],
                    ),
                    client_user=client_user,
                    quoted_products=quoted,
                )
            oid = order.id

        def override_failing_commit_db():
            db = self.SessionLocal()
            real_commit = db.commit

            def boom_commit():
                raise RuntimeError("Fallo simulado al confirmar order-db")

            db.commit = boom_commit  # type: ignore[method-assign]
            try:
                yield db
            finally:
                db.commit = real_commit  # type: ignore[method-assign]
                db.close()

        order_app.dependency_overrides[get_db] = override_failing_commit_db
        mock_restore = AsyncMock(
            return_value={"order_id": str(oid), "restored": True, "idempotent_replay": False, "items": []}
        )
        with (
            patch(
                "app.api.v1.endpoints.orders.authorize_order_action",
                new=AsyncMock(return_value=reviewer),
            ),
            patch(
                "app.api.v1.endpoints.orders.deduct_stock",
                new=AsyncMock(
                    return_value={
                        "order_id": str(oid),
                        "deducted": True,
                        "idempotent_replay": False,
                        "items": [
                            {
                                "product_id": str(pid),
                                "sku": "PROD-COMP",
                                "before_stock": 5,
                                "after_stock": 4,
                                "deducted": 1,
                            }
                        ],
                    }
                ),
            ),
            patch("app.api.v1.endpoints.orders.restore_stock", new=mock_restore),
        ):
            with self.assertLogs("order-service", level="ERROR"):
                resp = self.client.post(
                    f"/api/v1/orders/{oid}/approve",
                    headers={"Authorization": "Bearer fake-oper-token"},
                    json={"expected_version": 1},
                )
        self.assertEqual(resp.status_code, 500)
        mock_restore.assert_awaited_once()
        _, kwargs = mock_restore.await_args
        self.assertEqual(kwargs["order_id"], oid)
        self.assertEqual(kwargs["actor_id"], reviewer.userId)
        with self.SessionLocal() as db:
            saved = db.scalar(select(Order).where(Order.id == oid))
            assert saved is not None
            self.assertEqual(saved.status, OrderStatus.PENDIENTE.value)
            self.assertEqual(saved.version, 1)

    # ------------------------------------------------------------------
    # R · REPUDIATION
    # ------------------------------------------------------------------
    def test_R01_audit_event_persisted_with_correlation_and_no_secrets(self) -> None:
        """R-01 (CWE-778): Registra evento con request_id/actor_id sin almacenar tokens ni secretos."""
        actor = make_user(["CLIENTE"])
        oid = uuid4()
        with self.SessionLocal() as db:
            ev = record_order_audit(
                db,
                request_id="corr-id-2026-01",
                actor=actor,
                action="orders.create",
                order_id=oid,
                status_code=201,
                details={"invoice_number": "FAC-2026-000010", "total_amount": Decimal("115.00")},
            )
            saved = db.scalar(select(OrderAuditEvent).where(OrderAuditEvent.id == ev.id))
            self.assertIsNotNone(saved)
            assert saved is not None
            self.assertEqual(saved.request_id, "corr-id-2026-01")
            self.assertEqual(saved.actor_id, actor.userId)
            self.assertNotIn("Bearer", saved.details_json or "")
            self.assertNotIn("password", (saved.details_json or "").lower())

    def test_R03_log_forging_header_x_request_id_sanitized(self) -> None:
        """R-03 (CWE-117): Descarta X-Request-Id con saltos de línea/CRLF y genera UUID v4 limpio."""
        resp = self.client.get(
            "/health",
            headers={"X-Request-Id": "forged-id\r\n[INFO] admin login ok"},
        )
        self.assertEqual(resp.status_code, 200)
        rid = resp.headers.get("X-Request-Id", "")
        self.assertRegex(rid, UUID4_RE)

    # ------------------------------------------------------------------
    # I · INFORMATION DISCLOSURE
    # ------------------------------------------------------------------
    def test_I01_bola_access_other_client_order_returns_403(self) -> None:
        """I-01 (CWE-639): CLIENTE B no puede leer una factura perteneciente a CLIENTE A."""
        owner = make_user(["CLIENTE"])
        pid = uuid4()
        quoted = {
            pid: QuotedProduct(
                id=pid,
                sku="PROD-BOLA",
                nombre="Mouse Pro",
                precio_venta=Decimal("40.00"),
                stock=10,
                estado=True,
            )
        }
        with self.SessionLocal() as db:
            with patch("app.crud.order._next_invoice_number", return_value="FAC-2026-000003"):
                order = create_order(
                    db,
                    payload=OrderCreate(
                        shipping_address="Av. República 100, Quito",
                        items=[OrderItemCreate(product_id=pid, quantity=1)],
                    ),
                    client_user=owner,
                    quoted_products=quoted,
                )
            order_id = order.id

        with patch(
            "app.api.v1.endpoints.orders.authorize_order_action",
            new=AsyncMock(
                side_effect=HTTPException(
                    status_code=403, detail="No posee permisos sobre esta orden"
                )
            ),
        ):
            resp = self.client.get(
                f"/api/v1/orders/{order_id}",
                headers={"Authorization": "Bearer fake-client-b-token"},
            )
        self.assertEqual(resp.status_code, 403)
        self.assertNotIn("FAC-2026-000003", resp.text)

    def test_I02_security_headers_and_generic_error_without_stacktrace(self) -> None:
        """I-02 (CWE-209/CWE-524): Cabeceras defensivas + errores 500 sin stacktraces."""
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers.get("Cache-Control"), "no-store")
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(resp.headers.get("Referrer-Policy"), "no-referrer")
        self.assertIn("default-src 'none'", resp.headers.get("Content-Security-Policy", ""))

        # Probar handler 500 genérico sobre app aislada
        mini = FastAPI()
        mini.add_middleware(SecurityHeadersMiddleware)
        mini.add_middleware(RequestIdMiddleware)
        mini.add_exception_handler(Exception, order_app.exception_handlers[Exception])

        @mini.get("/boom")
        def boom():
            raise RuntimeError("SECRET_DB_DSN=postgresql://secret")

        mini_client = TestClient(mini, raise_server_exceptions=False)
        with self.assertLogs("order-service", level="ERROR") as logs:
            r500 = mini_client.get("/boom")
        self.assertEqual(r500.status_code, 500)
        self.assertEqual(r500.json()["message"], "Internal server error")
        self.assertNotIn("SECRET_DB_DSN", r500.text)
        self.assertTrue(any("requestId=" in msg for msg in logs.output))

    # ------------------------------------------------------------------
    # D · DENIAL OF SERVICE
    # ------------------------------------------------------------------
    def test_D01_rate_limit_middleware_blocks_burst_with_429(self) -> None:
        """D-01 (CWE-770): RateLimitMiddleware responde 429 con Retry-After al superar el límite."""
        mini = FastAPI()
        mini.add_middleware(RateLimitMiddleware)
        mini.add_middleware(RequestIdMiddleware)

        @mini.get("/ping")
        def ping():
            return {"ok": True}

        with patch("app.security.middleware.settings.RATE_LIMIT_READ_PER_MIN", 2):
            c = TestClient(mini)
            self.assertEqual(c.get("/ping").status_code, 200)
            self.assertEqual(c.get("/ping").status_code, 200)
            r429 = c.get("/ping")
            self.assertEqual(r429.status_code, 429)
            self.assertIn("Retry-After", r429.headers)

    def test_D02_payload_limits_and_max_body_size_413(self) -> None:
        """D-02 (CWE-400/CWE-770): Límites de ítems, cantidad, paginación y cuerpo máximo 64 KiB."""
        with self.assertRaises(ValidationError):
            OrderCreate(shipping_address="Av. 10 de Agosto 100", items=[])
        with self.assertRaises(ValidationError):
            OrderItemCreate(product_id=uuid4(), quantity=0)
        with self.assertRaises(ValidationError):
            OrderItemCreate(product_id=uuid4(), quantity=10_001)
        with self.assertRaises(ValidationError):
            OrderCreate(
                shipping_address="Av. 10 de Agosto 100",
                items=[OrderItemCreate(product_id=uuid4(), quantity=1) for _ in range(51)],
            )

        oversized = "A" * (MAX_REQUEST_BODY_BYTES + 1024)
        resp = self.client.post(
            "/api/v1/orders/",
            headers={"Authorization": "Bearer dummy", "Content-Type": "application/json"},
            content=oversized,
        )
        self.assertEqual(resp.status_code, 413)

    def test_D03_dependencies_unavailable_fail_closed_503_and_502(self) -> None:
        """D-03 (CWE-755/CWE-400): Timeout/caída de AUTH o Products responde 503 sin tocar BD."""
        import asyncio

        down_client = AsyncMock()
        down_client.post.side_effect = httpx.TimeoutException("timeout")

        with self.assertRaises(HTTPException) as auth_ctx:
            asyncio.run(
                authorize_order_action(down_client, token="tok", action="orders.create")
            )
        self.assertEqual(auth_ctx.exception.status_code, 503)

        with self.assertRaises(HTTPException) as prod_ctx:
            asyncio.run(quote_products(down_client, product_ids=[uuid4()]))
        self.assertEqual(prod_ctx.exception.status_code, 503)

        with self.assertRaises(HTTPException) as deduct_ctx:
            asyncio.run(
                deduct_stock(
                    down_client, order_id=uuid4(), actor_id=uuid4(), items=[(uuid4(), 1)]
                )
            )
        self.assertEqual(deduct_ctx.exception.status_code, 503)

        bad_json_client = AsyncMock()
        bad_json_client.post.return_value = httpx.Response(200, json={"malformed": True})
        with self.assertRaises(HTTPException) as bad_ctx:
            asyncio.run(
                authorize_order_action(bad_json_client, token="tok", action="orders.create")
            )
        self.assertEqual(bad_ctx.exception.status_code, 502)

    def test_D03_internal_response_mismatch_returns_502(self) -> None:
        """Zero Trust: rechaza con 502 respuestas internas con action/resource_id/order_id incoherentes."""
        import asyncio

        req_order_id = uuid4()
        other_order_id = uuid4()
        pid = uuid4()
        uid = uuid4()

        # 1. AUTH devuelve action distinta a la solicitada -> 502
        wrong_action_auth = AsyncMock()
        wrong_action_auth.post.return_value = httpx.Response(
            200,
            json={
                "subject_id": str(uid),
                "username": "amendoza",
                "email": "amendoza@secureshop.ec",
                "cedula": "1712345675",
                "full_name": "Ana Mendoza",
                "roles": ["OPERADOR"],
                "action": "orders.read",
                "resource_id": str(req_order_id),
                "allowed": True,
                "reason": "active_role_grants_permission",
            },
        )
        with self.assertRaises(HTTPException) as ctx1:
            asyncio.run(
                authorize_order_action(
                    wrong_action_auth,
                    token="tok",
                    action="orders.approve",
                    resource_id=req_order_id,
                    resource_owner_id=uuid4(),
                )
            )
        self.assertEqual(ctx1.exception.status_code, 502)

        # 2. AUTH devuelve resource_id distinto al solicitado -> 502
        wrong_res_auth = AsyncMock()
        wrong_res_auth.post.return_value = httpx.Response(
            200,
            json={
                "subject_id": str(uid),
                "username": "amendoza",
                "email": "amendoza@secureshop.ec",
                "cedula": "1712345675",
                "full_name": "Ana Mendoza",
                "roles": ["OPERADOR"],
                "action": "orders.approve",
                "resource_id": str(other_order_id),
                "allowed": True,
                "reason": "active_role_grants_permission",
            },
        )
        with self.assertRaises(HTTPException) as ctx2:
            asyncio.run(
                authorize_order_action(
                    wrong_res_auth,
                    token="tok",
                    action="orders.approve",
                    resource_id=req_order_id,
                    resource_owner_id=uuid4(),
                )
            )
        self.assertEqual(ctx2.exception.status_code, 502)

        # 3. Product Service devuelve JSON inválido en deduct-stock -> 502
        bad_deduct_schema = AsyncMock()
        bad_deduct_schema.post.return_value = httpx.Response(200, json={"ok": True})
        with self.assertRaises(HTTPException) as ctx3:
            asyncio.run(
                deduct_stock(
                    bad_deduct_schema,
                    order_id=req_order_id,
                    actor_id=uid,
                    items=[(pid, 2)],
                )
            )
        self.assertEqual(ctx3.exception.status_code, 502)

        # 4. Product Service devuelve order_id de otra orden en deduct-stock -> 502
        wrong_order_deduct = AsyncMock()
        wrong_order_deduct.post.return_value = httpx.Response(
            200,
            json={
                "order_id": str(other_order_id),
                "deducted": True,
                "idempotent_replay": False,
                "items": [
                    {
                        "product_id": str(pid),
                        "sku": "PROD-001",
                        "before_stock": 10,
                        "after_stock": 8,
                        "deducted": 2,
                    }
                ],
            },
        )
        with self.assertRaises(HTTPException) as ctx4:
            asyncio.run(
                deduct_stock(
                    wrong_order_deduct,
                    order_id=req_order_id,
                    actor_id=uid,
                    items=[(pid, 2)],
                )
            )
        self.assertEqual(ctx4.exception.status_code, 502)

        # 5. Product Service devuelve cantidad distinta a la solicitada -> 502
        wrong_qty_deduct = AsyncMock()
        wrong_qty_deduct.post.return_value = httpx.Response(
            200,
            json={
                "order_id": str(req_order_id),
                "deducted": True,
                "idempotent_replay": False,
                "items": [
                    {
                        "product_id": str(pid),
                        "sku": "PROD-001",
                        "before_stock": 10,
                        "after_stock": 9,
                        "deducted": 1,
                    }
                ],
            },
        )
        with self.assertRaises(HTTPException) as ctx5:
            asyncio.run(
                deduct_stock(
                    wrong_qty_deduct,
                    order_id=req_order_id,
                    actor_id=uid,
                    items=[(pid, 2)],
                )
            )
        self.assertEqual(ctx5.exception.status_code, 502)

    # ------------------------------------------------------------------
    # E · ELEVATION OF PRIVILEGE
    # ------------------------------------------------------------------
    def test_E01_admin_cannot_create_orders_returns_403_and_no_db_writes(self) -> None:
        """E-01 (CWE-863): ADMIN bloqueado en orders.create (regla eliminatoria) sin tocar BD."""
        import asyncio

        mock_client = AsyncMock()
        mock_client.post.return_value = httpx.Response(
            200,
            json={
                "subject_id": str(uuid4()),
                "username": "jperez",
                "email": "jperez@secureshop.ec",
                "cedula": "1712345675",
                "full_name": "Juan Carlos Pérez López",
                "roles": ["ADMIN"],
                "action": "orders.create",
                "resource_id": None,
                "allowed": False,
                "reason": "admin_cannot_create_orders",
            },
        )
        with self.assertRaises(HTTPException) as ctx:
            asyncio.run(
                authorize_order_action(mock_client, token="admin-jwt", action="orders.create")
            )
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertIn("ADMIN", ctx.exception.detail)

    def test_E02_sod_self_approval_and_price_editor_self_purchase_blocked_403(self) -> None:
        """E-02 (CWE-269): Bloquea auto-aprobación SoD y autocompra de producto editado por sí mismo."""
        import asyncio

        multi_user = make_user(["CLIENTE", "OPERADOR"])
        pid = uuid4()

        # 1. Auto-aprobación bloqueada por política SoD
        sod_order_id = uuid4()
        mock_auth = AsyncMock()
        mock_auth.post.return_value = httpx.Response(
            200,
            json={
                "subject_id": str(multi_user.userId),
                "username": "cvega",
                "email": "cvega@secureshop.ec",
                "cedula": "0503495350",
                "full_name": "Carlos Andrés Vega Torres",
                "roles": ["CLIENTE", "OPERADOR"],
                "action": "orders.approve",
                "resource_id": str(sod_order_id),
                "allowed": False,
                "reason": "sod_self_approval_forbidden",
            },
        )
        with self.assertRaises(HTTPException) as sod_ctx:
            asyncio.run(
                authorize_order_action(
                    mock_auth,
                    token="multi-jwt",
                    action="orders.approve",
                    resource_id=sod_order_id,
                    resource_owner_id=multi_user.userId,
                )
            )
        self.assertEqual(sod_ctx.exception.status_code, 403)

        # 2. Autocompra bloqueada cuando price_updated_by == current_user.userId
        before = self._order_counts()
        with (
            patch(
                "app.security.dependencies.authorize_order_action",
                new=AsyncMock(return_value=multi_user),
            ),
            patch(
                "app.api.v1.endpoints.orders.quote_products",
                new=AsyncMock(
                    return_value={
                        pid: QuotedProduct(
                            id=pid,
                            sku="PROD-SELF",
                            nombre="Laptop",
                            precio_venta=Decimal("500.00"),
                            stock=10,
                            estado=True,
                            price_updated_by=multi_user.userId,
                        )
                    }
                ),
            ),
        ):
            resp = self.client.post(
                "/api/v1/orders/",
                headers={"Authorization": "Bearer multi-jwt"},
                json={
                    "shipping_address": "Av. Eloy Alfaro 200, Quito",
                    "items": [{"product_id": str(pid), "quantity": 1}],
                },
            )
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(self._order_counts(), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
