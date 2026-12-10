#!/usr/bin/env python3
"""
Pruebas integradas E2E de los 3 microservicios de SecureShop:
  1. ms-users_PRY (AUTH — HTTP :3001 / HTTPS TLS 1.3 :3443)
  2. product-service-fast-api (Product Service — HTTP :8000)
  3. order-service-fast-api (Order Service / Facturas — HTTP :8001)
"""

import os
import re
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from uuid import uuid4

import httpx
import psycopg

AUTH_HTTP_URL = os.getenv("AUTH_HTTP_URL", "http://127.0.0.1:3001/api/v1")
PRODUCT_URL = os.getenv("PRODUCT_URL", "http://127.0.0.1:8000")
ORDER_URL = os.getenv("ORDER_URL", "http://127.0.0.1:8001")

ROOT_DIR = Path(__file__).resolve().parents[2]
AUTH_ENV = ROOT_DIR / "ms-users_PRY" / ".env"
PROD_ENV = ROOT_DIR / "product-service-fast-api" / ".env"
ORD_ENV = ROOT_DIR / "order-service-fast-api" / ".env"


def parse_env(path: Path) -> dict[str, str]:
    data: dict[str, str] = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        data[k.strip()] = v.strip()
    return data


def login(client: httpx.Client, identifier: str, password: str) -> tuple[str, dict]:
    r = client.post(
        f"{AUTH_HTTP_URL}/auth/login",
        json={"identifier": identifier, "password": password},
    )
    assert r.status_code == 200, f"Login falló para {identifier}: {r.status_code} {r.text}"
    body = r.json()
    return body["accessToken"], body["user"]


def money(val: Decimal) -> Decimal:
    return val.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def main() -> None:
    auth_env = parse_env(AUTH_ENV)
    prod_env = parse_env(PROD_ENV)
    ord_env = parse_env(ORD_ENV)
    seed_pw = auth_env["SEED_PASSWORD"]

    with httpx.Client(timeout=10.0) as http:
        # 01. Health, cabeceras HTTP de seguridad y sanitización X-Request-Id
        h = http.get(f"{ORDER_URL}/health", headers={"X-Request-Id": "bad header / !"})
        assert h.status_code == 200
        assert h.headers.get("X-Content-Type-Options") == "nosniff"
        assert h.headers.get("X-Frame-Options") == "DENY"
        assert "Strict-Transport-Security" in h.headers
        assert re.fullmatch(r"[0-9a-f-]{36}", h.headers["X-Request-Id"])
        print("OK 01: Health, cabeceras HTTP defensivas y sanitización X-Request-Id en ORDER_SERVICE")

        # 02. Sin token -> 401 (sin enumeración de UUIDs)
        assert http.get(f"{ORDER_URL}/api/v1/orders/").status_code == 401
        assert http.get(f"{ORDER_URL}/api/v1/orders/{uuid4()}").status_code == 401
        print("OK 02: Acceso sin token rechazado con 401 (sin fuga de existencia de UUID)")

        # 03. Login de los 5 usuarios (ADMIN, OPERADOR, RECAUDADOR, CLIENTE A, CLIENTE B)
        admin_tok, admin_u = login(http, "jperez", seed_pw)
        oper_tok, oper_u = login(http, "amendoza", seed_pw)
        recaud_tok, recaud_u = login(http, "cvega", seed_pw)
        cli_a_tok, cli_a_u = login(http, "mgomez", seed_pw)
        cli_b_tok, cli_b_u = login(http, "lcastro", seed_pw)
        print("OK 03: Login RS256 exitoso para ADMIN, OPERADOR, RECAUDADOR, CLIENTE A y CLIENTE B")

        # Obtener 2 productos reales del catálogo (usando token de CLIENTE A)
        prods_resp = http.get(
            f"{PRODUCT_URL}/api/v1/products/?page=1&limit=10",
            headers={"Authorization": f"Bearer {cli_a_tok}"},
        )
        assert prods_resp.status_code == 200, prods_resp.text
        catalog = [p for p in prods_resp.json() if p["stock"] >= 3 and p["estado"]]
        assert len(catalog) >= 2, "Se requieren al menos 2 productos con stock >= 3"
        p1, p2 = catalog[0], catalog[1]
        p1_stock_before, p2_stock_before = p1["stock"], p2["stock"]

        # 04. Mass Assignment / Price Tampering bloqueado (extra='forbid' -> 422)
        r_tamper = http.post(
            f"{ORDER_URL}/api/v1/orders/",
            headers={"Authorization": f"Bearer {cli_a_tok}"},
            json={
                "client_name": "María Fernanda Gómez",
                "client_identification": "1723456784",
                "shipping_address": "Av. Amazonas y Naciones Unidas, Quito",
                "total_amount": "0.01",
                "status": "APROBADA",
                "items": [{"product_id": p1["id"], "quantity": 1}],
            },
        )
        assert r_tamper.status_code == 422, f"Esperado 422, recibido {r_tamper.status_code}"

        # OPERADOR y RECAUDADOR no pueden crear órdenes -> 403
        base_order_payload = {
            "client_name": "María Fernanda Gómez",
            "client_identification": "1723456784",
            "shipping_address": "Av. Amazonas y Naciones Unidas, Quito",
            "items": [
                {"product_id": p1["id"], "quantity": 1},
                {"product_id": p2["id"], "quantity": 2},
            ],
        }
        assert (
            http.post(
                f"{ORDER_URL}/api/v1/orders/",
                headers={"Authorization": f"Bearer {oper_tok}"},
                json=base_order_payload,
            ).status_code
            == 403
        )
        assert (
            http.post(
                f"{ORDER_URL}/api/v1/orders/",
                headers={"Authorization": f"Bearer {recaud_tok}"},
                json=base_order_payload,
            ).status_code
            == 403
        )
        print("OK 04: Mass Assignment/Price Tampering bloqueado (422) y OPERADOR/RECAUDADOR bloqueados en orders.create (403)")

        # 05. CLIENTE A crea orden/factura con precios autoritativos de Product Service + IVA 15%
        r_ord1 = http.post(
            f"{ORDER_URL}/api/v1/orders/",
            headers={"Authorization": f"Bearer {cli_a_tok}"},
            json=base_order_payload,
        )
        assert r_ord1.status_code == 201, r_ord1.text
        ord1 = r_ord1.json()
        expected_sub = money(Decimal(p1["precio_venta"]) * 1 + Decimal(p2["precio_venta"]) * 2)
        expected_tax = money(expected_sub * Decimal("0.15"))
        expected_total = money(expected_sub + expected_tax)

        assert re.fullmatch(r"FAC-\d{4}-\d{6}", ord1["invoice_number"])
        assert ord1["client"]["client_id"] == cli_a_u["id"]
        assert ord1["client"]["username"] == "mgomez"
        assert ord1["status"] == "PENDIENTE"
        assert ord1["version"] == 1
        assert len(ord1["items"]) == 2
        assert Decimal(ord1["subtotal"]) == expected_sub
        assert Decimal(ord1["tax_amount"]) == expected_tax
        assert Decimal(ord1["total_amount"]) == expected_total
        print(
            f"OK 05: Factura {ord1['invoice_number']} creada por CLIENTE A "
            f"(subtotal={expected_sub}, IVA={expected_tax}, total={expected_total}, status=PENDIENTE)"
        )

        # 06. Anti-BOLA / IDOR (CWE-639): CLIENTE B no puede leer ni listar la factura de CLIENTE A
        r_a_detail = http.get(
            f"{ORDER_URL}/api/v1/orders/{ord1['id']}",
            headers={"Authorization": f"Bearer {cli_a_tok}"},
        )
        assert r_a_detail.status_code == 200

        r_b_detail = http.get(
            f"{ORDER_URL}/api/v1/orders/{ord1['id']}",
            headers={"Authorization": f"Bearer {cli_b_tok}"},
        )
        assert r_b_detail.status_code == 403, f"Esperado 403 BOLA, recibido {r_b_detail.status_code}"

        r_b_list = http.get(
            f"{ORDER_URL}/api/v1/orders/",
            headers={"Authorization": f"Bearer {cli_b_tok}"},
        )
        assert r_b_list.status_code == 200
        assert all(o["client"]["client_id"] == cli_b_u["id"] for o in r_b_list.json()["data"])
        assert all(o["id"] != ord1["id"] for o in r_b_list.json()["data"])
        print("OK 06: Anti-BOLA/IDOR (CWE-639) verificado: CLIENTE B bloqueado (403) sobre factura de CLIENTE A")

        # 07. Solo RECAUDADOR puede aprobar/rechazar (ADMIN, OPERADOR y CLIENTE -> 403)
        for label, tok in [("CLIENTE", cli_a_tok), ("OPERADOR", oper_tok), ("ADMIN", admin_tok)]:
            r_ap = http.post(
                f"{ORDER_URL}/api/v1/orders/{ord1['id']}/approve",
                headers={"Authorization": f"Bearer {tok}"},
                json={"expected_version": 1},
            )
            assert r_ap.status_code == 403, f"{label} debería recibir 403 en approve, recibió {r_ap.status_code}"
            r_rj = http.post(
                f"{ORDER_URL}/api/v1/orders/{ord1['id']}/reject",
                headers={"Authorization": f"Bearer {tok}"},
                json={"reason": "Intento no autorizado", "expected_version": 1},
            )
            assert r_rj.status_code == 403, f"{label} debería recibir 403 en reject, recibió {r_rj.status_code}"
        print("OK 07: Aprobación y rechazo bloqueados (403) para CLIENTE, OPERADOR y ADMIN")

        # 08. RECAUDADOR: concurrencia optimista (409) + aprobación exitosa + descuento real de stock + inmutabilidad
        r_stale = http.post(
            f"{ORDER_URL}/api/v1/orders/{ord1['id']}/approve",
            headers={"Authorization": f"Bearer {recaud_tok}"},
            json={"expected_version": 99},
        )
        assert r_stale.status_code == 409

        r_approved = http.post(
            f"{ORDER_URL}/api/v1/orders/{ord1['id']}/approve",
            headers={"Authorization": f"Bearer {recaud_tok}"},
            json={"expected_version": 1},
        )
        assert r_approved.status_code == 200, r_approved.text
        approved = r_approved.json()
        assert approved["status"] == "APROBADA"
        assert approved["reviewed_by"] == recaud_u["id"]
        assert approved["version"] == 2

        # Verificar descuento real de stock en Product Service
        p1_after = http.get(
            f"{PRODUCT_URL}/api/v1/products/{p1['id']}",
            headers={"Authorization": f"Bearer {admin_tok}"},
        ).json()
        p2_after = http.get(
            f"{PRODUCT_URL}/api/v1/products/{p2['id']}",
            headers={"Authorization": f"Bearer {admin_tok}"},
        ).json()
        assert p1_after["stock"] == p1_stock_before - 1
        assert p2_after["stock"] == p2_stock_before - 2

        # Re-aprobar o rechazar una orden ya APROBADA -> 409 Conflict
        assert (
            http.post(
                f"{ORDER_URL}/api/v1/orders/{ord1['id']}/approve",
                headers={"Authorization": f"Bearer {recaud_tok}"},
                json={"expected_version": 2},
            ).status_code
            == 409
        )
        assert (
            http.post(
                f"{ORDER_URL}/api/v1/orders/{ord1['id']}/reject",
                headers={"Authorization": f"Bearer {recaud_tok}"},
                json={"reason": "Intento de revertir aprobada", "expected_version": 2},
            ).status_code
            == 409
        )
        print(
            f"OK 08: RECAUDADOR aprobó {approved['invoice_number']}; stock descontado "
            f"({p1['sku']}: {p1_stock_before}->{p1_after['stock']}, {p2['sku']}: {p2_stock_before}->{p2_after['stock']}); inmutabilidad 409 OK"
        )

        # 09. Flujo de rechazo: CLIENTE B crea orden -> RECAUDADOR la rechaza sin descontar stock
        r_ord2 = http.post(
            f"{ORDER_URL}/api/v1/orders/",
            headers={"Authorization": f"Bearer {cli_b_tok}"},
            json={
                "client_name": "Luis Alberto Castro",
                "client_identification": "0912345675",
                "shipping_address": "Av. 9 de Octubre 400, Guayaquil",
                "items": [{"product_id": p1["id"], "quantity": 1}],
            },
        )
        assert r_ord2.status_code == 201, r_ord2.text
        ord2 = r_ord2.json()

        r_rej = http.post(
            f"{ORDER_URL}/api/v1/orders/{ord2['id']}/reject",
            headers={"Authorization": f"Bearer {recaud_tok}"},
            json={
                "reason": "Comprobante de transferencia no coincide con el monto total",
                "expected_version": 1,
            },
        )
        assert r_rej.status_code == 200, r_rej.text
        rejected = r_rej.json()
        assert rejected["status"] == "RECHAZADA"
        assert rejected["reviewed_by"] == recaud_u["id"]
        assert "transferencia" in rejected["rejection_reason"]

        p1_after_reject = http.get(
            f"{PRODUCT_URL}/api/v1/products/{p1['id']}",
            headers={"Authorization": f"Bearer {admin_tok}"},
        ).json()
        assert p1_after_reject["stock"] == p1_after["stock"], "Una orden rechazada no debe descontar stock"
        print(f"OK 09: RECAUDADOR rechazó {rejected['invoice_number']} con motivo y sin descontar stock")

        # 10. Canal interno de stock en Product Service protegido contra llamadas sin Service Token
        r_no_svc = http.post(
            f"{PRODUCT_URL}/internal/products/deduct-stock",
            json={"order_id": str(uuid4()), "actor_id": str(uuid4()), "items": [{"product_id": p1["id"], "quantity": 1}]},
        )
        assert r_no_svc.status_code == 401
        print("OK 10: Endpoint interno /internal/products/deduct-stock rechaza llamadas sin X-Service-Token (401)")

        # 11. Auditoría persistida en Order Service y Product Service (CWE-778)
        ord_conn_str = (
            f"postgresql://{ord_env['DB_USER']}:{ord_env['DB_PASSWORD']}"
            f"@{ord_env['DB_HOST']}:{ord_env['DB_PORT']}/{ord_env['DB_NAME']}"
        )
        with psycopg.connect(ord_conn_str) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT action FROM order_audit_events")
                ord_actions = {row[0] for row in cur.fetchall()}
                assert {"orders.create", "orders.approve", "orders.reject"}.issubset(ord_actions)

        prod_conn_str = (
            f"postgresql://{prod_env['DB_USER']}:{prod_env['DB_PASSWORD']}"
            f"@{prod_env['DB_HOST']}:{prod_env['DB_PORT']}/{prod_env['DB_NAME']}"
        )
        with psycopg.connect(prod_conn_str) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT count(*) FROM product_audit_events WHERE action = 'products.stock.deduct'"
                )
                deduct_logs = cur.fetchone()[0]
                assert deduct_logs >= 1
        print(f"OK 11: Auditoría persistida en order_audit_events ({sorted(ord_actions)}) y product_audit_events (stock.deduct={deduct_logs})")

    print("\n=== TODAS LAS PRUEBAS INTEGRADAS DE LOS 3 MICROSERVICIOS PASARON (11/11) ===")


if __name__ == "__main__":
    main()
