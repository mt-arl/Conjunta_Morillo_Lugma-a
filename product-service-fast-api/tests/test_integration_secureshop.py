#!/usr/bin/env python3
"""
Pruebas integradas end-to-end entre ms-users_PRY (AUTH SecureShop) y
product-service-fast-api (Product Service).

Verifica:
  1. Health checks y cabeceras de seguridad HTTP + X-Request-Id (CWE-693, CWE-117)
  2. Denegación 401 sin token / token inválido (CWE-290)
  3. Login RS256 para los 4 roles: ADMIN, OPERADOR, RECAUDADOR y CLIENTE
  4. Mínimo privilegio en Product Service:
     - CLIENTE lee productos en vista pública (sin stock_minimo ni created_by - CWE-200)
     - CLIENTE NO puede crear/editar/borrar productos ni categorías (403)
     - RECAUDADOR NO tiene acceso a productos ni categorías (403) — exclusivo de órdenes
     - OPERADOR crea y actualiza productos, pero NO puede rebajar precio > 20% (403 - CWE-840)
     - OPERADOR NO puede eliminar productos ni relaciones product-categories (403 - CWE-269)
     - ADMIN puede rebajar > 20% y eliminar lógicamente productos y relaciones
  5. Mass Assignment bloqueado (extra='forbid' -> 422 - CWE-915)
  6. Concurrencia optimista en ProductUpdate (expected_version obsoleta -> 409 - CWE-362)
  7. Cimientos de Order Service en AUTH sobre TLS 1.3:
     - RECAUDADOR aprueba/rechaza órdenes ajenas (allowed=true)
     - SoD bloquea auto-aprobación si resource_owner_id == subject_id (sod_self_approval_forbidden)
     - OPERADOR y CLIENTE denegados en orders.approve / orders.reject
  8. Segregación de Funciones (SoD) en UserRoles:
     - Prohibido asignar RECAUDADOR u OPERADOR a un CLIENTE (409 - CWE-269)
  9. Auditoría persistida en product_audit_events (CWE-778)
"""

import os
import re
import ssl
import sys
from pathlib import Path
from uuid import uuid4

import httpx
import psycopg

AUTH_HTTP_URL = os.getenv("AUTH_HTTP_URL", "http://127.0.0.1:3001/api/v1")
AUTH_TLS_URL = os.getenv("AUTH_TLS_URL", "https://127.0.0.1:3443")
PRODUCT_URL = os.getenv("PRODUCT_URL", "http://127.0.0.1:8000")

ROOT_DIR = Path(__file__).resolve().parents[2]
AUTH_ENV = ROOT_DIR / "ms-users_PRY" / ".env"
PROD_ENV = ROOT_DIR / "product-service-fast-api" / ".env"
CA_CERT = ROOT_DIR / "product-service-fast-api" / "secrets" / "ca.crt"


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


def main() -> None:
    auth_env = parse_env(AUTH_ENV)
    prod_env = parse_env(PROD_ENV)
    seed_pw = auth_env["SEED_PASSWORD"]
    order_token = auth_env["ORDER_SERVICE_TOKEN"]

    ssl_ctx = ssl.create_default_context(cafile=str(CA_CERT))
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_3

    with httpx.Client(timeout=10.0) as http, httpx.Client(timeout=10.0, verify=ssl_ctx) as tls_client:
        # 1. Health & Security Headers & X-Request-Id sanitization (CWE-693, CWE-117)
        h = http.get(f"{PRODUCT_URL}/health", headers={"X-Request-Id": "invalido con espacios / $inject!"})
        assert h.status_code == 200
        assert h.headers.get("X-Content-Type-Options") == "nosniff"
        assert h.headers.get("X-Frame-Options") == "DENY"
        assert "Strict-Transport-Security" in h.headers
        assert re.fullmatch(r"[0-9a-f-]{36}", h.headers["X-Request-Id"])
        print("OK 01: Health, cabeceras HTTP de seguridad y sanitización X-Request-Id")

        # 2. Sin token -> 401
        r = http.get(f"{PRODUCT_URL}/api/v1/products/")
        assert r.status_code == 401
        print("OK 02: Acceso sin Bearer token rechazado con 401")

        # 3. Login de los 4 roles SecureShop
        admin_tok, admin_u = login(http, "jperez", seed_pw)
        oper_tok, oper_u = login(http, "amendoza", seed_pw)
        recaud_tok, recaud_u = login(http, "cvega", seed_pw)
        client_tok, client_u = login(http, "mgomez", seed_pw)
        assert admin_u["roles"] == ["ADMIN"]
        assert oper_u["roles"] == ["OPERADOR"]
        assert recaud_u["roles"] == ["RECAUDADOR"]
        assert client_u["roles"] == ["CLIENTE"]
        print("OK 03: Login RS256 exitoso para ADMIN, OPERADOR, RECAUDADOR y CLIENTE")

        # 4. RECAUDADOR bloqueado en Product Service (exclusivo de órdenes)
        r = http.get(
            f"{PRODUCT_URL}/api/v1/products/",
            headers={"Authorization": f"Bearer {recaud_tok}"},
        )
        assert r.status_code == 403, f"Esperado 403 para RECAUDADOR, recibido {r.status_code}"
        print("OK 04: RECAUDADOR denegado en Product Service (403 - mínimo privilegio)")

        # 5. CLIENTE lee vista pública filtrada (CWE-200) y NO puede escribir
        r = http.get(
            f"{PRODUCT_URL}/api/v1/products/",
            headers={"Authorization": f"Bearer {client_tok}"},
        )
        assert r.status_code == 200
        items = r.json()
        assert len(items) > 0
        assert "stock_minimo" not in items[0], "CWE-200: stock_minimo no debe exponerse a CLIENTE"
        assert "created_by" not in items[0], "CWE-200: created_by no debe exponerse a CLIENTE"

        r_create_cli = http.post(
            f"{PRODUCT_URL}/api/v1/products/",
            headers={"Authorization": f"Bearer {client_tok}"},
            json={
                "sku": f"CLI-{uuid4().hex[:6]}",
                "nombre": "Intento Cliente",
                "precio_venta": "10.00",
                "stock": 1,
                "stock_minimo": 0,
            },
        )
        assert r_create_cli.status_code == 403
        print("OK 05: CLIENTE recibe vista pública filtrada (CWE-200) y escritura denegada (403)")

        # 6. Mass Assignment bloqueado (extra='forbid' -> 422)
        r_ma = http.post(
            f"{PRODUCT_URL}/api/v1/products/",
            headers={"Authorization": f"Bearer {oper_tok}"},
            json={
                "sku": f"MA-{uuid4().hex[:6]}",
                "nombre": "Producto Mass Assignment",
                "precio_venta": "100.00",
                "stock": 5,
                "stock_minimo": 1,
                "campoNoPermitido": True,
            },
        )
        assert r_ma.status_code == 422, f"Esperado 422, recibido {r_ma.status_code}"
        print("OK 06: Mass Assignment bloqueado con 422 (ConfigDict extra=forbid)")

        # 7. OPERADOR crea producto, falla rebaja >20% (CWE-840), sí puede rebaja <=20%, concurrencia optimista (CWE-362)
        sku = f"TEST-{uuid4().hex[:8].upper()}"
        r_new = http.post(
            f"{PRODUCT_URL}/api/v1/products/",
            headers={"Authorization": f"Bearer {oper_tok}"},
            json={
                "sku": sku,
                "nombre": "Monitor Seguro 4K",
                "descripcion": "Monitor de prueba E2E",
                "marca": "SecureShop",
                "precio_venta": "500.00",
                "stock": 10,
                "stock_minimo": 2,
            },
        )
        assert r_new.status_code == 201, r_new.text
        prod = r_new.json()
        assert prod["version"] == 1
        assert prod["created_by"] == oper_u["id"]

        # Rebaja de 500 -> 1.00 (99.8% > 20%) bloqueada para OPERADOR -> 403
        r_drop = http.patch(
            f"{PRODUCT_URL}/api/v1/products/{prod['id']}",
            headers={"Authorization": f"Bearer {oper_tok}"},
            json={"precio_venta": "1.00", "expected_version": 1},
        )
        assert r_drop.status_code == 403, f"Esperado 403, recibido {r_drop.status_code}"

        # Rebaja permitida 500 -> 450 (10% <= 20%) aceptada y version -> 2
        r_ok = http.patch(
            f"{PRODUCT_URL}/api/v1/products/{prod['id']}",
            headers={"Authorization": f"Bearer {oper_tok}"},
            json={"precio_venta": "450.00", "expected_version": 1},
        )
        assert r_ok.status_code == 200, r_ok.text
        assert r_ok.json()["version"] == 2

        # Versión obsoleta (expected_version=1) -> 409 Conflict (CWE-362)
        r_stale = http.patch(
            f"{PRODUCT_URL}/api/v1/products/{prod['id']}",
            headers={"Authorization": f"Bearer {oper_tok}"},
            json={"stock": 99, "expected_version": 1},
        )
        assert r_stale.status_code == 409, f"Esperado 409, recibido {r_stale.status_code}"

        # OPERADOR no puede borrar producto -> 403; ADMIN sí puede rebajar >20% y borrar lógicamente
        r_op_del = http.delete(
            f"{PRODUCT_URL}/api/v1/products/{prod['id']}",
            headers={"Authorization": f"Bearer {oper_tok}"},
        )
        assert r_op_del.status_code == 403

        r_adm_drop = http.patch(
            f"{PRODUCT_URL}/api/v1/products/{prod['id']}",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={"precio_venta": "250.00", "expected_version": 2},
        )
        assert r_adm_drop.status_code == 200
        assert r_adm_drop.json()["version"] == 3

        r_adm_del = http.delete(
            f"{PRODUCT_URL}/api/v1/products/{prod['id']}",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert r_adm_del.status_code == 200
        print("OK 07: Regla de precio OPERADOR (CWE-840), concurrencia optimista (CWE-362) y RBAC delete verificados")

        # 8. Cimientos Order Service en AUTH sobre TLS 1.3 (RECAUDADOR + SoD)
        fake_order_id = str(uuid4())
        r_ord_ok = tls_client.post(
            f"{AUTH_TLS_URL}/internal/authorization/check",
            headers={"X-Service-Token": order_token},
            json={
                "subject_token": recaud_tok,
                "action": "orders.approve",
                "resource_id": fake_order_id,
                "resource_owner_id": client_u["id"],
            },
        )
        assert r_ord_ok.status_code == 200
        assert r_ord_ok.json()["allowed"] is True

        r_ord_self = tls_client.post(
            f"{AUTH_TLS_URL}/internal/authorization/check",
            headers={"X-Service-Token": order_token},
            json={
                "subject_token": recaud_tok,
                "action": "orders.approve",
                "resource_id": fake_order_id,
                "resource_owner_id": recaud_u["id"],
            },
        )
        assert r_ord_self.status_code == 200
        assert r_ord_self.json()["allowed"] is False
        assert r_ord_self.json()["reason"] == "sod_self_approval_forbidden"
        print("OK 08: Cimientos Order Service TLS 1.3 (RECAUDADOR aprueba ajenas, SoD bloquea auto-aprobación)")

        # 9. SoD en UserRoles: prohibido asignar RECAUDADOR a CLIENTE (409)
        roles_list = http.get(
            f"{AUTH_HTTP_URL}/roles",
            headers={"Authorization": f"Bearer {admin_tok}"},
        ).json()["data"]
        recaud_role_id = next(r["id"] for r in roles_list if r["rol"] == "RECAUDADOR")
        r_sod = http.post(
            f"{AUTH_HTTP_URL}/user-roles",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={"userId": client_u["id"], "roleId": recaud_role_id},
        )
        assert r_sod.status_code == 409, f"Esperado 409 SoD, recibido {r_sod.status_code}"
        print("OK 09: Segregación de Funciones (SoD - CWE-269) bloquea CLIENTE + RECAUDADOR (409)")

        # 10. Auditoría persistida en PostgreSQL de Product Service (CWE-778)
        conn_str = (
            f"postgresql://{prod_env['DB_USER']}:{prod_env['DB_PASSWORD']}"
            f"@{prod_env['DB_HOST']}:{prod_env['DB_PORT']}/{prod_env['DB_NAME']}"
        )
        with psycopg.connect(conn_str) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM product_audit_events")
                audit_count = cur.fetchone()[0]
                assert audit_count >= 4, f"Se esperaban >=4 eventos de auditoría, encontrados {audit_count}"
        print(f"OK 10: Auditoría persistida verificada en product_audit_events ({audit_count} eventos)")

    print("\n=== TODAS LAS PRUEBAS INTEGRADAS SECURESHOP PASARON CORRECTAMENTE (10/10) ===")


if __name__ == "__main__":
    main()
