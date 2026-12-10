"""
Seed idempotente del Microservicio de Órdenes (order-service).

Carga 3 órdenes de ejemplo coherentes con los usuarios sembrados en auth-service
y los productos sembrados en product-service, ejecutando el flujo real Zero Trust
(POST /api/v1/orders/, POST .../approve, POST .../reject):
  1. Orden #1 (mgomez -> APROBADA por amendoza, descuenta stock)
  2. Orden #2 (mgomez -> PENDIENTE, lista para revisión en demostración)
  3. Orden #3 (lcastro -> RECHAZADA por amendoza con motivo auditable)

Orden de ejecución requerido desde una base vacía:
  1. Seed de Usuarios (ms-users_PRY)
  2. Seed de Productos (product-service-fast-api)
  3. Seed de Órdenes (este script)
"""

import os
import sys

import httpx
from sqlalchemy import func, select

from app.db.session import SessionLocal
from app.models.order import Order


def _login(http: httpx.Client, auth_url: str, identifier: str, password: str) -> str:
    resp = http.post(
        f"{auth_url}/api/v1/auth/login",
        json={"identifier": identifier, "password": password},
    )
    if resp.status_code != 200:
        raise RuntimeError(
            f"No se pudo autenticar a {identifier} en AUTH ({resp.status_code}): {resp.text}"
        )
    return resp.json()["accessToken"]


def seed_orders() -> None:
    if os.getenv("ENVIRONMENT") == "production":
        raise RuntimeError("Seed de demostración deshabilitado en producción")

    if os.getenv("ENABLE_ORDER_SEED", "true").lower() != "true":
        print("[order-seed] ENABLE_ORDER_SEED != true; se omite siembra de órdenes.")
        return

    with SessionLocal() as db:
        existing = int(db.scalar(select(func.count(Order.id))) or 0)
        if existing > 0:
            print(
                f"[order-seed] Ya existen {existing} órdenes en order-db; seed idempotente omitido."
            )
            return

    auth_url = os.getenv("AUTH_PUBLIC_URL", "http://auth-service:3001").rstrip("/")
    product_url = os.getenv("PRODUCT_SERVICE_URL", "http://product-service:8000").rstrip("/")
    order_url = os.getenv("ORDER_SERVICE_URL", "http://order-service:8001").rstrip("/")
    seed_password = os.getenv("SEED_PASSWORD", "")
    if len(seed_password) < 12:
        raise RuntimeError("Configurar SEED_PASSWORD (>= 12 caracteres) para ejecutar order-seed")

    with httpx.Client(timeout=10.0) as http:
        cli_a_tok = _login(http, auth_url, "mgomez", seed_password)
        cli_b_tok = _login(http, auth_url, "lcastro", seed_password)
        oper_tok = _login(http, auth_url, "amendoza", seed_password)

        prods_resp = http.get(
            f"{product_url}/api/v1/products/?page=1&limit=10",
            headers={"Authorization": f"Bearer {cli_a_tok}"},
        )
        if prods_resp.status_code != 200:
            raise RuntimeError(
                f"No se pudo listar catálogo de productos ({prods_resp.status_code}): {prods_resp.text}"
            )
        products = [p for p in prods_resp.json() if p.get("estado") and p.get("stock", 0) >= 3]
        if len(products) < 2:
            raise RuntimeError(
                "Se requieren al menos 2 productos activos con stock >= 3 sembrados en product-service"
            )

        p1, p2 = products[0], products[1]

        # 1. Orden #1 (mgomez -> APROBADA por amendoza)
        r1 = http.post(
            f"{order_url}/api/v1/orders/",
            headers={"Authorization": f"Bearer {cli_a_tok}"},
            json={
                "shipping_address": "Av. Amazonas y Naciones Unidas, Quito",
                "items": [
                    {"product_id": p1["id"], "quantity": 1},
                    {"product_id": p2["id"], "quantity": 1},
                ],
            },
        )
        if r1.status_code != 201:
            raise RuntimeError(f"Error creando orden seed #1 ({r1.status_code}): {r1.text}")
        o1 = r1.json()

        r1_app = http.post(
            f"{order_url}/api/v1/orders/{o1['id']}/approve",
            headers={"Authorization": f"Bearer {oper_tok}"},
            json={"expected_version": 1},
        )
        if r1_app.status_code != 200:
            raise RuntimeError(
                f"Error aprobando orden seed #1 ({r1_app.status_code}): {r1_app.text}"
            )

        # 2. Orden #2 (mgomez -> PENDIENTE)
        r2 = http.post(
            f"{order_url}/api/v1/orders/",
            headers={"Authorization": f"Bearer {cli_a_tok}"},
            json={
                "shipping_address": "Av. 6 de Diciembre y Orellana, Quito",
                "items": [{"product_id": p1["id"], "quantity": 1}],
            },
        )
        if r2.status_code != 201:
            raise RuntimeError(f"Error creando orden seed #2 ({r2.status_code}): {r2.text}")
        o2 = r2.json()

        # 3. Orden #3 (lcastro -> RECHAZADA por amendoza)
        r3 = http.post(
            f"{order_url}/api/v1/orders/",
            headers={"Authorization": f"Bearer {cli_b_tok}"},
            json={
                "shipping_address": "Av. 9 de Octubre 400, Guayaquil",
                "items": [{"product_id": p2["id"], "quantity": 1}],
            },
        )
        if r3.status_code != 201:
            raise RuntimeError(f"Error creando orden seed #3 ({r3.status_code}): {r3.text}")
        o3 = r3.json()

        r3_rej = http.post(
            f"{order_url}/api/v1/orders/{o3['id']}/reject",
            headers={"Authorization": f"Bearer {oper_tok}"},
            json={
                "reason": "Comprobante de transferencia no coincide con el valor facturado",
                "expected_version": 1,
            },
        )
        if r3_rej.status_code != 200:
            raise RuntimeError(
                f"Error rechazando orden seed #3 ({r3_rej.status_code}): {r3_rej.text}"
            )

    print(
        f"[order-seed] Seed completado: "
        f"{o1['invoice_number']} (APROBADA), "
        f"{o2['invoice_number']} (PENDIENTE), "
        f"{o3['invoice_number']} (RECHAZADA)."
    )


if __name__ == "__main__":
    try:
        seed_orders()
    except Exception as exc:
        print(f"[order-seed] Error: {exc}", file=sys.stderr)
        sys.exit(1)
