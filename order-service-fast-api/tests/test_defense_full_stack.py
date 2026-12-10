#!/usr/bin/env python3
"""
Batería completa de verificación de defensa SecureShop sobre el stack único
de docker-compose.yml (3 microservicios + 3 bases de datos aisladas):
  - Capa 1: Validaciones y triggers directo en PostgreSQL (auth-db, product-db, order-db)
  - Capa 2: Flujo completo de roles (ADMIN, OPERADOR, CLIENTE, multi-rol CLIENTE+OPERADOR),
            bloqueo de pedidos a ADMIN, anti-autocompra tras cambio de precio, SoD,
            anti-BOLA, validaciones de correo y auditoría inmutable.
"""

import concurrent.futures
import re
import subprocess
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from uuid import uuid4

import httpx

ROOT_DIR = Path(__file__).resolve().parents[2]
AUTH_URL = "http://127.0.0.1:3001/api/v1"
PRODUCT_URL = "http://127.0.0.1:8000"
ORDER_URL = "http://127.0.0.1:8001"


def parse_env(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def psql_exec(
    service: str,
    user: str,
    db: str,
    sql: str,
    *,
    password: str | None = None,
) -> subprocess.CompletedProcess:
    cmd = ["docker", "compose", "exec", "-T"]
    if password is not None:
        cmd.extend(["-e", f"PGPASSWORD={password}"])
    cmd.extend(
        [
            service,
            "psql",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            user,
            "-d",
            db,
            "-c",
            sql,
        ]
    )
    return subprocess.run(
        cmd,
        cwd=ROOT_DIR,
        capture_output=True,
        text=True,
    )


def get_order_db_counts(env: dict[str, str]) -> tuple[int, int]:
    res = psql_exec(
        "order-db",
        env["ORDER_DB_USER"],
        env["ORDER_DB_NAME"],
        "SELECT (SELECT count(*) FROM orders), (SELECT count(*) FROM order_items);",
    )
    assert res.returncode == 0, res.stderr
    for ln in res.stdout.splitlines():
        if "|" in ln and not ln.strip().startswith("count"):
            a, b = [x.strip() for x in ln.split("|")]
            if a.isdigit() and b.isdigit():
                return int(a), int(b)
    raise AssertionError(f"No se pudo leer conteo de order-db: {res.stdout}")


def login(client: httpx.Client, identifier: str, password: str) -> tuple[str, dict]:
    r = client.post(
        f"{AUTH_URL}/auth/login",
        json={"identifier": identifier, "password": password},
    )
    assert r.status_code == 200, f"Login falló para {identifier}: {r.status_code} {r.text}"
    body = r.json()
    return body["accessToken"], body["user"]


def money(val: Decimal) -> Decimal:
    return val.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def main() -> None:
    env = parse_env(ROOT_DIR / ".env")
    seed_pw = env["SEED_PASSWORD"]

    print("=== CAPA 1: VERIFICACIÓN DE RESTRICCIONES DIRECTAS EN BASES DE DATOS ===")

    # 1.1 auth-db: correo desechable y cédula inválida rechazados en SQL
    r_bad_mail = psql_exec(
        "auth-db",
        env["AUTH_DB_USER"],
        env["AUTH_DB_NAME"],
        "INSERT INTO users (cedula,nombres,apellidos,fecha_nacimiento,username,email,telefono,password_hash) "
        "VALUES ('1799999991','Juan','Test','1990-01-01','dbbadmail','falso@mailinator.com','0999999991','hash');",
    )
    assert r_bad_mail.returncode != 0 and "CHK_users_email_valid" in r_bad_mail.stderr, r_bad_mail.stderr

    r_bad_ced = psql_exec(
        "auth-db",
        env["AUTH_DB_USER"],
        env["AUTH_DB_NAME"],
        "INSERT INTO users (cedula,nombres,apellidos,fecha_nacimiento,username,email,telefono,password_hash) "
        "VALUES ('123','Juan','Test','1990-01-01','dbbadced','valido@secureshop.ec','0999999992','hash');",
    )
    assert r_bad_ced.returncode != 0 and "CHK_users_cedula" in r_bad_ced.stderr, r_bad_ced.stderr
    print("OK DB-01: auth-db rechaza correos desechables y cédulas inválidas a nivel SQL")

    # 1.2 product-db: precio <= 0 y stock < 0 rechazados en SQL
    r_bad_price = psql_exec(
        "product-db",
        env["PRODUCT_DB_USER"],
        env["PRODUCT_DB_NAME"],
        "INSERT INTO products (id,sku,nombre,precio_venta,stock,stock_minimo,estado,version) "
        "VALUES (gen_random_uuid(),'BAD-01','Malo',0,5,1,true,1);",
    )
    assert r_bad_price.returncode != 0 and "chk_product_precio_venta" in r_bad_price.stderr, r_bad_price.stderr
    print("OK DB-02: product-db rechaza precio_venta <= 0 a nivel SQL")

    # 1.3 order-db: integridad referencial inter-BD (postgres_fdw + triggers) y mínimo privilegio
    fake_uuid = str(uuid4())
    r_fake_client = psql_exec(
        "order-db",
        env["ORDER_DB_USER"],
        env["ORDER_DB_NAME"],
        f"INSERT INTO orders (id,invoice_number,client_id,client_username,client_email,client_name,"
        f"client_identification,shipping_address,subtotal,tax_rate,tax_amount,total_amount,status,version) VALUES "
        f"(gen_random_uuid(),'FAC-2026-999990','{fake_uuid}','u','u@secureshop.ec','Nombre','1712345675',"
        f"'Dir Valida 123',100.00,0.15,15.00,115.00,'PENDIENTE',1);",
    )
    assert r_fake_client.returncode != 0 and "Integridad referencial inter-BD: el cliente" in r_fake_client.stderr, (
        r_fake_client.stderr
    )

    r_ro_priv = psql_exec(
        "auth-db",
        env["AUTH_DB_USER"],
        env["AUTH_DB_NAME"],
        f"SET ROLE {env.get('DB_VERIFIER_USER', 'secureshop_ro_verifier')}; "
        f"SELECT password_hash FROM users LIMIT 1;",
    )
    assert r_ro_priv.returncode != 0 and "permission denied" in r_ro_priv.stderr, r_ro_priv.stderr
    print("OK DB-03: order-db rechaza client_id inexistente en auth-db (postgres_fdw) y rol verificador tiene mínimo privilegio")

    # 1.4 order-db: con un client_id real de auth-db, rechaza auto-aprobación (SoD) y montos adulterados
    r_real_uid = psql_exec(
        "auth-db",
        env["AUTH_DB_USER"],
        env["AUTH_DB_NAME"],
        "SELECT id FROM users WHERE status = true AND fecha_eliminacion IS NULL LIMIT 1;",
    )
    assert r_real_uid.returncode == 0, r_real_uid.stderr
    real_uid = [ln.strip() for ln in r_real_uid.stdout.splitlines() if re.match(r"^[0-9a-f-]{36}$", ln.strip())][0]

    r_self_sql = psql_exec(
        "order-db",
        env["ORDER_DB_USER"],
        env["ORDER_DB_NAME"],
        f"INSERT INTO orders (id,invoice_number,client_id,client_username,client_email,client_name,"
        f"client_identification,shipping_address,subtotal,tax_rate,tax_amount,total_amount,status,"
        f"reviewed_by,reviewed_at,version) VALUES "
        f"(gen_random_uuid(),'FAC-2026-999991','{real_uid}','u','u@secureshop.ec','Nombre','1712345675',"
        f"'Dir Valida 123',100.00,0.15,15.00,115.00,'APROBADA','{real_uid}',now(),1);",
    )
    assert r_self_sql.returncode != 0 and "chk_order_sod_no_self_review" in r_self_sql.stderr, r_self_sql.stderr

    r_math_sql = psql_exec(
        "order-db",
        env["ORDER_DB_USER"],
        env["ORDER_DB_NAME"],
        f"INSERT INTO orders (id,invoice_number,client_id,client_username,client_email,client_name,"
        f"client_identification,shipping_address,subtotal,tax_rate,tax_amount,total_amount,status,version) VALUES "
        f"(gen_random_uuid(),'FAC-2026-999992','{real_uid}','u','u@secureshop.ec','Nombre','1712345675',"
        f"'Dir Valida 123',100.00,0.15,15.00,1.00,'PENDIENTE',1);",
    )
    assert r_math_sql.returncode != 0 and "chk_order_total_math" in r_math_sql.stderr, r_math_sql.stderr
    print("OK DB-04: order-db rechaza auto-aprobación (SoD) y montos adulterados a nivel SQL")

    # 1.5 Reversión atómica de transacción (ROLLBACK) ante fallo en order_items (0 registros parciales)
    counts_before_rb = get_order_db_counts(env)
    rb_oid = str(uuid4())
    r_rollback = psql_exec(
        "order-db",
        env["ORDER_DB_USER"],
        env["ORDER_DB_NAME"],
        f"BEGIN; "
        f"INSERT INTO orders (id,invoice_number,client_id,client_username,client_email,client_name,"
        f"client_identification,shipping_address,subtotal,tax_rate,tax_amount,total_amount,status,version) VALUES "
        f"('{rb_oid}','FAC-2026-999993','{real_uid}','u','u@secureshop.ec','Nombre','1712345675',"
        f"'Dir Rollback 123',100.00,0.15,15.00,115.00,'PENDIENTE',1); "
        f"INSERT INTO order_items (id,order_id,product_id,product_sku,product_name,unit_price,quantity,line_total) "
        f"VALUES (gen_random_uuid(),'{rb_oid}','{uuid4()}','FAKE-RB','Inexistente',100.00,1,100.00); "
        f"COMMIT;",
    )
    assert r_rollback.returncode != 0 and "Integridad referencial inter-BD: el producto" in r_rollback.stderr, (
        r_rollback.stderr
    )
    assert get_order_db_counts(env) == counts_before_rb, "La transacción dejó registros parciales tras rollback"
    print(
        f"OK DB-05: Transacción fallida revertida atómicamente (estado final order-db intacto: {counts_before_rb})"
    )

    # 1.6 Cuenta de aplicación de mínimo privilegio (order_app_user: sin DELETE, DROP ni UPDATE auditoría)
    app_user = env.get("ORDER_DB_APP_USER", "order_app_user")
    app_pw = env["ORDER_DB_APP_PASSWORD"]
    for forbidden_sql, expected_err in [
        ("DELETE FROM orders;", "permission denied"),
        ("DELETE FROM order_audit_events;", "permission denied"),
        ("UPDATE order_audit_events SET action = 'tampered';", "permission denied"),
        ("DROP TABLE order_items;", "must be owner"),
    ]:
        r_priv = psql_exec(
            "order-db",
            app_user,
            env["ORDER_DB_NAME"],
            forbidden_sql,
            password=app_pw,
        )
        assert r_priv.returncode != 0 and expected_err in r_priv.stderr, (
            f"Mínimo privilegio falló para '{forbidden_sql}': {r_priv.stderr}"
        )
    print(f"OK DB-06: Cuenta BD de mínimo privilegio ({app_user}) bloqueada para DELETE, UPDATE auditoría y DROP")

    print("\n=== CAPA 2: FLUJO COMPLETO DE DEFENSA VÍA APIs (STACK DOCKER UNIFICADO) ===")

    with httpx.Client(timeout=10.0) as http:
        # 2.1 Login de los 5 usuarios (ADMIN, OPERADOR, multi-rol CLIENTE+OPERADOR, CLIENTE A, CLIENTE B)
        admin_tok, admin_u = login(http, "jperez", seed_pw)
        oper_tok, oper_u = login(http, "amendoza", seed_pw)
        multi_tok, multi_u = login(http, "cvega", seed_pw)
        cli_a_tok, cli_a_u = login(http, "mgomez", seed_pw)
        cli_b_tok, cli_b_u = login(http, "lcastro", seed_pw)

        assert admin_u["roles"] == ["ADMIN"]
        assert oper_u["roles"] == ["OPERADOR"]
        assert sorted(multi_u["roles"]) == ["CLIENTE", "OPERADOR"]
        assert cli_a_u["roles"] == ["CLIENTE"]
        print("OK API-01: Login RS256 verificado para ADMIN, OPERADOR, multi-rol (CLIENTE+OPERADOR) y CLIENTEs")

        # 2.2 Validación de correo en registro de usuarios (bloquea desechable, acepta válido)
        r_fake_email = http.post(
            f"{AUTH_URL}/users",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={
                "cedula": "1712345679",
                "nombres": "Usuario",
                "apellidos": "Falso",
                "fechaNacimiento": "1995-03-10",
                "username": "fakeuser01",
                "email": "fake@yopmail.com",
                "telefono": "0998887776",
                "password": "ClaveSeguraTest2026!",
            },
        )
        assert r_fake_email.status_code == 400
        print("OK API-02: Registro con correo desechable (yopmail.com) bloqueado con 400")

        # 2.3 OPERADOR prohibido en ms-users (403); OPERADOR CRUD completo en Product Service
        assert http.get(f"{AUTH_URL}/users", headers={"Authorization": f"Bearer {oper_tok}"}).status_code == 403
        assert http.get(f"{AUTH_URL}/roles", headers={"Authorization": f"Bearer {oper_tok}"}).status_code == 403

        sku_tmp = f"CRUD-{uuid4().hex[:6].upper()}"
        r_prod_create = http.post(
            f"{PRODUCT_URL}/api/v1/products/",
            headers={"Authorization": f"Bearer {oper_tok}"},
            json={
                "sku": sku_tmp,
                "nombre": "Webcam HD Operador",
                "precio_venta": "80.00",
                "stock": 15,
                "stock_minimo": 2,
            },
        )
        assert r_prod_create.status_code == 201, r_prod_create.text
        tmp_prod = r_prod_create.json()
        assert (
            http.patch(
                f"{PRODUCT_URL}/api/v1/products/{tmp_prod['id']}",
                headers={"Authorization": f"Bearer {oper_tok}"},
                json={"stock": 20, "expected_version": 1},
            ).status_code
            == 200
        )
        assert (
            http.delete(
                f"{PRODUCT_URL}/api/v1/products/{tmp_prod['id']}",
                headers={"Authorization": f"Bearer {oper_tok}"},
            ).status_code
            == 200
        )
        print("OK API-03: OPERADOR prohibido en Usuarios (403) y con CRUD completo en Productos (201/200)")

        # Obtener catálogo activo
        catalog = http.get(
            f"{PRODUCT_URL}/api/v1/products/?page=1&limit=10",
            headers={"Authorization": f"Bearer {cli_a_tok}"},
        ).json()
        p1, p2 = catalog[0], catalog[1]
        assert "stock_minimo" not in p1
        p1_stock_before, p2_stock_before = p1["stock"], p2["stock"]

        # 2.4 PRUEBA ELIMINATORIA + RECHAZOS SIN EFECTO EN BD (401, 403 ADMIN, 422 datos inválidos, 404 producto inexistente)
        counts_before_rej = get_order_db_counts(env)
        assert (
            http.post(
                f"{ORDER_URL}/api/v1/orders/",
                json={"shipping_address": "Av. Patria 100, Quito", "items": [{"product_id": p1["id"], "quantity": 1}]},
            ).status_code
            == 401
        )
        r_admin_ord = http.post(
            f"{ORDER_URL}/api/v1/orders/",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={
                "shipping_address": "Av. Patria 100, Quito",
                "items": [{"product_id": p1["id"], "quantity": 1}],
            },
        )
        assert r_admin_ord.status_code == 403, f"FALLA CRÍTICA: ADMIN no debe poder crear pedidos ({r_admin_ord.status_code})"
        assert (
            http.post(
                f"{ORDER_URL}/api/v1/orders/",
                headers={"Authorization": f"Bearer {cli_a_tok}"},
                json={
                    "shipping_address": "Av. Patria 100, Quito",
                    "total_amount": "0.01",
                    "items": [{"product_id": p1["id"], "quantity": 1}],
                },
            ).status_code
            == 422
        )
        assert (
            http.post(
                f"{ORDER_URL}/api/v1/orders/",
                headers={"Authorization": f"Bearer {cli_a_tok}"},
                json={
                    "shipping_address": "Av. Patria 100, Quito",
                    "items": [{"product_id": str(uuid4()), "quantity": 1}],
                },
            ).status_code
            == 404
        )
        assert get_order_db_counts(env) == counts_before_rej, "Operaciones rechazadas alteraron order-db"
        print(
            f"OK API-04: Rechazos 401/403(ADMIN)/422/404 verificados con estado final de order-db intacto ({counts_before_rej})"
        )

        # 2.5 CLIENTE A (mgomez) crea pedido -> datos cliente desde AUTH, precios desde Product Service + IVA 15%
        r_ord_a = http.post(
            f"{ORDER_URL}/api/v1/orders/",
            headers={"Authorization": f"Bearer {cli_a_tok}"},
            json={
                "shipping_address": "Av. Amazonas y Naciones Unidas, Quito",
                "items": [
                    {"product_id": p1["id"], "quantity": 1},
                    {"product_id": p2["id"], "quantity": 2},
                ],
            },
        )
        assert r_ord_a.status_code == 201, r_ord_a.text
        ord_a = r_ord_a.json()
        expected_sub = money(Decimal(p1["precio_venta"]) + Decimal(p2["precio_venta"]) * 2)
        expected_tax = money(expected_sub * Decimal("0.15"))
        expected_tot = money(expected_sub + expected_tax)
        assert ord_a["client"]["client_id"] == cli_a_u["id"]
        assert ord_a["client"]["identification"] == "1723456784"
        assert ord_a["client"]["name"] == "María Fernanda Gómez Ruiz"
        assert Decimal(ord_a["total_amount"]) == expected_tot
        assert re.fullmatch(r"FAC-\d{4}-\d{6}", ord_a["invoice_number"])

        # Anti-BOLA: CLIENTE B no puede leer la factura de CLIENTE A
        assert (
            http.get(
                f"{ORDER_URL}/api/v1/orders/{ord_a['id']}",
                headers={"Authorization": f"Bearer {cli_b_tok}"},
            ).status_code
            == 403
        )
        print(f"OK API-05: Factura {ord_a['invoice_number']} creada por CLIENTE A (total={expected_tot}) + anti-BOLA verificado")

        # 2.6 Usuario MULTI-ROL (cvega: CLIENTE + OPERADOR):
        #  a) Crea su propio pedido como CLIENTE -> 201
        r_ord_multi = http.post(
            f"{ORDER_URL}/api/v1/orders/",
            headers={"Authorization": f"Bearer {multi_tok}"},
            json={
                "shipping_address": "Av. Eloy Alfaro 200, Quito",
                "items": [{"product_id": p1["id"], "quantity": 1}],
            },
        )
        assert r_ord_multi.status_code == 201, r_ord_multi.text
        ord_multi = r_ord_multi.json()

        #  b) Intenta AUTO-APROBAR su propio pedido como OPERADOR -> 403 (SoD)
        r_self_app = http.post(
            f"{ORDER_URL}/api/v1/orders/{ord_multi['id']}/approve",
            headers={"Authorization": f"Bearer {multi_tok}"},
            json={"expected_version": 1},
        )
        assert r_self_app.status_code == 403, f"Esperado 403 SoD, recibido {r_self_app.status_code}"

        #  c) Intenta AUTO-RECHAZAR su propio pedido -> 403 (SoD)
        r_self_rej = http.post(
            f"{ORDER_URL}/api/v1/orders/{ord_multi['id']}/reject",
            headers={"Authorization": f"Bearer {multi_tok}"},
            json={"reason": "Auto rechazo no permitido", "expected_version": 1},
        )
        assert r_self_rej.status_code == 403

        #  d) SÍ puede aprobar el pedido de OTRO cliente (mgomez) -> 200 + descuento stock real
        r_app_other = http.post(
            f"{ORDER_URL}/api/v1/orders/{ord_a['id']}/approve",
            headers={"Authorization": f"Bearer {multi_tok}"},
            json={"expected_version": 1},
        )
        assert r_app_other.status_code == 200, r_app_other.text
        assert r_app_other.json()["status"] == "APROBADA"

        p1_after = http.get(
            f"{PRODUCT_URL}/api/v1/products/{p1['id']}",
            headers={"Authorization": f"Bearer {oper_tok}"},
        ).json()
        p2_after = http.get(
            f"{PRODUCT_URL}/api/v1/products/{p2['id']}",
            headers={"Authorization": f"Bearer {oper_tok}"},
        ).json()
        assert p1_after["stock"] == p1_stock_before - 1
        assert p2_after["stock"] == p2_stock_before - 2

        #  e) Otro OPERADOR (amendoza) rechaza el pedido de cvega -> 200 (RECHAZADA)
        r_rej_other = http.post(
            f"{ORDER_URL}/api/v1/orders/{ord_multi['id']}/reject",
            headers={"Authorization": f"Bearer {oper_tok}"},
            json={"reason": "Pago pendiente de verificación bancaria", "expected_version": 1},
        )
        assert r_rej_other.status_code == 200, r_rej_other.text
        assert r_rej_other.json()["status"] == "RECHAZADA"
        print("OK API-06: Multi-rol CLIENTE+OPERADOR (cvega): bloqueada auto-aprobación/rechazo (403 SoD), aprobada orden ajena con descuento de stock")

        # 2.7 Anti-autocompra tras manipular precio (CWE-840 / CWE-269):
        # cvega (OPERADOR+CLIENTE) modifica precio de p2 (-10%) y luego intenta comprar p2 -> 403!
        new_p2_price = money(Decimal(p2_after["precio_venta"]) * Decimal("0.90"))
        r_price_edit = http.patch(
            f"{PRODUCT_URL}/api/v1/products/{p2['id']}",
            headers={"Authorization": f"Bearer {multi_tok}"},
            json={"precio_venta": str(new_p2_price), "expected_version": p2_after["version"]},
        )
        assert r_price_edit.status_code == 200, r_price_edit.text

        r_self_buy = http.post(
            f"{ORDER_URL}/api/v1/orders/",
            headers={"Authorization": f"Bearer {multi_tok}"},
            json={
                "shipping_address": "Av. Eloy Alfaro 200, Quito",
                "items": [{"product_id": p2["id"], "quantity": 1}],
            },
        )
        assert r_self_buy.status_code == 403, f"Esperado 403 anti-autocompra tras editar precio, recibido {r_self_buy.status_code}"

        # Pero otro cliente (lcastro) sí puede comprar p2 con el precio actualizado
        r_cli_b_buy = http.post(
            f"{ORDER_URL}/api/v1/orders/",
            headers={"Authorization": f"Bearer {cli_b_tok}"},
            json={
                "shipping_address": "Av. 9 de Octubre 400, Guayaquil",
                "items": [{"product_id": p2["id"], "quantity": 1}],
            },
        )
        assert r_cli_b_buy.status_code == 201, r_cli_b_buy.text
        print("OK API-07: Anti-autocompra tras editar precio (CWE-269) bloquea a cvega (403) y permite a otro cliente (201)")

        # 2.8 Concurrencia real en aprobación (T-03 / CWE-362) + idempotencia por order_id + compensación restore-stock
        p1_before_conc = http.get(
            f"{PRODUCT_URL}/api/v1/products/{p1['id']}",
            headers={"Authorization": f"Bearer {oper_tok}"},
        ).json()["stock"]

        r_ord_conc = http.post(
            f"{ORDER_URL}/api/v1/orders/",
            headers={"Authorization": f"Bearer {cli_a_tok}"},
            json={
                "shipping_address": "Av. Naciones Unidas 500, Quito",
                "items": [{"product_id": p1["id"], "quantity": 2}],
            },
        )
        assert r_ord_conc.status_code == 201, r_ord_conc.text
        ord_conc = r_ord_conc.json()

        def _approve_concurrent(tok: str) -> int:
            with httpx.Client(timeout=10.0) as c:
                r = c.post(
                    f"{ORDER_URL}/api/v1/orders/{ord_conc['id']}/approve",
                    headers={"Authorization": f"Bearer {tok}"},
                    json={"expected_version": 1},
                )
                return r.status_code

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_approve_concurrent, oper_tok)
            f2 = pool.submit(_approve_concurrent, multi_tok)
            codes = sorted([f1.result(), f2.result()])

        assert codes == [200, 409], f"Concurrencia esperada [200, 409], recibido {codes}"
        p1_after_conc = http.get(
            f"{PRODUCT_URL}/api/v1/products/{p1['id']}",
            headers={"Authorization": f"Bearer {oper_tok}"},
        ).json()["stock"]
        assert p1_after_conc == p1_before_conc - 2, (
            f"Stock descontado incorrectamente en concurrencia: antes={p1_before_conc}, después={p1_after_conc}"
        )

        # Idempotencia directa de deduct-stock por order_id (reintento no descuenta dos veces)
        svc_headers = {"X-Service-Token": env["ORDER_SERVICE_TOKEN"]}
        r_replay = http.post(
            f"{PRODUCT_URL}/internal/products/deduct-stock",
            headers=svc_headers,
            json={
                "order_id": ord_conc["id"],
                "actor_id": oper_u["id"],
                "items": [{"product_id": p1["id"], "quantity": 2}],
            },
        )
        assert r_replay.status_code == 200, r_replay.text
        assert r_replay.json()["idempotent_replay"] is True
        p1_after_replay = http.get(
            f"{PRODUCT_URL}/api/v1/products/{p1['id']}",
            headers={"Authorization": f"Bearer {oper_tok}"},
        ).json()["stock"]
        assert p1_after_replay == p1_after_conc, "Replay idempotente alteró el stock"

        # Compensación idempotente restore-stock ante fallo de confirmación simulado
        comp_oid = str(uuid4())
        r_comp_ded = http.post(
            f"{PRODUCT_URL}/internal/products/deduct-stock",
            headers=svc_headers,
            json={
                "order_id": comp_oid,
                "actor_id": oper_u["id"],
                "items": [{"product_id": p1["id"], "quantity": 1}],
            },
        )
        assert r_comp_ded.status_code == 200, r_comp_ded.text
        r_comp_res1 = http.post(
            f"{PRODUCT_URL}/internal/products/restore-stock",
            headers=svc_headers,
            json={
                "order_id": comp_oid,
                "actor_id": oper_u["id"],
                "reason": "test_recovery_verification",
            },
        )
        assert r_comp_res1.status_code == 200 and r_comp_res1.json()["restored"] is True, r_comp_res1.text
        r_comp_res2 = http.post(
            f"{PRODUCT_URL}/internal/products/restore-stock",
            headers=svc_headers,
            json={
                "order_id": comp_oid,
                "actor_id": oper_u["id"],
                "reason": "test_recovery_verification",
            },
        )
        assert r_comp_res2.status_code == 200 and r_comp_res2.json()["idempotent_replay"] is True, r_comp_res2.text
        p1_after_comp = http.get(
            f"{PRODUCT_URL}/api/v1/products/{p1['id']}",
            headers={"Authorization": f"Bearer {oper_tok}"},
        ).json()["stock"]
        assert p1_after_comp == p1_after_conc, "La compensación restore-stock no restauró el stock exacto"
        print("OK API-08: Concurrencia real [200, 409] sin doble descuento + idempotencia deduct-stock + compensación restore-stock verificados")

    print("\n=== CAPA 3: INMUTABILIDAD DE FACTURAS Y LOGS EN LAS 3 BASES DE DATOS ===")
    # Intentar borrar logs en las 3 bases de datos -> TODOS bloqueados por triggers SQL
    for svc, u_key, db_key, tbl in [
        ("auth-db", "AUTH_DB_USER", "AUTH_DB_NAME", "auth_audit_events"),
        ("product-db", "PRODUCT_DB_USER", "PRODUCT_DB_NAME", "product_audit_events"),
        ("order-db", "ORDER_DB_USER", "ORDER_DB_NAME", "order_audit_events"),
    ]:
        res = psql_exec(svc, env[u_key], env[db_key], f"DELETE FROM {tbl};")
        assert res.returncode != 0 and "inmutables" in res.stderr, f"Trigger falló en {svc}.{tbl}: {res.stderr}"

    # Intentar alterar en SQL una orden ya APROBADA -> bloqueado por trg_orders_immutability
    res_mut = psql_exec(
        "order-db",
        env["ORDER_DB_USER"],
        env["ORDER_DB_NAME"],
        f"UPDATE orders SET total_amount = 0.01 WHERE id = '{ord_a['id']}';",
    )
    assert res_mut.returncode != 0 and "inmutable" in res_mut.stderr, res_mut.stderr
    # Intentar insertar un order_item con product_id inexistente en product-db -> bloqueado por postgres_fdw
    res_fake_prod = psql_exec(
        "order-db",
        env["ORDER_DB_USER"],
        env["ORDER_DB_NAME"],
        f"INSERT INTO order_items (id,order_id,product_id,product_sku,product_name,unit_price,quantity,line_total) "
        f"VALUES (gen_random_uuid(),'{ord_a['id']}','{uuid4()}','FAKE-SKU','Fantasma',10.00,1,10.00);",
    )
    assert res_fake_prod.returncode != 0 and "Integridad referencial inter-BD: el producto" in res_fake_prod.stderr, (
        res_fake_prod.stderr
    )
    print("OK DB-07: Triggers de inmutabilidad verificados en las 3 BDs + order_items rechaza product_id inexistente en product-db (postgres_fdw)")

    print("\n=== DEFENSA SECURESHOP 100% VERIFICADA (BD + 3 MICROSERVICIOS + DOCKER COMPOSE ÚNICO) ===")


if __name__ == "__main__":
    main()
