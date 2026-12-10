# Evidencias de Pruebas — Microservicio de Órdenes (`SecureShop`)

**Integrantes:** Matias Lugmaña, Ariel Morillo  
**Fecha de ejecución:** 2026-12-10  
**Entorno verificado:** Arranque limpio desde base de datos vacía (`docker compose down -v && docker compose up -d --build`) sobre [`compose.yaml`](../compose.yaml).

---

## 1. Arranque Reproducible desde Bases de Datos Vacías y Seeds Coherentes

### Comando ejecutado
```bash
docker compose down -v && docker compose up -d --build
docker compose ps -a
docker compose logs order-seed
```

### Resultado real
```text
NAME                                  SERVICE              STATUS
softwareseguro-auth-db-1              auth-db              Up (healthy)
softwareseguro-auth-service-1         auth-service         Up (healthy)  127.0.0.1:3001->3001/tcp, 127.0.0.1:3443->3443/tcp
softwareseguro-product-db-1           product-db           Up (healthy)
softwareseguro-product-service-1      product-service      Up (healthy)  127.0.0.1:8000->8000/tcp
softwareseguro-order-db-1             order-db             Up (healthy)
softwareseguro-order-service-1        order-service        Up (healthy)  127.0.0.1:8001->8001/tcp
softwareseguro-init-secrets-1         init-secrets         Exited (0)
softwareseguro-order-db-bootstrap-1   order-db-bootstrap   Exited (0)
softwareseguro-init-db-integrity-1    init-db-integrity    Exited (0)
softwareseguro-order-seed-1           order-seed           Exited (0)

order-seed-1  | [order-seed] Seed completado: FAC-2026-000001 (APROBADA), FAC-2026-000002 (PENDIENTE), FAC-2026-000003 (RECHAZADA).
```

Verificación de idempotencia del seed (`docker compose run --rm order-seed`):
```text
[order-seed] Ya existen 6 órdenes en order-db; seed idempotente omitido.
```

---

## 2. Pruebas Shift Left — Matriz STRIDE, Integridad y Rollback (`test_stride_unit.py`)

### Comando ejecutado (dentro del contenedor `order-service`, sin dependencias locales)
```bash
docker compose run --rm --no-deps -v "$(pwd)/order-service-fast-api/tests:/app/tests:ro" \
  order-service python -m unittest discover -s tests -p "test_stride_unit.py" -v
```

### Resultado real (15 / 15 OK en 0.071 s)
```text
test_D01_rate_limit_middleware_blocks_burst_with_429 ... ok
test_D02_payload_limits_and_max_body_size_413 ... ok
test_D03_dependencies_unavailable_fail_closed_503_and_502 ... ok
test_E01_admin_cannot_create_orders_returns_403_and_no_db_writes ... ok
test_E02_sod_self_approval_and_price_editor_self_purchase_blocked_403 ... ok
test_I01_bola_access_other_client_order_returns_403 ... ok
test_I02_security_headers_and_generic_error_without_stacktrace ... ok
test_R01_audit_event_persisted_with_correlation_and_no_secrets ... ok
test_R03_log_forging_header_x_request_id_sanitized ... ok
test_S01_missing_or_invalid_bearer_returns_401 ... ok
test_S02_client_identity_spoofing_fields_rejected_422 ... ok
test_S03_auth_client_enforces_tls13_and_service_token ... ok
test_T01_price_and_status_tampering_rejected_and_decimal_math_exact ... ok
test_T02_transaction_rollback_leaves_zero_partial_records ... ok
test_T03_optimistic_lock_and_immutable_state_conflict ... ok

----------------------------------------------------------------------
Ran 15 tests in 0.071s

OK
```

---

## 3. Batería Full-Stack: Restricciones SQL Directas, Mínimo Privilegio, Reversión de Transacción y Flujos API (`test_defense_full_stack.py`)

### Comando ejecutado
```bash
order-service-fast-api/.venv/bin/python order-service-fast-api/tests/test_defense_full_stack.py
```

### Resultado real (100 % verificado)
```text
=== CAPA 1: VERIFICACIÓN DE RESTRICCIONES DIRECTAS EN BASES DE DATOS ===
OK DB-01: auth-db rechaza correos desechables y cédulas inválidas a nivel SQL
OK DB-02: product-db rechaza precio_venta <= 0 a nivel SQL
OK DB-03: order-db rechaza client_id inexistente en auth-db (postgres_fdw) y rol verificador tiene mínimo privilegio
OK DB-04: order-db rechaza auto-aprobación (SoD) y montos adulterados a nivel SQL
OK DB-05: Transacción fallida revertida atómicamente (estado final order-db intacto: (3, 4))
OK DB-06: Cuenta BD de mínimo privilegio (order_app_user) bloqueada para DELETE, UPDATE auditoría y DROP

=== CAPA 2: FLUJO COMPLETO DE DEFENSA VÍA APIs (STACK DOCKER UNIFICADO) ===
OK API-01: Login RS256 verificado para ADMIN, OPERADOR, multi-rol (CLIENTE+OPERADOR) y CLIENTEs
OK API-02: Registro con correo desechable (yopmail.com) bloqueado con 400
OK API-03: OPERADOR prohibido en Usuarios (403) y con CRUD completo en Productos (201/200)
OK API-04: Rechazos 401/403(ADMIN)/422/404 verificados con estado final de order-db intacto ((3, 4))
OK API-05: Factura FAC-2026-000004 creada por CLIENTE A (total=1439.57) + anti-BOLA verificado
OK API-06: Multi-rol CLIENTE+OPERADOR (cvega): bloqueada auto-aprobación/rechazo (403 SoD), aprobada orden ajena con descuento de stock
OK API-07: Anti-autocompra tras editar precio (CWE-269/CWE-840) bloquea a cvega (403) y permite a otro cliente (201)

=== CAPA 3: INMUTABILIDAD DE FACTURAS Y LOGS EN LAS 3 BASES DE DATOS ===
OK DB-07: Triggers de inmutabilidad verificados en las 3 BDs + order_items rechaza product_id inexistente en product-db (postgres_fdw)

=== DEFENSA SECURESHOP 100% VERIFICADA (BD + 3 MICROSERVICIOS + DOCKER COMPOSE ÚNICO) ===
```

### Cobertura explícita de los casos obligatorios de integridad (Sección 3 del enunciado)

| Caso obligatorio | Prueba ejecutada | Verificación del estado final en `order-db` |
| :--- | :--- | :--- |
| **Creación válida** | `API-05` (`POST /api/v1/orders/` como `CLIENTE`) | Persiste `FAC-2026-000004` con 2 ítems, subtotal + IVA 15 % = `1439.57`, estado `PENDIENTE` y evento en `order_audit_events`. |
| **Rechazo por falta de autorización** | `API-04` (sin token → `401`, `ADMIN` → `403`) y `API-05`/`API-06` (BOLA y SoD → `403`) | Conteo `(orders, order_items)` antes y después idéntico: `(3, 4)` → `(3, 4)`. |
| **Rechazo por datos inválidos** | `API-04` (Mass Assignment `total_amount` → `422`, `product_id` inexistente → `404`) y `test_D02` (cuerpo > 64 KiB → `413`, `quantity=0` → `422`) | Conteo `(orders, order_items)` sin variación: `(3, 4)` → `(3, 4)`. |
| **Aplicación directa de restricción en BD** | `DB-01`..`DB-04`, `DB-06`, `DB-07` vía `psql` directo | PostgreSQL rechaza `CHK_users_email_valid`, `chk_product_precio_venta`, `chk_order_sod_no_self_review`, `chk_order_total_math`, triggers `postgres_fdw`, triggers de inmutabilidad y permisos `order_app_user`. |
| **Reversión de transacción ante fallo** | `DB-05` (`BEGIN; INSERT orders válido; INSERT order_items inválido; COMMIT;`) y `test_T02_transaction_rollback_leaves_zero_partial_records` | PostgreSQL y SQLAlchemy ejecutan `ROLLBACK` completo: `(orders, order_items)` permanece exactamente en `(3, 4)` sin cabeceras huérfanas. |

---

## 4. Verificación de Integridad y Trazabilidad Inter-BD (`postgres_fdw`)

### Consulta ejecutada sobre `order-db`
```bash
docker compose exec -T order-db psql -U order_user -d order_db -c "
SELECT o.invoice_number, o.status, o.total_amount,
       u.status AS user_active_in_auth_db,
       count(oi.id) AS items,
       bool_and(p.estado) AS all_products_active_in_product_db
FROM orders o
JOIN fdw_auth_users u ON u.id = o.client_id
JOIN order_items oi ON oi.order_id = o.id
JOIN fdw_product_catalog p ON p.id = oi.product_id
GROUP BY o.id, u.status
ORDER BY o.invoice_number;"
```

### Resultado real (0 clientes huérfanos, 0 productos huérfanos)
```text
 invoice_number  |  status   | total_amount | user_active_in_auth_db | items | all_products_active_in_product_db
-----------------+-----------+--------------+------------------------+-------+-----------------------------------
 FAC-2026-000001 | APROBADA  |      1409.79 | t                      |     2 | t
 FAC-2026-000002 | PENDIENTE |      1380.00 | t                      |     1 | t
 FAC-2026-000003 | RECHAZADA |        29.79 | t                      |     1 | t
 FAC-2026-000004 | APROBADA  |      1439.57 | t                      |     2 | t
 FAC-2026-000005 | RECHAZADA |      1380.00 | t                      |     1 | t
 FAC-2026-000006 | PENDIENTE |        26.81 | t                      |     1 | t
(6 rows)

 clientes_huerfanos | productos_huerfanos
--------------------+---------------------
                  0 |                   0
(1 row)
```

---

## 5. Pruebas de `ms-users_PRY` (Lint + Jest) y Colección Postman (62/62)

### `ms-users_PRY` (`npm run lint && npm test`)
```text
> oxlint --type-aware src/ test/
Found 0 warnings and 0 errors.

PASS src/app.controller.spec.ts
PASS test/validation.spec.ts
Test Suites: 2 passed, 2 total
Tests:       9 passed, 9 total
```

### Colección Postman (`SecureShop_Postman_Collection.json`)
- **7 carpetas · 62 peticiones HTTP** (Health Checks, Login RS256, CRUD Usuarios y Roles N:M, CRUD Categorías/Productos, Flujo Principal Cliente→Operador aprobar/rechazar + verificación de stock, Pruebas de Seguridad/SoD/BOLA y Revocación JWT): **62/62 OK**.
