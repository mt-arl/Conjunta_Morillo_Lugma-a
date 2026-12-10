# SecureShop — Microservicio de Órdenes -Matias lugmaña , Ariel Morillo

Repositorio reproducible de la **Evaluación Conjunta — Desarrollo de Software Seguro (ESPE)**.  
Implementa el microservicio de **Órdenes / Facturación (`order-service-fast-api`)** integrado con **Usuarios / Autenticación (`ms-users_PRY`)** y **Productos (`product-service-fast-api`)** bajo principios de **Zero Trust (NIST SP 800-207)**, **Mínimo Privilegio**, **Defensa en Profundidad** y **Shift Left (NIST SP 800-218)**.

---

## 1. Integrantes y Distribución de Aportes

| Integrante | Aportes principales en el repositorio |
| :--- | :--- |
| **Matias Lugmaña** | • Modelado de amenazas STRIDE (18 amenazas, 3 por categoría) y mapeo CWE (`docs/STRIDE_ORDERS.md`).<br>• Diseño e implementación del microservicio de Órdenes (`order-service-fast-api`): endpoints de creación, consulta, aprobación/rechazo, cálculo decimal en servidor (IVA 15 %), cliente Zero Trust TLS 1.3 (`auth_client.py`, `product_client.py`) y middlewares de seguridad (`RequestIdMiddleware`, `SecurityHeadersMiddleware`, `RateLimitMiddleware`, `MaxBodySizeMiddleware`).<br>• Orquestación reproducible en `compose.yaml`, bootstrap criptográfico `init-secrets`, separación DDL/DML con cuenta de mínimo privilegio (`order_app_user`) y scripts `postgres_fdw` (`scripts/db-integrity/`). |
| **Ariel Morillo** | • Integración y endurecimiento del microservicio de Usuarios (`ms-users_PRY`) y del microservicio de Productos (`product-service-fast-api`): política RBAC + Segregación de Funciones (SoD), regla anti-autocompra (`price_updated_by`), descuento atómico de stock (`SELECT ... FOR UPDATE`) y validaciones de correo/esquemas.<br>• Diseño de los scripts de siembra coherentes entre los 3 microservicios (`seed.ts` en Usuarios, `seed.py` en Productos y `seed.py` en Órdenes).<br>• Suite de pruebas Shift Left (`test_stride_unit.py`), batería integral de defensa y reversión de transacciones (`test_defense_full_stack.py`), colección Postman (`SecureShop_Postman_Collection.json`), CI en GitHub Actions (`.github/workflows/ci.yml`) y documentación de evidencias (`docs/EVIDENCIAS_PRUEBAS.md`). |

---

## 2. Entregables Principales del Repositorio

- **Orquestación única portable:** [`compose.yaml`](./compose.yaml) y [`.env.example`](./.env.example) (sin secretos reales en el repositorio).
- **Microservicios y Dockerfiles:**
  - [`ms-users_PRY/`](./ms-users_PRY) — Usuarios, Roles N:M y Autorización Zero Trust (`NestJS 12` + `PostgreSQL 18`, HTTP `:3001`, TLS 1.3 `:3443`).
  - [`product-service-fast-api/`](./product-service-fast-api) — Catálogo, Categorías e Inventario (`FastAPI` + `PostgreSQL 16`, HTTP `:8000`).
  - [`order-service-fast-api/`](./order-service-fast-api) — Órdenes / Facturación y Auditoría (`FastAPI` + `PostgreSQL 16`, HTTP `:8001`).
- **Scripts de integridad inter-BD y mínimo privilegio:** [`scripts/db-integrity/`](./scripts/db-integrity) (`01_auth_ro_verifier.sql`, `02_product_ro_verifier.sql`, `03_order_fdw_triggers.sql`, `04_order_app_least_privilege.sql`, `apply_integrity.sh`).
- **Modelado STRIDE (18 amenazas, sin diagramas):** [`docs/STRIDE_ORDERS.md`](./docs/STRIDE_ORDERS.md).
- **Evidencias de ejecución de pruebas:** [`docs/EVIDENCIAS_PRUEBAS.md`](./docs/EVIDENCIAS_PRUEBAS.md).
- **Colecciones Postman v2.1:**
  - [`Evaluacion_Conjunta_Orders_Postman_Collection.json`](./Evaluacion_Conjunta_Orders_Postman_Collection.json) (29 peticiones — creación válida, rechazos 401/403/422/404, SoD, inmutabilidad y verificación de estado de BD).
  - [`SecureShop_Postman_Collection.json`](./SecureShop_Postman_Collection.json) (62 peticiones — flujo completo de los 3 microservicios).
- **Pipeline Shift Left (CI):** [`.github/workflows/ci.yml`](./.github/workflows/ci.yml).

---

## 3. Requisitos Previos

- **Docker Engine** + **Docker Compose v2** (`docker compose version`).
- Opcional para ejecutar pruebas localmente fuera de contenedor: **Python 3.12+** (o `3.14`) y **Node.js 22+**.

---

## 4. Levantar el Entorno desde una Base de Datos Vacía

> [!WARNING]
> **Advertencia importante para entornos Windows (saltos de línea CRLF):**  
> Al clonar la rama `main` en Windows con `core.autocrlf=true`, Git puede convertir los archivos de `scripts/db-integrity/` (`apply_integrity.sh` y `01`–`04` `.sql`) a formato **CRLF (`\r\n`)**. Esto provoca que `init-db-integrity` falle con `Exited (2)` (`/scripts/apply_integrity.sh: set: line 2: illegal option -`), impidiendo crear el rol `order_app_user` y los triggers `postgres_fdw`, lo que genera `500 Internal server error` (`FATAL: password authentication failed for user "order_app_user"`) al consultar `order-service`.
>
> **Solución recomendada en Windows:** utilizar la rama **`fix/ariel-correcion-scripts`** (incluye `.gitattributes` forzando `eol=lf` para `*.sh`/`*.sql`, scripts normalizados a LF y saneamiento automático de `\r` en `compose.yaml`):
> ```bash
> git checkout fix/ariel-correcion-scripts
> docker compose down -v
> docker compose up -d --build
> ```
> *(Alternativamente, en `main` puede clonarse con `git clone -c core.autocrlf=false https://github.com/mt-arl/Conjunta_Morillo_Lugma-a.git` o convertir `scripts/db-integrity/*` a LF antes de levantar Docker).*

### Paso 1: Configurar variables de entorno
```bash
cp .env.example .env
```
> **Nota de seguridad:** `.env` está excluido en `.gitignore` y nunca se versiona. Los valores de `.env.example` son **exclusivamente de demostración local** y deben reemplazarse en despliegues reales.

### Paso 2: Arrancar todo el ecosistema limpio
```bash
# Limpiar volúmenes previos para garantizar inicio desde bases vacías
docker compose down -v

# Construir e iniciar los 3 microservicios, sus 3 bases de datos, certificados TLS 1.3,
# triggers inter-BD (postgres_fdw), cuenta order_app_user y seeds iniciales
docker compose up -d --build
```

### Paso 3: Verificar que todos los servicios estén saludables (`healthy` / `exited (0)`)
```bash
docker compose ps -a
```

Salud HTTP rápida de los 3 microservicios:
```bash
curl -s http://127.0.0.1:3001/api/v1/health
curl -s http://127.0.0.1:8000/health
curl -s http://127.0.0.1:8001/health
```

---

## 5. Orden de Ejecución de los Seeds (desde una Base Vacía)

Al ejecutar `docker compose up -d --build` con `RUN_SEED=true`, `ENABLE_SEED=true` y `ENABLE_ORDER_SEED=true`, `compose.yaml` ejecuta automáticamente los 3 seeds en el orden de dependencias estricto.

Si se desactivan en `.env` o se desea ejecutarlos **manualmente** desde una base vacía, deben correrse **estrictamente en este orden**:

1. **Seed 1 — Usuarios y Roles (`ms-users_PRY/src/database/seed.ts`):** crea los 3 roles (`ADMIN`, `OPERADOR`, `CLIENTE`) y los 5 usuarios de demostración con relación N:M (`cvega` tiene `CLIENTE` + `OPERADOR`).
   ```bash
   docker compose exec auth-service node dist/database/seed.js
   ```
2. **Seed 2 — Categorías y Productos (`product-service-fast-api/app/db/seed.py`):** carga las 5 categorías, el catálogo inicial de productos activos con stock y precios autoritativos, y sus relaciones.
   ```bash
   docker compose exec product-service python -m app.db.seed
   ```
3. **Seed 3 — Órdenes de ejemplo coherentes (`order-service-fast-api/app/db/seed.py`):** se autentica en `auth-service`, obtiene productos reales de `product-service` y crea 3 facturas coherentes a través del flujo Zero Trust de `order-service`: una `APROBADA` (con descuento de stock), una `PENDIENTE` y una `RECHAZADA` (con motivo auditable).
   ```bash
   docker compose run --rm order-seed
   ```
> Todos los seeds son **idempotentes**: si los datos ya existen, se omiten sin duplicar registros ni lanzar errores.

---

## 6. Credenciales Exclusivamente de Demostración

> **Advertencia:** Estas credenciales solo se crean cuando `ENVIRONMENT=development` y `RUN_SEED=true`, utilizando `SEED_PASSWORD=ClaveSegura2026!` definido en `.env.example`.

| Usuario | Correo | Roles | Uso principal en pruebas |
| :--- | :--- | :--- | :--- |
| `jperez` | `jperez@secureshop.ec` | `ADMIN` | Gestión de usuarios/roles; **bloqueado (403)** para crear pedidos |
| `amendoza` | `amendoza@secureshop.ec` | `OPERADOR` | CRUD de productos; aprobar y rechazar órdenes de terceros |
| `cvega` | `cvega@secureshop.ec` | `CLIENTE`, `OPERADOR` | Prueba multi-rol (N:M), SoD (sin auto-aprobación) y anti-autocompra |
| `mgomez` | `mgomez@secureshop.ec` | `CLIENTE` | Cliente A: consulta catálogo, crea órdenes y consulta sus facturas |
| `lcastro` | `lcastro@secureshop.ec` | `CLIENTE` | Cliente B: verificación Anti-BOLA (403 sobre facturas de Cliente A) |

---

## 7. Guía de Endpoints del Microservicio de Órdenes (`:8001`)

| Método y Ruta | Roles autorizados | Regla de acceso y efecto |
| :--- | :--- | :--- |
| `GET /health` | Público | Estado de salud del servicio. |
| `POST /api/v1/orders/` | `CLIENTE` (prohibido `ADMIN`) | Crea factura `PENDIENTE` en una transacción ACID; identidad desde AUTH, precios e IVA 15 % desde servidor. |
| `GET /api/v1/orders/` | `CLIENTE`, `OPERADOR`, `ADMIN` | `CLIENTE` solo ve sus propias órdenes; `OPERADOR`/`ADMIN` ven todas (paginado `limit <= 100`, filtro opcional `status`). |
| `GET /api/v1/orders/{order_id}` | `CLIENTE` (solo propia), `OPERADOR`, `ADMIN` | Anti-BOLA (`403` si otro cliente intenta consultarla). |
| `POST /api/v1/orders/{order_id}/approve` | Solo `OPERADOR` (`!= client_id`) | Aprueba orden `PENDIENTE`, incrementa `version` y descuenta stock atómicamente en `product-service`. |
| `POST /api/v1/orders/{order_id}/reject` | Solo `OPERADOR` (`!= client_id`) | Rechaza orden `PENDIENTE` registrando `reason` obligatorio (≥ 5 chars), sin descontar stock. |

### Ejemplos de solicitudes y respuestas esperadas

#### 1) Autenticarse como Cliente (`mgomez`) y como Operador (`amendoza`)
```bash
CLIENTE_TOKEN=$(curl -s -X POST http://127.0.0.1:3001/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"identifier":"mgomez","password":"ClaveSegura2026!"}' | python3 -c "import sys,json; print(json.load(sys.stdin)['accessToken'])")

OPERADOR_TOKEN=$(curl -s -X POST http://127.0.0.1:3001/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"identifier":"amendoza","password":"ClaveSegura2026!"}' | python3 -c "import sys,json; print(json.load(sys.stdin)['accessToken'])")
```

#### 2) Consultar un producto disponible y crear una orden (`201 Created`)
```bash
PRODUCT_ID=$(curl -s "http://127.0.0.1:8000/api/v1/products/?page=1&limit=5" \
  -H "Authorization: Bearer $CLIENTE_TOKEN" | python3 -c "import sys,json; print(json.load(sys.stdin)[0]['id'])")

curl -s -X POST http://127.0.0.1:8001/api/v1/orders/ \
  -H "Authorization: Bearer $CLIENTE_TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"shipping_address\":\"Av. Amazonas y Naciones Unidas, Quito\",\"items\":[{\"product_id\":\"$PRODUCT_ID\",\"quantity\":1}]}"
```
Respuesta esperada (`201 Created`):
```json
{
  "id": "<uuid-orden>",
  "invoice_number": "FAC-2026-000004",
  "client": {
    "client_id": "<uuid-mgomez>",
    "username": "mgomez",
    "email": "mgomez@secureshop.ec",
    "name": "María Fernanda Gómez Ruiz",
    "identification": "1723456784",
    "shipping_address": "Av. Amazonas y Naciones Unidas, Quito"
  },
  "subtotal": "1200.00",
  "tax_rate": "0.1500",
  "tax_amount": "180.00",
  "total_amount": "1380.00",
  "status": "PENDIENTE",
  "reviewed_by": null,
  "reviewed_at": null,
  "rejection_reason": null,
  "version": 1,
  "items": [
    {
      "product_id": "<uuid-producto>",
      "product_sku": "PROD-001",
      "product_name": "Laptop Lenovo ThinkPad",
      "unit_price": "1200.00",
      "quantity": 1,
      "line_total": "1200.00"
    }
  ]
}
```

#### 3) Listar órdenes del cliente (`200 OK`) y aprobar como Operador (`200 OK`)
```bash
curl -s "http://127.0.0.1:8001/api/v1/orders/?page=1&limit=10" \
  -H "Authorization: Bearer $CLIENTE_TOKEN"

curl -s -X POST "http://127.0.0.1:8001/api/v1/orders/<ORDER_ID>/approve" \
  -H "Authorization: Bearer $OPERADOR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"expected_version":1}'
```
Respuesta esperada (`200 OK`): devuelve la misma orden con `"status": "APROBADA"`, `"version": 2`, `"reviewed_by": "<uuid-amendoza>"` y stock descontado en `product-service`.

#### 4) Rechazos de seguridad esperados
- **Sin token:** `POST /api/v1/orders/` → `401 Unauthorized`.
- **Rol `ADMIN` intentando crear pedido:** `403 Forbidden` (`El rol ADMIN tiene prohibido crear pedidos por separación de funciones`).
- **Manipulación de precio/estado (`total_amount`, `status`):** `422 Unprocessable Entity` (`extra_forbidden`).
- **Producto inexistente:** `404 Not Found`.
- **Anti-BOLA (`lcastro` consultando orden de `mgomez`):** `403 Forbidden`.
- **Auto-aprobación multi-rol (`cvega` aprobando su propia orden):** `403 Forbidden` (SoD `CWE-269`).

> **Nota sobre Rate Limiting:** `/api/v1/auth/login` aplica un límite anti-fuerza bruta de **5 logins por minuto** por IP (`CWE-307`), y `order-service` limita a **30 escrituras/min** y **100 lecturas/min** (`CWE-770`).

---

## 8. Ejecución de Pruebas Automatizadas (Shift Left + Integración + BD)

### 8.1 Pruebas Shift Left de STRIDE, Integridad y Rollback (sin dependencias externas)
Ejecutables directamente dentro del contenedor `order-service` (no requiere Python local):
```bash
docker compose run --rm --no-deps -v "$(pwd)/order-service-fast-api/tests:/app/tests:ro" \
  order-service python -m unittest discover -s tests -p "test_stride_unit.py" -v
```
O localmente con el entorno virtual de `order-service-fast-api`:
```bash
cd order-service-fast-api
.venv/bin/python -m unittest discover -s tests -p "test_stride_unit.py" -v
```

### 8.2 Batería Full-Stack de Defensa (Restricciones SQL directas + Rollback PostgreSQL + Mínimo Privilegio + 3 Microservicios)
```bash
order-service-fast-api/.venv/bin/python order-service-fast-api/tests/test_defense_full_stack.py
```

### 8.3 Pruebas unitarias de `ms-users_PRY`
```bash
cd ms-users_PRY && npm run lint && npm run build && npm test
```

### 8.4 Colección Postman
Importar [`SecureShop_Postman_Collection.json`](./SecureShop_Postman_Collection.json) en Postman y ejecutar las 7 carpetas (62 peticiones) en orden.

Las salidas reales y completas de todas estas pruebas se documentan en [`docs/EVIDENCIAS_PRUEBAS.md`](./docs/EVIDENCIAS_PRUEBAS.md).
