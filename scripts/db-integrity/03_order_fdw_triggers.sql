-- =============================================================================
-- 03_order_fdw_triggers.sql (ejecutado en order-db / order_db)
-- Integridad Referencial Inter-Base de Datos a nivel de PostgreSQL (postgres_fdw):
--  1. Conecta en modo SOLO LECTURA a auth-db (public.users) y product-db (public.products)
--     usando el rol mínimo secureshop_ro_verifier.
--  2. Trigger BEFORE INSERT ON orders: bloquea cualquier INSERT directo en SQL si
--     client_id no existe o está inactivo/eliminado en auth-db.
--  3. Trigger BEFORE UPDATE ON orders: bloquea asignar un reviewed_by que no exista
--     o esté inactivo en auth-db.
--  4. Trigger BEFORE INSERT ON order_items: bloquea cualquier INSERT directo en SQL
--     si product_id no existe o está inactivo/eliminado en product-db.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS postgres_fdw;

-- 1. Servidores remotos (idempotente)
DROP SERVER IF EXISTS auth_db_server CASCADE;
SELECT format(
  'CREATE SERVER auth_db_server FOREIGN DATA WRAPPER postgres_fdw OPTIONS (host %L, port ''5432'', dbname %L)',
  :'auth_host',
  :'auth_db_name'
)\gexec

DROP SERVER IF EXISTS product_db_server CASCADE;
SELECT format(
  'CREATE SERVER product_db_server FOREIGN DATA WRAPPER postgres_fdw OPTIONS (host %L, port ''5432'', dbname %L)',
  :'product_host',
  :'product_db_name'
)\gexec

-- 2. Mapeo de usuario con credenciales mínimas de solo lectura
SELECT format(
  'CREATE USER MAPPING FOR %I SERVER auth_db_server OPTIONS (user %L, password %L)',
  current_user,
  :'verifier_user',
  :'verifier_password'
)\gexec

SELECT format(
  'CREATE USER MAPPING FOR %I SERVER product_db_server OPTIONS (user %L, password %L)',
  current_user,
  :'verifier_user',
  :'verifier_password'
)\gexec

-- 3. Tablas foráneas mínimas (únicamente columnas de existencia y estado)
CREATE FOREIGN TABLE fdw_auth_users (
  id uuid NOT NULL,
  status boolean NOT NULL,
  fecha_eliminacion timestamp
)
SERVER auth_db_server
OPTIONS (schema_name 'public', table_name 'users');

CREATE FOREIGN TABLE fdw_product_catalog (
  id uuid NOT NULL,
  estado boolean NOT NULL,
  fecha_eliminacion timestamptz
)
SERVER product_db_server
OPTIONS (schema_name 'public', table_name 'products');

-- 4. Funciones y Triggers de validación inter-BD
CREATE OR REPLACE FUNCTION validate_remote_order_client()
RETURNS trigger AS $$
BEGIN
  PERFORM 1
  FROM public.fdw_auth_users
  WHERE id = NEW.client_id
    AND status = TRUE
    AND fecha_eliminacion IS NULL;

  IF NOT FOUND THEN
    RAISE EXCEPTION
      'Integridad referencial inter-BD: el cliente % no existe o está inactivo en auth-db (CWE-20/CWE-284)',
      NEW.client_id;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_orders_validate_remote_client ON public.orders;
CREATE TRIGGER trg_orders_validate_remote_client
BEFORE INSERT ON public.orders
FOR EACH ROW EXECUTE FUNCTION validate_remote_order_client();

CREATE OR REPLACE FUNCTION validate_remote_order_reviewer()
RETURNS trigger AS $$
BEGIN
  IF NEW.reviewed_by IS NOT NULL AND NEW.reviewed_by IS DISTINCT FROM OLD.reviewed_by THEN
    PERFORM 1
    FROM public.fdw_auth_users
    WHERE id = NEW.reviewed_by
      AND status = TRUE
      AND fecha_eliminacion IS NULL;

    IF NOT FOUND THEN
      RAISE EXCEPTION
        'Integridad referencial inter-BD: el operador revisor % no existe o está inactivo en auth-db (CWE-20/CWE-284)',
        NEW.reviewed_by;
    END IF;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_orders_validate_remote_reviewer ON public.orders;
CREATE TRIGGER trg_orders_validate_remote_reviewer
BEFORE UPDATE ON public.orders
FOR EACH ROW EXECUTE FUNCTION validate_remote_order_reviewer();

CREATE OR REPLACE FUNCTION validate_remote_order_item_product()
RETURNS trigger AS $$
BEGIN
  PERFORM 1
  FROM public.fdw_product_catalog
  WHERE id = NEW.product_id
    AND estado = TRUE
    AND fecha_eliminacion IS NULL;

  IF NOT FOUND THEN
    RAISE EXCEPTION
      'Integridad referencial inter-BD: el producto % no existe o está inactivo en product-db (CWE-20/CWE-284)',
      NEW.product_id;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_order_items_validate_remote_product ON public.order_items;
CREATE TRIGGER trg_order_items_validate_remote_product
BEFORE INSERT ON public.order_items
FOR EACH ROW EXECUTE FUNCTION validate_remote_order_item_product();
