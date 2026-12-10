-- =============================================================================
-- 04_order_app_least_privilege.sql (ejecutado en order-db / order_db)
-- Principio de Mínimo Privilegio (CWE-250 / CWE-732):
-- Crea la cuenta de aplicación order_app_user con los permisos DML mínimos
-- estrictamente necesarios para operar order-service en tiempo de ejecución:
--   - orders:             SELECT, INSERT, UPDATE (sin DELETE ni DDL)
--   - order_items:        SELECT, INSERT         (sin UPDATE ni DELETE)
--   - order_audit_events: SELECT, INSERT         (append-only; sin UPDATE ni DELETE)
--   - order_invoice_seq:  USAGE, SELECT
--   - fdw_auth_users y fdw_product_catalog: SELECT + USER MAPPING de solo lectura
-- =============================================================================

SELECT format(
  'CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT',
  :'order_app_user',
  :'order_app_password'
)
WHERE NOT EXISTS (
  SELECT 1 FROM pg_roles WHERE rolname = :'order_app_user'
)\gexec

SELECT format(
  'ALTER ROLE %I WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT',
  :'order_app_user',
  :'order_app_password'
)\gexec

-- Limpiar permisos previos y otorgar únicamente el mínimo requerido
SELECT format('REVOKE ALL ON DATABASE %I FROM %I', current_database(), :'order_app_user')\gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'order_app_user')\gexec

SELECT format('REVOKE ALL ON SCHEMA public FROM %I', :'order_app_user')\gexec
SELECT format('GRANT USAGE ON SCHEMA public TO %I', :'order_app_user')\gexec

SELECT format('REVOKE ALL ON ALL TABLES IN SCHEMA public FROM %I', :'order_app_user')\gexec
SELECT format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM %I', :'order_app_user')\gexec

SELECT format('GRANT SELECT, INSERT, UPDATE ON TABLE public.orders TO %I', :'order_app_user')\gexec
SELECT format('GRANT SELECT, INSERT ON TABLE public.order_items TO %I', :'order_app_user')\gexec
SELECT format('GRANT SELECT, INSERT ON TABLE public.order_audit_events TO %I', :'order_app_user')\gexec
SELECT format('GRANT USAGE, SELECT ON SEQUENCE public.order_invoice_seq TO %I', :'order_app_user')\gexec

-- Acceso SELECT sobre tablas foráneas y USER MAPPING mínimo para ejecutar triggers FDW
SELECT format('GRANT USAGE ON FOREIGN SERVER auth_db_server TO %I', :'order_app_user')\gexec
SELECT format('GRANT USAGE ON FOREIGN SERVER product_db_server TO %I', :'order_app_user')\gexec
SELECT format('GRANT SELECT ON TABLE public.fdw_auth_users, public.fdw_product_catalog TO %I', :'order_app_user')\gexec

SELECT format(
  'DROP USER MAPPING IF EXISTS FOR %I SERVER auth_db_server',
  :'order_app_user'
)\gexec
SELECT format(
  'CREATE USER MAPPING FOR %I SERVER auth_db_server OPTIONS (user %L, password %L)',
  :'order_app_user',
  :'verifier_user',
  :'verifier_password'
)\gexec

SELECT format(
  'DROP USER MAPPING IF EXISTS FOR %I SERVER product_db_server',
  :'order_app_user'
)\gexec
SELECT format(
  'CREATE USER MAPPING FOR %I SERVER product_db_server OPTIONS (user %L, password %L)',
  :'order_app_user',
  :'verifier_user',
  :'verifier_password'
)\gexec
