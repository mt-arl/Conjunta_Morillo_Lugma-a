-- =============================================================================
-- 02_product_ro_verifier.sql (ejecutado en product-db / product_db)
-- Principio de Mínimo Privilegio (CWE-250 / CWE-732):
-- Crea un rol de SOLO LECTURA restringido únicamente a las columnas
-- (id, estado, fecha_eliminacion) de public.products.
-- NO puede modificar inventario ni leer/alterar product_audit_events.
-- =============================================================================

SELECT format(
  'CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT',
  :'verifier_user',
  :'verifier_password'
)
WHERE NOT EXISTS (
  SELECT 1 FROM pg_roles WHERE rolname = :'verifier_user'
)\gexec

SELECT format(
  'ALTER ROLE %I WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT',
  :'verifier_user',
  :'verifier_password'
)\gexec

SELECT format('REVOKE ALL ON DATABASE %I FROM %I', current_database(), :'verifier_user')\gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'verifier_user')\gexec
SELECT format('REVOKE ALL ON SCHEMA public FROM %I', :'verifier_user')\gexec
SELECT format('GRANT USAGE ON SCHEMA public TO %I', :'verifier_user')\gexec
SELECT format('REVOKE ALL ON ALL TABLES IN SCHEMA public FROM %I', :'verifier_user')\gexec
SELECT format(
  'GRANT SELECT (id, estado, fecha_eliminacion) ON TABLE public.products TO %I',
  :'verifier_user'
)\gexec
