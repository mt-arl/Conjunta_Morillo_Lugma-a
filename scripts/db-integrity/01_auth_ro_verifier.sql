-- =============================================================================
-- 01_auth_ro_verifier.sql (ejecutado en auth-db / user_db)
-- Principio de Mínimo Privilegio (CWE-250 / CWE-732):
-- Crea un rol de SOLO LECTURA restringido únicamente a las columnas
-- (id, status, fecha_eliminacion) de public.users.
-- NO puede leer password_hash, email, cedula, telefono ni auth_audit_events.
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
  'GRANT SELECT (id, status, fecha_eliminacion) ON TABLE public.users TO %I',
  :'verifier_user'
)\gexec
