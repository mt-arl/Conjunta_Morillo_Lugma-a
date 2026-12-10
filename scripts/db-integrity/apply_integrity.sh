#!/bin/sh
set -eu

echo "[init-db-integrity] 1/4 Configurando rol de solo lectura en auth-db..."
PGPASSWORD="$AUTH_DB_PASSWORD" psql \
  -h auth-db -p 5432 -U "$AUTH_DB_USER" -d "$AUTH_DB_NAME" \
  -v ON_ERROR_STOP=1 \
  -v verifier_user="$DB_VERIFIER_USER" \
  -v verifier_password="$DB_VERIFIER_PASSWORD" \
  -f /scripts/01_auth_ro_verifier.sql

echo "[init-db-integrity] 2/4 Configurando rol de solo lectura en product-db..."
PGPASSWORD="$PRODUCT_DB_PASSWORD" psql \
  -h product-db -p 5432 -U "$PRODUCT_DB_USER" -d "$PRODUCT_DB_NAME" \
  -v ON_ERROR_STOP=1 \
  -v verifier_user="$DB_VERIFIER_USER" \
  -v verifier_password="$DB_VERIFIER_PASSWORD" \
  -f /scripts/02_product_ro_verifier.sql

echo "[init-db-integrity] 3/4 Configurando postgres_fdw y triggers inter-BD en order-db..."
PGPASSWORD="$ORDER_DB_PASSWORD" psql \
  -h order-db -p 5432 -U "$ORDER_DB_USER" -d "$ORDER_DB_NAME" \
  -v ON_ERROR_STOP=1 \
  -v auth_host="auth-db" \
  -v auth_db_name="$AUTH_DB_NAME" \
  -v product_host="product-db" \
  -v product_db_name="$PRODUCT_DB_NAME" \
  -v verifier_user="$DB_VERIFIER_USER" \
  -v verifier_password="$DB_VERIFIER_PASSWORD" \
  -f /scripts/03_order_fdw_triggers.sql

echo "[init-db-integrity] 4/4 Configurando cuenta de mínimo privilegio (order_app_user) en order-db..."
PGPASSWORD="$ORDER_DB_PASSWORD" psql \
  -h order-db -p 5432 -U "$ORDER_DB_USER" -d "$ORDER_DB_NAME" \
  -v ON_ERROR_STOP=1 \
  -v order_app_user="$ORDER_DB_APP_USER" \
  -v order_app_password="$ORDER_DB_APP_PASSWORD" \
  -v verifier_user="$DB_VERIFIER_USER" \
  -v verifier_password="$DB_VERIFIER_PASSWORD" \
  -f /scripts/04_order_app_least_privilege.sql

echo "[init-db-integrity] Integridad inter-BD y cuenta de mínimo privilegio aplicadas exitosamente."
