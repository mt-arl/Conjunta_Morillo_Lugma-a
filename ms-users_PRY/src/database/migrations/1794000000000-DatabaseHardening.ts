import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Defensa en profundidad a nivel de Base de Datos (user_db):
 *  - Restricciones CHECK sobre formato estricto de correo válido (bloqueando
 *    dominios falsos/desechables), username, nombres, apellidos, fecha de nacimiento
 *    y token_version.
 *  - Trigger de inmutabilidad sobre auth_audit_events (prohíbe UPDATE y DELETE
 *    de bitácoras incluso directo en SQL - CWE-778).
 */
export class DatabaseHardening1794000000000 implements MigrationInterface {
  async up(q: QueryRunner): Promise<void> {
    // Migrar correos de ejemplo antiguos si existieran en una BD previa de desarrollo
    await q.query(
      `UPDATE users SET email = replace(email, '@example.com', '@secureshop.ec') WHERE email LIKE '%@example.com'`,
    );

    await q.query(`
      ALTER TABLE users
        ADD CONSTRAINT "CHK_users_email_valid"
          CHECK (
            email ~* '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$'
            AND lower(split_part(email, '@', 2)) NOT IN (
              'example.com', 'example.org', 'example.net', 'test.com',
              'test.local', 'localhost', 'invalid', 'fake.com',
              'mailinator.com', 'yopmail.com', 'tempmail.com', 'temp-mail.org',
              'guerrillamail.com', '10minutemail.com', 'throwaway.email',
              'sharklasers.com', 'trashmail.com', 'dispostable.com'
            )
          ),
        ADD CONSTRAINT "CHK_users_username_format"
          CHECK (username ~ '^[a-z0-9._-]{4,50}$'),
        ADD CONSTRAINT "CHK_users_nombres_nonempty"
          CHECK (char_length(trim(nombres)) >= 2),
        ADD CONSTRAINT "CHK_users_apellidos_nonempty"
          CHECK (char_length(trim(apellidos)) >= 2),
        ADD CONSTRAINT "CHK_users_fecha_nacimiento_valid"
          CHECK (fecha_nacimiento < CURRENT_DATE AND fecha_nacimiento >= DATE '1900-01-01'),
        ADD CONSTRAINT "CHK_users_token_version_nonneg"
          CHECK (token_version >= 0)
    `);

    await q.query(`
      CREATE OR REPLACE FUNCTION prevent_auth_audit_tampering()
      RETURNS trigger AS $$
      BEGIN
        RAISE EXCEPTION 'Los registros de auditoría auth_audit_events son inmutables (CWE-778)';
      END;
      $$ LANGUAGE plpgsql;
    `);

    await q.query(`
      DROP TRIGGER IF EXISTS trg_auth_audit_immutable ON auth_audit_events;
      CREATE TRIGGER trg_auth_audit_immutable
      BEFORE UPDATE OR DELETE ON auth_audit_events
      FOR EACH ROW EXECUTE FUNCTION prevent_auth_audit_tampering();
    `);
  }

  async down(q: QueryRunner): Promise<void> {
    await q.query(
      `DROP TRIGGER IF EXISTS trg_auth_audit_immutable ON auth_audit_events`,
    );
    await q.query(`DROP FUNCTION IF EXISTS prevent_auth_audit_tampering()`);
    await q.query(`
      ALTER TABLE users
        DROP CONSTRAINT IF EXISTS "CHK_users_token_version_nonneg",
        DROP CONSTRAINT IF EXISTS "CHK_users_fecha_nacimiento_valid",
        DROP CONSTRAINT IF EXISTS "CHK_users_apellidos_nonempty",
        DROP CONSTRAINT IF EXISTS "CHK_users_nombres_nonempty",
        DROP CONSTRAINT IF EXISTS "CHK_users_username_format",
        DROP CONSTRAINT IF EXISTS "CHK_users_email_valid"
    `);
  }
}
