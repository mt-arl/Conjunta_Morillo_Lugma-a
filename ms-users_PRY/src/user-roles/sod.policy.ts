/**
 * Política de Segregación de Funciones (SoD - CWE-269) para SecureShop.
 *
 * Evita conflictos de interés donde un mismo usuario pueda:
 *  - Comprar como CLIENTE y aprobar/rechazar sus propias órdenes como RECAUDADOR.
 *  - Alterar precios/stock como OPERADOR y comprar como CLIENTE.
 *  - Gestionar catálogo/precios como OPERADOR y aprobar pagos/órdenes como RECAUDADOR.
 */
export const INCOMPATIBLE_ROLE_PAIRS: ReadonlyArray<readonly [string, string]> =
  [
    ['CLIENTE', 'RECAUDADOR'],
    ['CLIENTE', 'OPERADOR'],
    ['OPERADOR', 'RECAUDADOR'],
  ];

export function findSodConflict(
  existingRoles: readonly string[],
  candidateRole: string,
): string | null {
  const candidate = candidateRole.trim().toUpperCase();
  const activeSet = new Set(existingRoles.map((r) => r.trim().toUpperCase()));

  for (const [roleA, roleB] of INCOMPATIBLE_ROLE_PAIRS) {
    if (candidate === roleA && activeSet.has(roleB)) {
      return roleB;
    }
    if (candidate === roleB && activeSet.has(roleA)) {
      return roleA;
    }
  }

  return null;
}
