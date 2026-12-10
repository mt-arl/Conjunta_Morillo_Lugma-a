import { plainToInstance } from 'class-transformer';
import { validate } from 'class-validator';
import { CreateRoleDto } from '../src/roles/dto/create-role.dto.js';
import { UpdateRoleDto } from '../src/roles/dto/update-role.dto.js';
import { CreateUserDto } from '../src/users/dto/create-user.dto.js';
import { envSchema } from '../src/config/env.schema.js';
import { isAllowedEmailDomain } from '../src/common/validators/email-domain.validator.js';
import { evaluateSecureShopPolicy } from '../src/internal-authorization/internal-authorization.module.js';

describe('Validación y políticas SecureShop (3 roles + N:M + SoD)', () => {
  it.each(['admin', 'Admin', ' ADMIN '])('normaliza %s', async (rol) => {
    const dto = plainToInstance(CreateRoleDto, {
      rol,
      description: 'Rol de prueba',
    });
    expect(dto.rol).toBe('ADMIN');
    expect(await validate(dto)).toHaveLength(0);
  });

  it('rechaza PATCH null', async () => {
    expect(
      (await validate(plainToInstance(UpdateRoleDto, { rol: null }))).length,
    ).toBeGreaterThan(0);
  });

  it('permite PATCH parcial', async () => {
    expect(
      await validate(plainToInstance(UpdateRoleDto, { estado: false })),
    ).toHaveLength(0);
  });

  it('valida correos reales y bloquea dominios desechables/falsos', async () => {
    expect(isAllowedEmailDomain('usuario@secureshop.ec')).toBe(true);
    expect(isAllowedEmailDomain('cliente@gmail.com')).toBe(true);
    expect(isAllowedEmailDomain('falso@mailinator.com')).toBe(false);
    expect(isAllowedEmailDomain('falso@example.com')).toBe(false);
    expect(isAllowedEmailDomain('falso@yopmail.com')).toBe(false);

    const invalidUser = plainToInstance(CreateUserDto, {
      cedula: '1712345678',
      nombres: 'Usuario',
      apellidos: 'Falso',
      fechaNacimiento: '1995-05-10',
      username: 'userfake',
      email: 'user@mailinator.com',
      telefono: '0991234567',
      password: 'PasswordSeguro2026!',
    });
    expect((await validate(invalidUser)).length).toBeGreaterThan(0);
  });

  it('rechaza credenciales de servicio cortas', () => {
    expect(
      envSchema.safeParse({
        DB_HOST: '127.0.0.1',
        DB_USERNAME: 'test',
        DB_PASSWORD: '0123456789abcdef',
        DB_DATABASE: 'test',
        PRODUCT_SERVICE_TOKEN: 'corta',
        ORDER_SERVICE_TOKEN: 'corta',
      }).success,
    ).toBe(false);
  });

  it('aplica estrictamente los 3 roles y reglas anti-escalada en ejecución', () => {
    const adminId = '11111111-1111-4111-8111-111111111111';
    const multiId = '22222222-2222-4222-8222-222222222222';
    const clientId = '33333333-3333-4333-8333-333333333333';
    const orderId = '44444444-4444-4444-8444-444444444444';

    // ADMIN NUNCA puede crear pedidos (incluso si acumulara CLIENTE)
    expect(
      evaluateSecureShopPolicy({
        roles: ['ADMIN'],
        userId: adminId,
        action: 'orders.create',
      }),
    ).toEqual({ allowed: false, reason: 'admin_cannot_create_orders' });

    expect(
      evaluateSecureShopPolicy({
        roles: ['ADMIN', 'CLIENTE'],
        userId: adminId,
        action: 'orders.create',
      }),
    ).toEqual({ allowed: false, reason: 'admin_cannot_create_orders' });

    // OPERADOR tiene CRUD completo de productos (incluido delete) y categorías
    for (const action of [
      'products.read',
      'products.create',
      'products.update',
      'products.delete',
      'categories.write',
      'categories.delete',
      'product_categories.write',
      'product_categories.delete',
    ] as const) {
      expect(
        evaluateSecureShopPolicy({
          roles: ['OPERADOR'],
          userId: multiId,
          action,
        }).allowed,
      ).toBe(true);
    }

    // Usuario multi-rol (CLIENTE + OPERADOR): puede crear pedidos propios y aprobar ajenos,
    // pero SoD bloquea aprobar/rechazar su propia orden
    expect(
      evaluateSecureShopPolicy({
        roles: ['CLIENTE', 'OPERADOR'],
        userId: multiId,
        action: 'orders.create',
      }).allowed,
    ).toBe(true);

    expect(
      evaluateSecureShopPolicy({
        roles: ['CLIENTE', 'OPERADOR'],
        userId: multiId,
        action: 'orders.approve',
        resourceId: orderId,
        resourceOwnerId: clientId,
      }),
    ).toEqual({ allowed: true, reason: 'active_role_grants_permission' });

    expect(
      evaluateSecureShopPolicy({
        roles: ['CLIENTE', 'OPERADOR'],
        userId: multiId,
        action: 'orders.approve',
        resourceId: orderId,
        resourceOwnerId: multiId,
      }),
    ).toEqual({ allowed: false, reason: 'sod_self_approval_forbidden' });

    // ADMIN ni CLIENTE puro pueden aprobar/rechazar órdenes
    expect(
      evaluateSecureShopPolicy({
        roles: ['ADMIN'],
        userId: adminId,
        action: 'orders.approve',
        resourceId: orderId,
        resourceOwnerId: clientId,
      }).allowed,
    ).toBe(false);
    expect(
      evaluateSecureShopPolicy({
        roles: ['CLIENTE'],
        userId: clientId,
        action: 'orders.reject',
        resourceId: orderId,
        resourceOwnerId: multiId,
      }).allowed,
    ).toBe(false);
  });
});
