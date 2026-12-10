import {
  BadRequestException,
  Body,
  CanActivate,
  Controller,
  ExecutionContext,
  ForbiddenException,
  HttpCode,
  Injectable,
  Module,
  Post,
  Req,
  UnauthorizedException,
  UseGuards,
  Version,
  VERSION_NEUTRAL,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { createHash, timingSafeEqual } from 'node:crypto';
import { TLSSocket } from 'node:tls';
import {
  ApiOperation,
  ApiResponse,
  ApiSecurity,
  ApiTags,
} from '@nestjs/swagger';
import { AuthModule } from '../auth/auth.module.js';
import { Public } from '../auth/decorators/public/public.decorator.js';
import type { JwtPayload } from '../auth/interfaces/jwt-payload/jwt-payload.interface.js';
import { JwtStrategy } from '../auth/strategies/jwt.strategy/jwt.strategy.js';
import type { AuditedRequest } from '../audit/audit.module.js';
import {
  ALL_SECURESHOP_ACTIONS,
  CheckAuthorizationDto,
  ORDER_ACTIONS,
  PRODUCT_ACTIONS,
  type SecureShopAction,
} from './check.dto.js';

type ServiceId = 'PRODUCT_SERVICE' | 'ORDER_SERVICE';

const SERVICE_TOKEN_ENV_MAP: ReadonlyArray<readonly [ServiceId, string]> = [
  ['PRODUCT_SERVICE', 'PRODUCT_SERVICE_TOKEN'],
  ['ORDER_SERVICE', 'ORDER_SERVICE_TOKEN'],
];

const PRODUCT_ACTION_SET = new Set<string>(PRODUCT_ACTIONS);
const ORDER_ACTION_SET = new Set<string>(ORDER_ACTIONS);

function digest(value: string): Buffer {
  return createHash('sha256').update(value).digest();
}

@Injectable()
export class ServiceAuthGuard implements CanActivate {
  constructor(private readonly config: ConfigService) {}

  canActivate(context: ExecutionContext): boolean {
    const req = context.switchToHttp().getRequest<AuditedRequest>();
    if (!(req.socket instanceof TLSSocket) || !req.socket.encrypted) {
      throw new UnauthorizedException(
        'Se requiere TLS directo para el canal interno',
      );
    }

    const header = req.header('X-Service-Token');
    if (!header || header.length > 512) {
      throw new UnauthorizedException('Servicio no autorizado');
    }

    const headerDigest = digest(header);
    let matchedService: ServiceId | null = null;

    for (const [serviceId, envKey] of SERVICE_TOKEN_ENV_MAP) {
      const expected = this.config.getOrThrow<string>(envKey);
      if (timingSafeEqual(headerDigest, digest(expected))) {
        matchedService = serviceId;
      }
    }

    if (!matchedService) {
      throw new UnauthorizedException('Servicio no autorizado');
    }

    req.serviceId = matchedService;
    return true;
  }
}

export type AuthorizationReason =
  | 'active_role_grants_permission'
  | 'active_role_does_not_grant_permission'
  | 'admin_cannot_create_orders'
  | 'sod_self_approval_forbidden';

/**
 * Matriz RBAC + Segregación de Funciones Transaccional (SoD - CWE-269) de SecureShop:
 *
 * - ADMIN: gestión de usuarios y roles en AUTH. PROHIBIDO crear pedidos y PROHIBIDO
 *   modificar catálogo o aprobar/rechazar órdenes.
 * - OPERADOR: CRUD completo de productos, categorías y relaciones; aprobar o rechazar órdenes
 *   de otros clientes. PROHIBIDO acceder al microservicio de usuarios.
 * - CLIENTE: consultar catálogo de productos/categorías, crear órdenes y consultar sus propias órdenes.
 *
 * Múltiples roles (N:M) están permitidos (ej. CLIENTE + OPERADOR), aplicando reglas en ejecución:
 *  1. Un usuario con rol ADMIN NUNCA puede crear pedidos (incluso si también tiene CLIENTE).
 *  2. Un usuario con CLIENTE + OPERADOR NUNCA puede aprobar ni rechazar su propia orden
 *     (resource_owner_id === userId -> sod_self_approval_forbidden).
 */
export function evaluateSecureShopPolicy(params: {
  roles: readonly string[];
  userId: string;
  action: SecureShopAction;
  resourceId?: string | null;
  resourceOwnerId?: string | null;
}): { allowed: boolean; reason: AuthorizationReason } {
  const roleSet = new Set(params.roles.map((r) => r.toUpperCase()));
  const isAdmin = roleSet.has('ADMIN');
  const isOperator = roleSet.has('OPERADOR');
  const isClient = roleSet.has('CLIENTE');

  switch (params.action) {
    // ----------------------------------------------------------
    // Dominio Product Service (OPERADOR = CRUD completo; CLIENTE = lectura)
    // ----------------------------------------------------------
    case 'products.read':
    case 'categories.read':
    case 'product_categories.read':
      return isOperator || isClient
        ? { allowed: true, reason: 'active_role_grants_permission' }
        : { allowed: false, reason: 'active_role_does_not_grant_permission' };

    case 'products.create':
    case 'products.update':
    case 'products.delete':
    case 'categories.write':
    case 'categories.delete':
    case 'product_categories.write':
    case 'product_categories.delete':
      return isOperator
        ? { allowed: true, reason: 'active_role_grants_permission' }
        : { allowed: false, reason: 'active_role_does_not_grant_permission' };

    // ----------------------------------------------------------
    // Dominio Order Service (CLIENTE crea; OPERADOR aprueba/rechaza; ADMIN NO crea)
    // ----------------------------------------------------------
    case 'orders.create':
      if (isAdmin) {
        return { allowed: false, reason: 'admin_cannot_create_orders' };
      }
      return isClient
        ? { allowed: true, reason: 'active_role_grants_permission' }
        : { allowed: false, reason: 'active_role_does_not_grant_permission' };

    case 'orders.read':
      if (isOperator || isAdmin) {
        return { allowed: true, reason: 'active_role_grants_permission' };
      }
      if (
        isClient &&
        (!params.resourceId || params.resourceOwnerId === params.userId)
      ) {
        return { allowed: true, reason: 'active_role_grants_permission' };
      }
      return {
        allowed: false,
        reason: 'active_role_does_not_grant_permission',
      };

    case 'orders.approve':
    case 'orders.reject':
      // Regla SoD transaccional (CWE-269): nadie puede aprobar/rechazar su propia orden
      if (params.resourceOwnerId && params.resourceOwnerId === params.userId) {
        return { allowed: false, reason: 'sod_self_approval_forbidden' };
      }
      return isOperator
        ? { allowed: true, reason: 'active_role_grants_permission' }
        : { allowed: false, reason: 'active_role_does_not_grant_permission' };
  }
}

@ApiTags('Autorización interna SecureShop')
@ApiSecurity('ServiceToken')
@Controller('internal/authorization')
export class InternalAuthorizationController {
  constructor(
    private readonly jwt: JwtService,
    private readonly strategy: JwtStrategy,
  ) {}

  @Public()
  @UseGuards(ServiceAuthGuard)
  @Version(VERSION_NEUTRAL)
  @Post('check')
  @HttpCode(200)
  @ApiOperation({
    summary:
      'Decisión RBAC/SoD vigente y verificación de existencia de cliente sobre TLS 1.3 para Product Service y Order Service',
  })
  @ApiResponse({
    status: 200,
    schema: {
      type: 'object',
      required: [
        'subject_id',
        'username',
        'email',
        'cedula',
        'full_name',
        'roles',
        'action',
        'resource_id',
        'allowed',
        'reason',
      ],
      properties: {
        subject_id: { type: 'string', format: 'uuid' },
        username: { type: 'string' },
        email: { type: 'string', format: 'email' },
        cedula: { type: 'string' },
        full_name: { type: 'string' },
        roles: { type: 'array', items: { type: 'string' } },
        action: {
          type: 'string',
          enum: [...ALL_SECURESHOP_ACTIONS],
        },
        resource_id: { type: 'string', format: 'uuid', nullable: true },
        allowed: { type: 'boolean' },
        reason: {
          type: 'string',
          enum: [
            'active_role_grants_permission',
            'active_role_does_not_grant_permission',
            'admin_cannot_create_orders',
            'sod_self_approval_forbidden',
          ],
        },
      },
    },
    description:
      'Decisión actual verificada contra PostgreSQL; incluye datos reales del usuario existente',
  })
  @ApiResponse({
    status: 401,
    description: 'Servicio, canal TLS o token de usuario inválido',
  })
  @ApiResponse({
    status: 403,
    description:
      'El servicio llamante no está autorizado para consultar esa acción',
  })
  async check(@Body() dto: CheckAuthorizationDto, @Req() req: AuditedRequest) {
    if (
      (req.serviceId === 'PRODUCT_SERVICE' &&
        !PRODUCT_ACTION_SET.has(dto.action)) ||
      (req.serviceId === 'ORDER_SERVICE' && !ORDER_ACTION_SET.has(dto.action))
    ) {
      throw new ForbiddenException(
        'El servicio solicitante no tiene alcance sobre la acción indicada',
      );
    }

    let user;
    try {
      const payload = await this.jwt.verifyAsync<JwtPayload>(dto.subject_token);
      user = await this.strategy.validate(payload);
    } catch {
      throw new UnauthorizedException(
        'Token de usuario inválido o sesión expirada',
      );
    }

    req.auditActorId = user.userId;

    if (
      (dto.action === 'orders.approve' || dto.action === 'orders.reject') &&
      (!dto.resource_id || !dto.resource_owner_id)
    ) {
      throw new BadRequestException(
        'La aprobación o rechazo de órdenes requiere resource_id y resource_owner_id verificados por Order Service',
      );
    }

    if (
      dto.action === 'orders.read' &&
      user.roles.includes('CLIENTE') &&
      !user.roles.includes('ADMIN') &&
      !user.roles.includes('OPERADOR') &&
      dto.resource_id &&
      !dto.resource_owner_id
    ) {
      throw new BadRequestException(
        'La consulta de orden específica para CLIENTE requiere resource_owner_id verificado por Order Service',
      );
    }

    const evaluation = evaluateSecureShopPolicy({
      roles: user.roles,
      userId: user.userId,
      action: dto.action,
      resourceId: dto.resource_id,
      resourceOwnerId: dto.resource_owner_id,
    });

    const fullName = `${user.nombres ?? ''} ${user.apellidos ?? ''}`.trim();

    const decision = {
      subject_id: user.userId,
      username: user.username,
      email: user.email,
      cedula: user.cedula ?? '',
      full_name: fullName || user.username,
      roles: user.roles,
      action: dto.action,
      resource_id: dto.resource_id ?? null,
      allowed: evaluation.allowed,
      reason: evaluation.reason,
    };

    req.auditDecision = {
      action: decision.action,
      resource_id: decision.resource_id,
      allowed: decision.allowed,
    };

    return decision;
  }
}

@Module({
  imports: [AuthModule],
  controllers: [InternalAuthorizationController],
  providers: [ServiceAuthGuard],
})
export class InternalAuthorizationModule {}
