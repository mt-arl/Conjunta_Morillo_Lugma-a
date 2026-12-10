import {
  ConflictException,
  ForbiddenException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';

import { InjectRepository } from '@nestjs/typeorm';

import { QueryFailedError, Repository } from 'typeorm';

import { RolesService } from '../roles/roles.service.js';

import { UsersService } from '../users/users.service.js';

import { CreateUserRoleDto } from './dto/create-user-role.dto.js';

import { UserRole } from './entities/user-role.entity.js';

@Injectable()
export class UserRolesService {
  constructor(
    @InjectRepository(UserRole)
    private readonly userRolesRepository: Repository<UserRole>,

    private readonly usersService: UsersService,

    private readonly rolesService: RolesService,
  ) {}

  async create(dto: CreateUserRoleDto, actorUserId?: string) {
    // CWE-266: impedir auto-asignación de roles (evita que un ADMIN se auto-asigne otros roles)
    if (actorUserId && actorUserId === dto.userId) {
      throw new ForbiddenException(
        'No está permitido auto-asignarse roles por política de seguridad',
      );
    }

    const [userExists, targetRole] = await Promise.all([
      this.usersService.exists(dto.userId),

      this.rolesService.findOne(dto.roleId).catch(() => null),
    ]);

    if (!userExists) {
      throw new NotFoundException('Usuario no encontrado');
    }

    if (!targetRole) {
      throw new NotFoundException('Rol no encontrado');
    }

    /*
     * Relación N:M real: se permite asignar múltiples roles a un usuario
     * (p. ej. CLIENTE + OPERADOR). El control contra escalada de privilegios
     * y conflictos de interés (CWE-269) se aplica mediante reglas de negocio
     * transaccionales (SoD en ejecución) y restricciones CHECK/triggers en BD:
     *  - Un ADMIN nunca puede crear pedidos (incluso si acumula CLIENTE).
     *  - Un CLIENTE+OPERADOR nunca puede aprobar/rechazar sus propios pedidos
     *    ni comprar productos cuyo precio modificó.
     */
    const relation = this.userRolesRepository.create(dto);

    try {
      await this.userRolesRepository.insert(relation);
      return this.userRolesRepository.findOneByOrFail({
        userId: dto.userId,
        roleId: dto.roleId,
      });
    } catch (error) {
      if (
        error instanceof QueryFailedError &&
        (
          error.driverError as {
            code?: string;
          }
        )?.code === '23505'
      ) {
        throw new ConflictException('El usuario ya posee este rol');
      }

      throw error;
    }
  }

  async findByUser(userId: string) {
    const exists = await this.usersService.exists(userId);

    if (!exists) {
      throw new NotFoundException('Usuario no encontrado');
    }

    return this.userRolesRepository.find({
      where: {
        userId,
      },

      relations: {
        role: true,
      },

      order: {
        fechaAsignacion: 'DESC',
      },
    });
  }

  async remove(id: string): Promise<void> {
    const result = await this.userRolesRepository.delete({ id });

    if (!result.affected) {
      throw new NotFoundException('La asignación usuario-rol no existe');
    }
  }
}
