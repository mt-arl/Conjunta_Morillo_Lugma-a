import { IsIn, IsString, IsUUID, MaxLength, ValidateIf } from 'class-validator';

export const PRODUCT_ACTIONS = [
  'products.read',
  'products.create',
  'products.update',
  'products.delete',
  'categories.read',
  'categories.write',
  'categories.delete',
  'product_categories.read',
  'product_categories.write',
  'product_categories.delete',
] as const;

export const ORDER_ACTIONS = [
  'orders.create',
  'orders.read',
  'orders.approve',
  'orders.reject',
] as const;

export const ALL_SECURESHOP_ACTIONS = [
  ...PRODUCT_ACTIONS,
  ...ORDER_ACTIONS,
] as const;

export type SecureShopAction = (typeof ALL_SECURESHOP_ACTIONS)[number];

export class CheckAuthorizationDto {
  @IsString()
  @MaxLength(8192)
  subject_token!: string;

  @IsIn(ALL_SECURESHOP_ACTIONS)
  action!: SecureShopAction;

  @ValidateIf((_o, value) => value !== undefined && value !== null)
  @IsUUID('4')
  resource_id?: string | null;

  @ValidateIf((_o, value) => value !== undefined && value !== null)
  @IsUUID('4')
  resource_owner_id?: string | null;
}
