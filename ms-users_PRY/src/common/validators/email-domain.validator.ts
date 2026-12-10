import { registerDecorator, ValidationOptions } from 'class-validator';

/**
 * CWE-20 / CWE-287: bloquea dominios desechables o ficticios conocidos
 * para exigir correos válidos en el registro y actualización de usuarios.
 */
export const BLOCKED_EMAIL_DOMAINS = new Set<string>([
  'example.com',
  'example.org',
  'example.net',
  'test.com',
  'test.local',
  'localhost',
  'invalid',
  'fake.com',
  'mailinator.com',
  'yopmail.com',
  'tempmail.com',
  'temp-mail.org',
  'guerrillamail.com',
  '10minutemail.com',
  'throwaway.email',
  'sharklasers.com',
  'trashmail.com',
  'dispostable.com',
]);

export function isAllowedEmailDomain(email: unknown): boolean {
  if (typeof email !== 'string') return false;
  const trimmed = email.trim().toLowerCase();
  const atIndex = trimmed.lastIndexOf('@');
  if (atIndex <= 0 || atIndex === trimmed.length - 1) return false;
  const domain = trimmed.slice(atIndex + 1);
  if (!domain.includes('.') || domain.startsWith('.') || domain.endsWith('.')) {
    return false;
  }
  const tld = domain.slice(domain.lastIndexOf('.') + 1);
  if (tld.length < 2 || tld === 'local' || tld === 'invalid' || tld === 'test') {
    return false;
  }
  return !BLOCKED_EMAIL_DOMAINS.has(domain);
}

export function IsValidBusinessEmail(validationOptions?: ValidationOptions) {
  return function (object: object, propertyName: string) {
    registerDecorator({
      name: 'isValidBusinessEmail',
      target: object.constructor,
      propertyName,
      options: {
        message:
          'El correo electrónico debe pertenecer a un dominio válido y no desechable',
        ...validationOptions,
      },
      validator: {
        validate(value: unknown) {
          return isAllowedEmailDomain(value);
        },
      },
    });
  };
}
