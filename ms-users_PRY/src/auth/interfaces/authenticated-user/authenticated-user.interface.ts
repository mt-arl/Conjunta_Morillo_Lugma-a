export interface AuthenticatedUser {
  userId: string;
  username: string;
  email: string;
  cedula?: string;
  nombres?: string;
  apellidos?: string;
  roles: string[];
}
