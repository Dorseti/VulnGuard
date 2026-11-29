import { prisma } from '../config/prisma.js';
import { AppError } from '../utils/AppError.js';
import { pagedList, publicUser } from './common.js';

export async function listUsers(query) {
  const result = await pagedList({
    model: prisma.user,
    query,
    sortFields: ['id', 'email', 'fullName', 'role', 'createdAt'],
    select: {
      id: true,
      email: true,
      fullName: true,
      role: true,
      isActive: true,
      createdAt: true,
      updatedAt: true,
    },
  });
  return result;
}

export async function getUser(id) {
  const user = await prisma.user.findUnique({ where: { id } });
  if (!user) throw new AppError(404, 'USER_NOT_FOUND', 'User was not found');
  return publicUser(user);
}

export async function updateUser(id, input, actorId) {
  if (id === actorId && input.isActive === false) {
    throw new AppError(
      409,
      'SELF_DEACTIVATION',
      'An administrator cannot deactivate their own account',
    );
  }
  const user = await prisma.user.update({ where: { id }, data: input });
  return publicUser(user);
}

export async function deleteUser(id, actorId) {
  if (id === actorId)
    throw new AppError(
      409,
      'SELF_DELETION',
      'An administrator cannot delete their own account',
    );
  await prisma.user.delete({ where: { id } });
}
