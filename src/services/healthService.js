import { prisma } from '../config/prisma.js';

export async function health() {
  await prisma.$queryRaw`SELECT 1`;
  return {
    status: 'ok',
    database: 'connected',
    timestamp: new Date().toISOString(),
  };
}
