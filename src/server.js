import app from './app.js';
import { env } from './config/env.js';
import { prisma } from './config/prisma.js';

const server = app.listen(env.PORT, () => {
  console.log(`VulnGuard API listening on port ${env.PORT}`);
});

let shuttingDown = false;
async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`${signal} received; shutting down gracefully`);
  const timeout = setTimeout(() => {
    console.error('Graceful shutdown timed out');
    process.exit(1);
  }, 10000);
  timeout.unref();
  server.close(async (error) => {
    try {
      await prisma.$disconnect();
      if (error) {
        console.error(error);
        process.exitCode = 1;
      }
    } finally {
      clearTimeout(timeout);
    }
  });
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
server.on('error', (error) => {
  console.error('Unable to start VulnGuard API', error);
  process.exitCode = 1;
});
