import cors from 'cors';
import express from 'express';
import rateLimit from 'express-rate-limit';
import helmet from 'helmet';
import morgan from 'morgan';
import { env } from './config/env.js';
import { AppError } from './utils/AppError.js';
import { errorHandler } from './middlewares/errorHandler.js';
import { notFound } from './middlewares/notFound.js';
import assetRoutes from './routes/assetRoutes.js';
import authRoutes from './routes/authRoutes.js';
import cveRoutes from './routes/cveRoutes.js';
import dashboardRoutes from './routes/dashboardRoutes.js';
import healthRoutes from './routes/healthRoutes.js';
import remediationRoutes from './routes/remediationRoutes.js';
import reportRoutes from './routes/reportRoutes.js';
import scanRoutes from './routes/scanRoutes.js';
import userRoutes from './routes/userRoutes.js';
import vulnerabilityRoutes from './routes/vulnerabilityRoutes.js';

const app = express();
const apiLimiter = rateLimit({
  windowMs: env.RATE_LIMIT_WINDOW_MS,
  limit: env.RATE_LIMIT_MAX,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: {
    error: { code: 'RATE_LIMITED', message: 'Too many requests', details: [] },
  },
});

app.disable('x-powered-by');
app.use(helmet());
app.use(
  cors({
    origin(origin, callback) {
      if (
        !origin ||
        env.corsOrigins.includes('*') ||
        env.corsOrigins.includes(origin)
      )
        return callback(null, true);
      return callback(
        new AppError(403, 'CORS_ORIGIN_DENIED', 'Origin is not allowed'),
      );
    },
    methods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Authorization', 'Content-Type'],
  }),
);
app.use(express.json({ limit: '1mb' }));
if (env.NODE_ENV !== 'test') app.use(morgan('combined'));
app.use('/api', apiLimiter);

app.use('/api/health', healthRoutes);
app.use('/api/auth', authRoutes);
app.use('/api/users', userRoutes);
app.use('/api/assets', assetRoutes);
app.use('/api/scans', scanRoutes);
app.use('/api/cves', cveRoutes);
app.use('/api/vulnerabilities', vulnerabilityRoutes);
app.use('/api/remediation-tasks', remediationRoutes);
app.use('/api/reports', reportRoutes);
app.use('/api/dashboard', dashboardRoutes);

app.use(notFound);
app.use(errorHandler);

export default app;
