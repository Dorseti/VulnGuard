import { Router } from 'express';
import { rateLimit } from 'express-rate-limit';
import * as controller from '../controllers/authController.js';
import { authenticate } from '../middlewares/authenticate.js';
import { validate } from '../middlewares/validate.js';
import { env } from '../config/env.js';
import { loginBody, registerBody } from '../validators/schemas.js';

const router = Router();
const loginLimiter = rateLimit({
  windowMs: env.RATE_LIMIT_WINDOW_MS,
  limit: env.LOGIN_RATE_LIMIT_MAX,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: {
    error: {
      code: 'RATE_LIMITED',
      message: 'Too many login attempts',
      details: [],
    },
  },
});

router.post('/register', validate({ body: registerBody }), controller.register);
router.post(
  '/login',
  loginLimiter,
  validate({ body: loginBody }),
  controller.login,
);
router.get('/me', authenticate, controller.me);

export default router;
