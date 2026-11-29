import { Router } from 'express';
import * as controller from '../controllers/reportController.js';
import { authenticate } from '../middlewares/authenticate.js';
import { authorize } from '../middlewares/authorize.js';
import { validate } from '../middlewares/validate.js';
import {
  idParams,
  reportCreateBody,
  reportListQuery,
} from '../validators/schemas.js';

const router = Router();
router.use(authenticate);
router.get('/', validate({ query: reportListQuery }), controller.list);
router.get('/:id', validate({ params: idParams }), controller.get);
router.post(
  '/',
  authorize('ADMIN', 'ANALYST'),
  validate({ body: reportCreateBody }),
  controller.create,
);
router.delete(
  '/:id',
  authorize('ADMIN'),
  validate({ params: idParams }),
  controller.remove,
);

export default router;
