import { Router } from 'express';
import * as controller from '../controllers/assetController.js';
import { authenticate } from '../middlewares/authenticate.js';
import { authorize } from '../middlewares/authorize.js';
import { validate } from '../middlewares/validate.js';
import {
  assetCreateBody,
  assetListQuery,
  assetPatchBody,
  idParams,
  paginationQuery,
} from '../validators/schemas.js';

const router = Router();
router.use(authenticate);
router.get('/', validate({ query: assetListQuery }), controller.list);
router.get(
  '/:id/vulnerabilities',
  validate({ params: idParams, query: paginationQuery }),
  controller.vulnerabilities,
);
router.get('/:id', validate({ params: idParams }), controller.get);
router.post(
  '/',
  authorize('ADMIN', 'ANALYST'),
  validate({ body: assetCreateBody }),
  controller.create,
);
router.patch(
  '/:id',
  authorize('ADMIN', 'ANALYST'),
  validate({ params: idParams, body: assetPatchBody }),
  controller.patch,
);
router.delete(
  '/:id',
  authorize('ADMIN'),
  validate({ params: idParams }),
  controller.remove,
);

export default router;
