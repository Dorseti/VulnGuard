import { Router } from 'express';
import * as controller from '../controllers/cveController.js';
import { authenticate } from '../middlewares/authenticate.js';
import { authorize } from '../middlewares/authorize.js';
import { validate } from '../middlewares/validate.js';
import {
  cveCreateBody,
  cveListQuery,
  cveLookupParams,
  cvePatchBody,
  paginationQuery,
} from '../validators/schemas.js';

const router = Router();
router.use(authenticate);
router.get('/', validate({ query: cveListQuery }), controller.list);
router.get(
  '/:id/affected-assets',
  validate({ params: cveLookupParams, query: paginationQuery }),
  controller.affectedAssets,
);
router.get('/:id', validate({ params: cveLookupParams }), controller.get);
router.post(
  '/',
  authorize('ADMIN', 'ANALYST'),
  validate({ body: cveCreateBody }),
  controller.create,
);
router.patch(
  '/:id',
  authorize('ADMIN', 'ANALYST'),
  validate({ params: cveLookupParams, body: cvePatchBody }),
  controller.patch,
);
router.delete(
  '/:id',
  authorize('ADMIN'),
  validate({ params: cveLookupParams }),
  controller.remove,
);

export default router;
