import { Router } from 'express';
import * as controller from '../controllers/scanController.js';
import { authenticate } from '../middlewares/authenticate.js';
import { authorize } from '../middlewares/authorize.js';
import { validate } from '../middlewares/validate.js';
import {
  idParams,
  scanCompleteBody,
  scanCreateBody,
  scanListQuery,
  scanPatchBody,
  scanResultsBody,
} from '../validators/schemas.js';

const router = Router();
router.use(authenticate);
router.get('/', validate({ query: scanListQuery }), controller.list);
router.get('/:id', validate({ params: idParams }), controller.get);
router.post(
  '/',
  authorize('ADMIN', 'ANALYST'),
  validate({ body: scanCreateBody }),
  controller.create,
);
router.post(
  '/:id/start',
  authorize('ADMIN', 'ANALYST'),
  validate({ params: idParams }),
  controller.start,
);
router.post(
  '/:id/complete',
  authorize('ADMIN', 'ANALYST'),
  validate({ params: idParams, body: scanCompleteBody }),
  controller.complete,
);
router.post(
  '/:id/results',
  authorize('ADMIN', 'ANALYST'),
  validate({ params: idParams, body: scanResultsBody }),
  controller.results,
);
router.patch(
  '/:id',
  authorize('ADMIN', 'ANALYST'),
  validate({ params: idParams, body: scanPatchBody }),
  controller.patch,
);
router.delete(
  '/:id',
  authorize('ADMIN'),
  validate({ params: idParams }),
  controller.remove,
);

export default router;
