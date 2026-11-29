import { Router } from 'express';
import * as controller from '../controllers/remediationController.js';
import { authenticate } from '../middlewares/authenticate.js';
import { authorize } from '../middlewares/authorize.js';
import { validate } from '../middlewares/validate.js';
import {
  idParams,
  remediationCreateBody,
  remediationListQuery,
  remediationPatchBody,
} from '../validators/schemas.js';

const router = Router();
router.use(authenticate);
router.get('/my', validate({ query: remediationListQuery }), controller.mine);
router.get('/', validate({ query: remediationListQuery }), controller.list);
router.get('/:id', validate({ params: idParams }), controller.get);
router.post(
  '/',
  authorize('ADMIN', 'ANALYST'),
  validate({ body: remediationCreateBody }),
  controller.create,
);
router.patch(
  '/:id',
  authorize('ADMIN', 'ANALYST'),
  validate({ params: idParams, body: remediationPatchBody }),
  controller.patch,
);
router.delete(
  '/:id',
  authorize('ADMIN'),
  validate({ params: idParams }),
  controller.remove,
);

export default router;
