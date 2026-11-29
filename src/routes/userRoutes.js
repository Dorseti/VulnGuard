import { Router } from 'express';
import * as controller from '../controllers/userController.js';
import { authenticate } from '../middlewares/authenticate.js';
import { authorize } from '../middlewares/authorize.js';
import { validate } from '../middlewares/validate.js';
import {
  idParams,
  paginationQuery,
  userPatchBody,
} from '../validators/schemas.js';

const router = Router();
router.use(authenticate, authorize('ADMIN'));
router.get('/', validate({ query: paginationQuery }), controller.list);
router.get('/:id', validate({ params: idParams }), controller.get);
router.patch(
  '/:id',
  validate({ params: idParams, body: userPatchBody }),
  controller.patch,
);
router.delete('/:id', validate({ params: idParams }), controller.remove);

export default router;
