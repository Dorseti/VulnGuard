import { Router } from 'express';
import * as controller from '../controllers/dashboardController.js';
import { authenticate } from '../middlewares/authenticate.js';
import { validate } from '../middlewares/validate.js';
import { dashboardLimitQuery } from '../validators/schemas.js';

const router = Router();
router.use(authenticate);
router.get('/summary', controller.summary);
router.get(
  '/most-vulnerable-assets',
  validate({ query: dashboardLimitQuery }),
  controller.mostVulnerableAssets,
);
router.get('/by-asset-type', controller.byAssetType);
router.get('/by-severity', controller.bySeverity);
router.get(
  '/top-cves',
  validate({ query: dashboardLimitQuery }),
  controller.topCves,
);

export default router;
