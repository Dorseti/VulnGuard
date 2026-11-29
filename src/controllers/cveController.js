import { asyncHandler } from '../utils/asyncHandler.js';
import * as cveService from '../services/cveService.js';

export const list = asyncHandler(async (req, res) =>
  res.status(200).json(await cveService.listCves(req.validated.query)),
);
export const get = asyncHandler(async (req, res) =>
  res
    .status(200)
    .json({ data: await cveService.getCve(req.validated.params.id) }),
);
export const create = asyncHandler(async (req, res) =>
  res
    .status(201)
    .json({ data: await cveService.createCve(req.validated.body) }),
);
export const patch = asyncHandler(async (req, res) =>
  res.status(200).json({
    data: await cveService.updateCve(
      req.validated.params.id,
      req.validated.body,
    ),
  }),
);
export const remove = asyncHandler(async (req, res) => {
  await cveService.deleteCve(req.validated.params.id);
  res.status(204).end();
});
export const affectedAssets = asyncHandler(async (req, res) =>
  res
    .status(200)
    .json(
      await cveService.listAffectedAssets(
        req.validated.params.id,
        req.validated.query,
      ),
    ),
);
