import { asyncHandler } from '../utils/asyncHandler.js';
import * as scanService from '../services/scanService.js';

export const list = asyncHandler(async (req, res) =>
  res.status(200).json(await scanService.listScans(req.validated.query)),
);
export const get = asyncHandler(async (req, res) =>
  res
    .status(200)
    .json({ data: await scanService.getScan(req.validated.params.id) }),
);
export const create = asyncHandler(async (req, res) =>
  res.status(201).json({
    data: await scanService.createScan(req.validated.body, req.user.id),
  }),
);
export const patch = asyncHandler(async (req, res) =>
  res.status(200).json({
    data: await scanService.updateScan(
      req.validated.params.id,
      req.validated.body,
    ),
  }),
);
export const remove = asyncHandler(async (req, res) => {
  await scanService.deleteScan(req.validated.params.id);
  res.status(204).end();
});
export const start = asyncHandler(async (req, res) =>
  res
    .status(200)
    .json({ data: await scanService.startScan(req.validated.params.id) }),
);
export const complete = asyncHandler(async (req, res) =>
  res.status(200).json({
    data: await scanService.completeScan(
      req.validated.params.id,
      req.validated.body.outcome,
    ),
  }),
);
export const results = asyncHandler(async (req, res) =>
  res.status(200).json({
    data: await scanService.ingestResults(
      req.validated.params.id,
      req.validated.body,
    ),
  }),
);
