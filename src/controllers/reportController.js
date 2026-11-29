import { asyncHandler } from '../utils/asyncHandler.js';
import * as reportService from '../services/reportService.js';

export const list = asyncHandler(async (req, res) =>
  res.status(200).json(await reportService.listReports(req.validated.query)),
);
export const get = asyncHandler(async (req, res) =>
  res
    .status(200)
    .json({ data: await reportService.getReport(req.validated.params.id) }),
);
export const create = asyncHandler(async (req, res) =>
  res.status(201).json({
    data: await reportService.createReport(req.validated.body, req.user.id),
  }),
);
export const remove = asyncHandler(async (req, res) => {
  await reportService.deleteReport(req.validated.params.id);
  res.status(204).end();
});
