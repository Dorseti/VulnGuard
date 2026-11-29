import { asyncHandler } from '../utils/asyncHandler.js';
import * as dashboardService from '../services/dashboardService.js';

export const summary = asyncHandler(async (_req, res) =>
  res.status(200).json({ data: await dashboardService.summary() }),
);
export const mostVulnerableAssets = asyncHandler(async (req, res) =>
  res.status(200).json({
    data: await dashboardService.mostVulnerableAssets(
      req.validated.query.limit,
    ),
  }),
);
export const byAssetType = asyncHandler(async (_req, res) =>
  res.status(200).json({ data: await dashboardService.byAssetType() }),
);
export const bySeverity = asyncHandler(async (_req, res) =>
  res.status(200).json({ data: await dashboardService.bySeverity() }),
);
export const topCves = asyncHandler(async (req, res) =>
  res
    .status(200)
    .json({ data: await dashboardService.topCves(req.validated.query.limit) }),
);
