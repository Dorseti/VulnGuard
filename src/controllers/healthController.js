import { asyncHandler } from '../utils/asyncHandler.js';
import * as healthService from '../services/healthService.js';

export const get = asyncHandler(async (_req, res) =>
  res.status(200).json({ data: await healthService.health() }),
);
