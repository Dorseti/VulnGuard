import { asyncHandler } from '../utils/asyncHandler.js';
import * as assetService from '../services/assetService.js';

export const list = asyncHandler(async (req, res) =>
  res.status(200).json(await assetService.listAssets(req.query)),
);
export const get = asyncHandler(async (req, res) =>
  res
    .status(200)
    .json({ data: await assetService.getAsset(req.validated.params.id) }),
);
export const create = asyncHandler(async (req, res) =>
  res
    .status(201)
    .json({ data: await assetService.createAsset(req.validated.body) }),
);
export const patch = asyncHandler(async (req, res) =>
  res.status(200).json({
    data: await assetService.updateAsset(
      req.validated.params.id,
      req.validated.body,
    ),
  }),
);
export const remove = asyncHandler(async (req, res) => {
  await assetService.deleteAsset(req.validated.params.id);
  res.status(204).end();
});
export const vulnerabilities = asyncHandler(async (req, res) =>
  res
    .status(200)
    .json(
      await assetService.listAssetVulnerabilities(
        req.validated.params.id,
        req.query,
      ),
    ),
);
