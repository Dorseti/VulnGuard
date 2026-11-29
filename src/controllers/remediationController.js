import { asyncHandler } from '../utils/asyncHandler.js';
import * as remediationService from '../services/remediationService.js';

export const list = asyncHandler(async (req, res) =>
  res.status(200).json(await remediationService.listTasks(req.validated.query)),
);
export const mine = asyncHandler(async (req, res) =>
  res
    .status(200)
    .json(
      await remediationService.listMyTasks(req.validated.query, req.user.id),
    ),
);
export const get = asyncHandler(async (req, res) =>
  res
    .status(200)
    .json({ data: await remediationService.getTask(req.validated.params.id) }),
);
export const create = asyncHandler(async (req, res) =>
  res
    .status(201)
    .json({ data: await remediationService.createTask(req.validated.body) }),
);
export const patch = asyncHandler(async (req, res) =>
  res.status(200).json({
    data: await remediationService.updateTask(
      req.validated.params.id,
      req.validated.body,
    ),
  }),
);
export const remove = asyncHandler(async (req, res) => {
  await remediationService.deleteTask(req.validated.params.id);
  res.status(204).end();
});
