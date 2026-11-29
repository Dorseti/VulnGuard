import { asyncHandler } from '../utils/asyncHandler.js';
import * as userService from '../services/userService.js';

export const list = asyncHandler(async (req, res) => {
  res.status(200).json(await userService.listUsers(req.query));
});
export const get = asyncHandler(async (req, res) => {
  res
    .status(200)
    .json({ data: await userService.getUser(req.validated.params.id) });
});
export const patch = asyncHandler(async (req, res) => {
  res.status(200).json({
    data: await userService.updateUser(
      req.validated.params.id,
      req.validated.body,
      req.user.id,
    ),
  });
});
export const remove = asyncHandler(async (req, res) => {
  await userService.deleteUser(req.validated.params.id, req.user.id);
  res.status(204).end();
});
