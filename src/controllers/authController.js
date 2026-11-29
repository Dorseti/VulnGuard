import { asyncHandler } from '../utils/asyncHandler.js';
import * as authService from '../services/authService.js';

export const register = asyncHandler(async (req, res) => {
  res
    .status(201)
    .json({ data: await authService.register(req.validated.body) });
});

export const login = asyncHandler(async (req, res) => {
  res.status(200).json({ data: await authService.login(req.validated.body) });
});

export const me = asyncHandler(async (req, res) => {
  res.status(200).json({ data: await authService.getCurrentUser(req.user.id) });
});
