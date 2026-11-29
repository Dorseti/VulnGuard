import { AppError } from '../utils/AppError.js';

export function authorize(...roles) {
  return (req, _res, next) => {
    if (!req.user)
      return next(
        new AppError(401, 'UNAUTHENTICATED', 'Authentication is required'),
      );
    if (!roles.includes(req.user.role)) {
      return next(
        new AppError(
          403,
          'FORBIDDEN',
          'Your role cannot perform this operation',
        ),
      );
    }
    return next();
  };
}
