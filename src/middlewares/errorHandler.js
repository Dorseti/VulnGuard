import { AppError } from '../utils/AppError.js';

export function errorHandler(error, _req, res, _next) {
  let appError = error;
  if (error?.code === 'P2002') {
    appError = new AppError(
      409,
      'UNIQUE_CONSTRAINT',
      'A record with these unique values already exists',
    );
  } else if (error?.code === 'P2003') {
    appError = new AppError(
      409,
      'FOREIGN_KEY_CONSTRAINT',
      'A related record prevents this operation',
    );
  } else if (error?.code === 'P2025') {
    appError = new AppError(
      404,
      'NOT_FOUND',
      'The requested record was not found',
    );
  }

  if (!(appError instanceof AppError)) {
    if (error?.type === 'entity.parse.failed') {
      appError = new AppError(
        400,
        'INVALID_JSON',
        'Request body contains invalid JSON',
      );
    } else {
      appError = new AppError(
        500,
        'INTERNAL_ERROR',
        'An unexpected error occurred',
      );
    }
  }

  if (appError.statusCode >= 500) console.error(error);
  res.status(appError.statusCode).json({
    error: {
      code: appError.code,
      message: appError.message,
      details: appError.details ?? [],
    },
  });
}
