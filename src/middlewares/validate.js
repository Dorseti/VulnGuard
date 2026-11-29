import { AppError } from '../utils/AppError.js';

export function validate(schemas) {
  return (req, _res, next) => {
    req.validated = {};
    for (const key of ['body', 'params', 'query']) {
      if (!schemas[key]) continue;
      const result = schemas[key].safeParse(req[key]);
      if (!result.success) {
        const details = result.error.issues.map((issue) => ({
          field: [key, ...issue.path].join('.'),
          message: issue.message,
          code: issue.code,
        }));
        return next(
          new AppError(
            400,
            'VALIDATION_ERROR',
            'Request validation failed',
            details,
          ),
        );
      }
      req.validated[key] = result.data;
    }
    return next();
  };
}
