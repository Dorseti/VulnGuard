import { AppError } from './AppError.js';

export function parsePagination(
  query,
  { defaultLimit = 20, maxLimit = 100 } = {},
) {
  const page = query.page === undefined ? 1 : Number(query.page);
  const limit = query.limit === undefined ? defaultLimit : Number(query.limit);
  if (!Number.isInteger(page) || page < 1) {
    throw new AppError(
      400,
      'INVALID_PAGINATION',
      'page must be a positive integer',
    );
  }
  if (!Number.isInteger(limit) || limit < 1 || limit > maxLimit) {
    throw new AppError(
      400,
      'INVALID_PAGINATION',
      `limit must be an integer from 1 to ${maxLimit}`,
    );
  }
  return { page, limit, skip: (page - 1) * limit, take: limit };
}

export function paginationMeta(page, limit, total) {
  return { page, limit, total, totalPages: Math.ceil(total / limit) };
}

export function parseSort(query, allowedFields, defaultField = 'createdAt') {
  const sortBy = query.sortBy ?? defaultField;
  const order = query.order ?? 'desc';
  if (!allowedFields.includes(sortBy)) {
    throw new AppError(
      400,
      'INVALID_SORT',
      `sortBy must be one of: ${allowedFields.join(', ')}`,
    );
  }
  if (!['asc', 'desc'].includes(order)) {
    throw new AppError(400, 'INVALID_SORT', 'order must be asc or desc');
  }
  return { [sortBy]: order };
}
