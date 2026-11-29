import {
  parsePagination,
  parseSort,
  paginationMeta,
} from '../utils/pagination.js';

export function publicUser(user) {
  if (!user) return user;
  const safe = { ...user };
  delete safe.passwordHash;
  return safe;
}

export async function pagedList({
  model,
  query,
  where = {},
  include,
  select,
  sortFields,
  defaultSort = 'createdAt',
}) {
  const { page, limit, skip, take } = parsePagination(query);
  const orderBy = parseSort(query, sortFields, defaultSort);
  const [data, total] = await Promise.all([
    model.findMany({
      where,
      skip,
      take,
      orderBy,
      ...(include ? { include } : {}),
      ...(select ? { select } : {}),
    }),
    model.count({ where }),
  ]);
  return { data, meta: paginationMeta(page, limit, total) };
}

export function parseId(value) {
  const id = Number(value);
  return Number.isSafeInteger(id) && id > 0 ? id : null;
}
