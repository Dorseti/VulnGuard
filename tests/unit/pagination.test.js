import { describe, expect, test } from '@jest/globals';
import {
  parsePagination,
  paginationMeta,
  parseSort,
} from '../../src/utils/pagination.js';

describe('pagination helpers', () => {
  test('builds page offsets and metadata', () => {
    expect(parsePagination({ page: '3', limit: '10' })).toEqual({
      page: 3,
      limit: 10,
      skip: 20,
      take: 10,
    });
    expect(paginationMeta(3, 10, 21)).toEqual({
      page: 3,
      limit: 10,
      total: 21,
      totalPages: 3,
    });
  });

  test('rejects invalid page sizes and unsafe sort fields', () => {
    expect(() => parsePagination({ page: '0' })).toThrow();
    expect(() => parsePagination({ limit: '101' })).toThrow();
    expect(() =>
      parseSort({ sortBy: 'passwordHash' }, ['id', 'createdAt']),
    ).toThrow();
    expect(parseSort({ sortBy: 'name', order: 'asc' }, ['id', 'name'])).toEqual(
      { name: 'asc' },
    );
  });
});
