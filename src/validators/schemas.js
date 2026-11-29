import { z } from 'zod';

const id = z.coerce.number().int().positive();
const optionalText = (max) => z.string().trim().max(max).nullable().optional();
const nonEmptyPatch = (schema) =>
  schema.partial().refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const idParams = z.object({ id });
export const cveLookupParams = z.object({ id: z.string().min(1).max(32) });
export const paginationQuery = z.object({
  page: z.coerce.number().int().positive().optional(),
  limit: z.coerce.number().int().min(1).max(100).optional(),
  sortBy: z.string().optional(),
  order: z.enum(['asc', 'desc']).optional(),
});

export const registerBody = z
  .object({
    email: z.email().max(255),
    password: z.string().min(10).max(128),
    fullName: z.string().trim().min(2).max(160),
  })
  .strict();
export const loginBody = z
  .object({ email: z.email().max(255), password: z.string().min(1).max(128) })
  .strict();

export const userPatchBody = nonEmptyPatch(
  z
    .object({
      fullName: z.string().trim().min(2).max(160).optional(),
      role: z.enum(['ADMIN', 'ANALYST', 'VIEWER']).optional(),
      isActive: z.boolean().optional(),
    })
    .strict(),
);

const assetFields = z
  .object({
    name: z.string().trim().min(1).max(160),
    type: z.enum([
      'SERVER',
      'APPLICATION',
      'DATABASE',
      'NETWORK_DEVICE',
      'WORKSTATION',
    ]),
    ipAddress: z.union([z.ipv4(), z.ipv6()]).nullable().optional(),
    hostname: optionalText(255),
    os: optionalText(160),
    environment: z.enum(['PRODUCTION', 'STAGING', 'DEV']),
    criticality: z.number().int().min(1).max(5),
    ownerId: id.nullable().optional(),
  })
  .strict();
export const assetCreateBody = assetFields.extend({
  environment: z.enum(['PRODUCTION', 'STAGING', 'DEV']).default('PRODUCTION'),
  criticality: z.number().int().min(1).max(5).default(3),
});
export const assetPatchBody = nonEmptyPatch(assetFields);
export const assetListQuery = paginationQuery.extend({
  type: z
    .enum([
      'SERVER',
      'APPLICATION',
      'DATABASE',
      'NETWORK_DEVICE',
      'WORKSTATION',
    ])
    .optional(),
  environment: z.enum(['PRODUCTION', 'STAGING', 'DEV']).optional(),
  criticality: z.coerce.number().int().min(1).max(5).optional(),
  search: z.string().trim().max(160).optional(),
});

const cveFields = z
  .object({
    cveId: z.string().regex(/^CVE-\d{4}-\d{4,}$/i),
    title: z.string().trim().min(1).max(255),
    description: z.string().trim().min(1),
    cvssScore: z.number().min(0).max(10),
    exploitAvailable: z.boolean(),
    publishedAt: z.iso.datetime().transform((value) => new Date(value)),
    referenceUrl: z.url().max(500).nullable().optional(),
  })
  .strict();
export const cveCreateBody = cveFields.extend({
  exploitAvailable: z.boolean().default(false),
});
export const cvePatchBody = nonEmptyPatch(cveFields);
export const cveListQuery = paginationQuery.extend({
  severity: z.enum(['NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).optional(),
  exploitAvailable: z
    .enum(['true', 'false'])
    .transform((value) => value === 'true')
    .optional(),
  minCvss: z.coerce.number().min(0).max(10).optional(),
  search: z.string().trim().max(255).optional(),
});

export const scanCreateBody = z
  .object({
    name: z.string().trim().min(1).max(160),
    type: z.enum(['NETWORK', 'WEB', 'AUTHENTICATED']),
  })
  .strict();
export const scanPatchBody = nonEmptyPatch(scanCreateBody);
export const scanListQuery = paginationQuery.extend({
  status: z.enum(['PENDING', 'RUNNING', 'COMPLETED', 'FAILED']).optional(),
  type: z.enum(['NETWORK', 'WEB', 'AUTHENTICATED']).optional(),
});
export const scanResultsBody = z
  .array(
    z
      .object({
        assetId: id,
        cveId: z.union([id, z.string().regex(/^CVE-\d{4}-\d{4,}$/i)]),
        detectedAt: z.iso
          .datetime()
          .transform((value) => new Date(value))
          .optional(),
      })
      .strict(),
  )
  .min(1)
  .max(1000);
export const scanCompleteBody = z
  .object({ outcome: z.enum(['COMPLETED', 'FAILED']).default('COMPLETED') })
  .strict();

export const vulnerabilityCreateBody = z
  .object({
    assetId: id,
    cveId: z.union([id, z.string().regex(/^CVE-\d{4}-\d{4,}$/i)]),
    scanId: id.nullable().optional(),
    status: z
      .enum(['OPEN', 'IN_PROGRESS', 'ACCEPTED_RISK', 'FALSE_POSITIVE'])
      .default('OPEN'),
    detectedAt: z.iso
      .datetime()
      .transform((value) => new Date(value))
      .optional(),
  })
  .strict();
export const vulnerabilityPatchBody = nonEmptyPatch(
  z
    .object({
      status: z
        .enum([
          'OPEN',
          'IN_PROGRESS',
          'FIXED',
          'ACCEPTED_RISK',
          'FALSE_POSITIVE',
        ])
        .optional(),
      scanId: id.nullable().optional(),
    })
    .strict(),
);
export const vulnerabilityListQuery = paginationQuery.extend({
  status: z
    .enum(['OPEN', 'IN_PROGRESS', 'FIXED', 'ACCEPTED_RISK', 'FALSE_POSITIVE'])
    .optional(),
  riskLevel: z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).optional(),
  assetId: id.optional(),
  cveId: id.optional(),
  scanId: id.optional(),
});
export const recalculateRiskBody = z
  .object({ assetId: id.optional(), cveId: id.optional() })
  .strict();

export const remediationCreateBody = z
  .object({
    vulnerabilityId: id,
    assigneeId: id,
    status: z.enum(['TODO', 'IN_PROGRESS']).default('TODO'),
    priority: z.enum(['LOW', 'MEDIUM', 'HIGH', 'URGENT']).default('MEDIUM'),
    dueDate: z.iso
      .datetime()
      .transform((value) => new Date(value))
      .nullable()
      .optional(),
    comment: z.string().trim().max(10000).nullable().optional(),
  })
  .strict();
export const remediationPatchBody = nonEmptyPatch(
  z
    .object({
      assigneeId: id.optional(),
      status: z.enum(['TODO', 'IN_PROGRESS', 'DONE', 'CANCELLED']).optional(),
      priority: z.enum(['LOW', 'MEDIUM', 'HIGH', 'URGENT']).optional(),
      dueDate: z.iso
        .datetime()
        .transform((value) => new Date(value))
        .nullable()
        .optional(),
      comment: z.string().trim().max(10000).nullable().optional(),
    })
    .strict(),
);
export const remediationListQuery = paginationQuery.extend({
  status: z.enum(['TODO', 'IN_PROGRESS', 'DONE', 'CANCELLED']).optional(),
  priority: z.enum(['LOW', 'MEDIUM', 'HIGH', 'URGENT']).optional(),
  assigneeId: id.optional(),
  overdue: z
    .enum(['true', 'false'])
    .transform((value) => value === 'true')
    .optional(),
});

export const reportCreateBody = z
  .object({
    title: z.string().trim().min(1).max(200),
    type: z.enum(['SUMMARY', 'BY_ASSET', 'BY_SEVERITY', 'REMEDIATION']),
    parameters: z.record(z.string(), z.unknown()).default({}),
  })
  .strict();
export const reportListQuery = paginationQuery.extend({
  type: z
    .enum(['SUMMARY', 'BY_ASSET', 'BY_SEVERITY', 'REMEDIATION'])
    .optional(),
});
export const dashboardLimitQuery = z.object({
  limit: z.coerce.number().int().min(1).max(50).default(10),
});
