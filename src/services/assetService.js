import { prisma } from '../config/prisma.js';
import { AppError } from '../utils/AppError.js';
import { calculateRisk } from '../utils/risk.js';
import { pagedList } from './common.js';

const assetInclude = {
  owner: { select: { id: true, email: true, fullName: true, role: true } },
  _count: { select: { vulnerabilities: true } },
};

export async function listAssets(query) {
  const where = {};
  if (query.type) where.type = query.type;
  if (query.environment) where.environment = query.environment;
  if (query.criticality !== undefined)
    where.criticality = Number(query.criticality);
  if (query.search) {
    where.OR = [
      { name: { contains: query.search, mode: 'insensitive' } },
      { hostname: { contains: query.search, mode: 'insensitive' } },
      { ipAddress: { contains: query.search, mode: 'insensitive' } },
    ];
  }
  return pagedList({
    model: prisma.asset,
    query,
    where,
    include: assetInclude,
    sortFields: [
      'id',
      'name',
      'type',
      'environment',
      'criticality',
      'createdAt',
      'updatedAt',
    ],
    defaultSort: 'createdAt',
  });
}

export async function getAsset(id) {
  const asset = await prisma.asset.findUnique({
    where: { id },
    include: {
      owner: { select: { id: true, email: true, fullName: true, role: true } },
      vulnerabilities: {
        orderBy: { detectedAt: 'desc' },
        include: {
          cve: {
            select: {
              id: true,
              cveId: true,
              title: true,
              cvssScore: true,
              severity: true,
              exploitAvailable: true,
            },
          },
        },
      },
      _count: { select: { vulnerabilities: true } },
    },
  });
  if (!asset) throw new AppError(404, 'ASSET_NOT_FOUND', 'Asset was not found');
  const severities = ['NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
  const counts = await Promise.all(
    severities.map(async (severity) => [
      severity,
      await prisma.vulnerability.count({
        where: {
          assetId: id,
          status: { notIn: ['FIXED', 'FALSE_POSITIVE'] },
          cve: { severity },
        },
      }),
    ]),
  );
  return {
    ...asset,
    vulnerabilityCountsBySeverity: Object.fromEntries(counts),
  };
}

export async function createAsset(input) {
  return prisma.asset.create({ data: input, include: assetInclude });
}

export async function updateAsset(id, input) {
  await prisma.$transaction(async (tx) => {
    const current = await tx.asset.findUnique({ where: { id } });
    if (!current)
      throw new AppError(404, 'ASSET_NOT_FOUND', 'Asset was not found');
    const updated = await tx.asset.update({ where: { id }, data: input });
    if (
      input.criticality !== undefined &&
      input.criticality !== current.criticality
    ) {
      const findings = await tx.vulnerability.findMany({
        where: { assetId: id },
        include: { cve: true },
      });
      for (const finding of findings) {
        const risk = calculateRisk({
          cvssScore: finding.cve.cvssScore,
          criticality: updated.criticality,
          exploitAvailable: finding.cve.exploitAvailable,
        });
        await tx.vulnerability.update({
          where: { id: finding.id },
          data: risk,
        });
      }
    }
  });
  return getAsset(id);
}

export async function deleteAsset(id) {
  await prisma.asset.delete({ where: { id } });
}

export async function listAssetVulnerabilities(id, query) {
  if (
    !(await prisma.asset.findUnique({ where: { id }, select: { id: true } }))
  ) {
    throw new AppError(404, 'ASSET_NOT_FOUND', 'Asset was not found');
  }
  return pagedList({
    model: prisma.vulnerability,
    query,
    where: { assetId: id },
    include: {
      cve: {
        select: {
          id: true,
          cveId: true,
          title: true,
          cvssScore: true,
          severity: true,
          exploitAvailable: true,
        },
      },
      scan: { select: { id: true, name: true, status: true } },
    },
    sortFields: [
      'id',
      'riskScore',
      'riskLevel',
      'status',
      'detectedAt',
      'createdAt',
    ],
    defaultSort: 'detectedAt',
  });
}
