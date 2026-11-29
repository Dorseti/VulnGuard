import { prisma } from '../config/prisma.js';

const activeStatuses = ['OPEN', 'IN_PROGRESS'];

export async function summary() {
  const now = Date.now();
  const sevenDays = new Date(now - 7 * 86400000);
  const thirtyDays = new Date(now - 30 * 86400000);
  const [
    openVulnerabilities,
    criticalWithExploits,
    assets,
    fixedLast7Days,
    fixedLast30Days,
  ] = await Promise.all([
    prisma.vulnerability.count({ where: { status: { in: activeStatuses } } }),
    prisma.vulnerability.count({
      where: {
        status: { in: activeStatuses },
        cve: { severity: 'CRITICAL', exploitAvailable: true },
      },
    }),
    prisma.asset.count(),
    prisma.vulnerability.count({
      where: { status: 'FIXED', fixedAt: { gte: sevenDays } },
    }),
    prisma.vulnerability.count({
      where: { status: 'FIXED', fixedAt: { gte: thirtyDays } },
    }),
  ]);
  return {
    openVulnerabilities,
    criticalWithExploits,
    assets,
    fixedLast7Days,
    fixedLast30Days,
  };
}

export async function mostVulnerableAssets(limit) {
  const groups = await prisma.vulnerability.groupBy({
    by: ['assetId'],
    where: { status: { in: activeStatuses } },
    _count: { id: true },
    orderBy: { _count: { id: 'desc' } },
    take: limit,
  });
  const assets = await prisma.asset.findMany({
    where: { id: { in: groups.map((group) => group.assetId) } },
  });
  const byId = new Map(assets.map((asset) => [asset.id, asset]));
  return groups.map(({ assetId, _count }) => ({
    asset: byId.get(assetId),
    vulnerabilities: _count.id,
  }));
}

export async function byAssetType() {
  const [assetGroups, assets, vulnerabilityGroups] = await Promise.all([
    prisma.asset.groupBy({ by: ['type'], _count: { id: true } }),
    prisma.asset.findMany({ select: { id: true, type: true } }),
    prisma.vulnerability.groupBy({
      by: ['assetId'],
      where: { status: { in: activeStatuses } },
      _count: { id: true },
    }),
  ]);
  const typeByAsset = new Map(assets.map((asset) => [asset.id, asset.type]));
  const vulnCounts = new Map();
  for (const group of vulnerabilityGroups) {
    const type = typeByAsset.get(group.assetId);
    vulnCounts.set(type, (vulnCounts.get(type) ?? 0) + group._count.id);
  }
  return assetGroups.map((group) => ({
    type: group.type,
    assets: group._count.id,
    vulnerabilities: vulnCounts.get(group.type) ?? 0,
  }));
}

export async function bySeverity() {
  const severities = ['NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
  return Promise.all(
    severities.map(async (severity) => ({
      severity,
      vulnerabilities: await prisma.vulnerability.count({
        where: { status: { in: activeStatuses }, cve: { severity } },
      }),
    })),
  );
}

export async function topCves(limit) {
  const groups = await prisma.vulnerability.groupBy({
    by: ['cveId'],
    where: { status: { in: activeStatuses } },
    _count: { id: true },
    orderBy: { _count: { id: 'desc' } },
    take: limit,
  });
  const cves = await prisma.cve.findMany({
    where: { id: { in: groups.map((group) => group.cveId) } },
  });
  const byId = new Map(cves.map((cve) => [cve.id, cve]));
  return groups.map(({ cveId, _count }) => ({
    cve: byId.get(cveId),
    affectedAssets: _count.id,
  }));
}
