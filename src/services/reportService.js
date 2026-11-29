import { prisma } from '../config/prisma.js';
import { AppError } from '../utils/AppError.js';
import { pagedList } from './common.js';

const activeStatuses = ['OPEN', 'IN_PROGRESS'];

async function generateSnapshot(type, parameters = {}) {
  const generatedAt = new Date().toISOString();
  if (type === 'SUMMARY') {
    const [assets, vulnerabilities, open, criticalWithExploit, fixed] =
      await Promise.all([
        prisma.asset.count(),
        prisma.vulnerability.count(),
        prisma.vulnerability.count({
          where: { status: { in: activeStatuses } },
        }),
        prisma.vulnerability.count({
          where: {
            status: { in: activeStatuses },
            cve: { severity: 'CRITICAL', exploitAvailable: true },
          },
        }),
        prisma.vulnerability.count({ where: { status: 'FIXED' } }),
      ]);
    return {
      generatedAt,
      assets,
      vulnerabilities,
      open,
      criticalWithExploit,
      fixed,
    };
  }
  if (type === 'BY_ASSET') {
    const limit = Number(parameters.limit ?? 20);
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
      throw new AppError(
        400,
        'INVALID_REPORT_PARAMETERS',
        'BY_ASSET limit must be an integer from 1 to 100',
      );
    }
    const groups = await prisma.vulnerability.groupBy({
      by: ['assetId'],
      where: { status: { in: activeStatuses } },
      _count: { id: true },
      orderBy: { _count: { id: 'desc' } },
      take: limit,
    });
    const assets = await prisma.asset.findMany({
      where: { id: { in: groups.map((group) => group.assetId) } },
      select: {
        id: true,
        name: true,
        type: true,
        environment: true,
        criticality: true,
      },
    });
    const assetMap = new Map(assets.map((asset) => [asset.id, asset]));
    return {
      generatedAt,
      data: groups.map((group) => ({
        ...assetMap.get(group.assetId),
        vulnerabilities: group._count.id,
      })),
    };
  }
  if (type === 'BY_SEVERITY') {
    const severities = ['NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
    const counts = await Promise.all(
      severities.map(async (severity) => ({
        severity,
        count: await prisma.vulnerability.count({
          where: {
            status: { in: activeStatuses },
            cve: {
              severity,
              ...(parameters.exploitAvailable === true
                ? { exploitAvailable: true }
                : {}),
            },
          },
        }),
      })),
    );
    return { generatedAt, counts };
  }
  const [groups, overdue] = await Promise.all([
    prisma.remediationTask.groupBy({ by: ['status'], _count: { id: true } }),
    prisma.remediationTask.count({
      where: {
        status: { in: ['TODO', 'IN_PROGRESS'] },
        dueDate: { lt: new Date() },
      },
    }),
  ]);
  return {
    generatedAt,
    statusCounts: groups.map((group) => ({
      status: group.status,
      count: group._count.id,
    })),
    overdue,
  };
}

export async function createReport(input, actorId) {
  const data = await generateSnapshot(input.type, input.parameters);
  return prisma.report.create({
    data: { ...input, data, generatedById: actorId },
    include: {
      generatedBy: { select: { id: true, email: true, fullName: true } },
    },
  });
}

export async function listReports(query) {
  return pagedList({
    model: prisma.report,
    query,
    where: query.type ? { type: query.type } : {},
    include: {
      generatedBy: { select: { id: true, email: true, fullName: true } },
    },
    sortFields: ['id', 'title', 'type', 'createdAt'],
  });
}

export async function getReport(id) {
  const report = await prisma.report.findUnique({
    where: { id },
    include: {
      generatedBy: { select: { id: true, email: true, fullName: true } },
    },
  });
  if (!report)
    throw new AppError(404, 'REPORT_NOT_FOUND', 'Report was not found');
  return report;
}

export async function deleteReport(id) {
  await prisma.report.delete({ where: { id } });
}
