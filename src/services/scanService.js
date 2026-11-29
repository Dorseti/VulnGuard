import { prisma } from '../config/prisma.js';
import { AppError } from '../utils/AppError.js';
import { calculateRisk } from '../utils/risk.js';
import { pagedList } from './common.js';

const scanInclude = {
  initiatedBy: {
    select: { id: true, email: true, fullName: true, role: true },
  },
};

export async function listScans(query) {
  const where = {};
  if (query.type) where.type = query.type;
  if (query.status) where.status = query.status;
  return pagedList({
    model: prisma.scan,
    query,
    where,
    include: { ...scanInclude, _count: { select: { vulnerabilities: true } } },
    sortFields: [
      'id',
      'name',
      'type',
      'status',
      'startedAt',
      'finishedAt',
      'createdAt',
    ],
  });
}

export async function getScan(id) {
  const scan = await prisma.scan.findUnique({
    where: { id },
    include: {
      ...scanInclude,
      vulnerabilities: {
        include: {
          asset: {
            select: { id: true, name: true, type: true, criticality: true },
          },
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
  if (!scan) throw new AppError(404, 'SCAN_NOT_FOUND', 'Scan was not found');
  return scan;
}

export async function createScan(input, actorId) {
  return prisma.scan.create({
    data: { ...input, initiatedById: actorId },
    include: scanInclude,
  });
}

export async function updateScan(id, input) {
  const scan = await prisma.scan.findUnique({ where: { id } });
  if (!scan) throw new AppError(404, 'SCAN_NOT_FOUND', 'Scan was not found');
  if (scan.status !== 'PENDING')
    throw new AppError(
      409,
      'INVALID_SCAN_TRANSITION',
      'Only pending scans can be edited',
    );
  return prisma.scan.update({
    where: { id },
    data: input,
    include: scanInclude,
  });
}

export async function deleteScan(id) {
  const scan = await prisma.scan.findUnique({ where: { id } });
  if (!scan) throw new AppError(404, 'SCAN_NOT_FOUND', 'Scan was not found');
  if (scan.status === 'RUNNING')
    throw new AppError(409, 'SCAN_RUNNING', 'A running scan cannot be deleted');
  await prisma.scan.delete({ where: { id } });
}

export async function startScan(id) {
  const scan = await prisma.scan.findUnique({ where: { id } });
  if (!scan) throw new AppError(404, 'SCAN_NOT_FOUND', 'Scan was not found');
  if (scan.status !== 'PENDING')
    throw new AppError(
      409,
      'INVALID_SCAN_TRANSITION',
      'Only pending scans can be started',
    );
  return prisma.scan.update({
    where: { id },
    data: { status: 'RUNNING', startedAt: new Date(), finishedAt: null },
    include: scanInclude,
  });
}

export async function completeScan(id, outcome) {
  const scan = await prisma.scan.findUnique({ where: { id } });
  if (!scan) throw new AppError(404, 'SCAN_NOT_FOUND', 'Scan was not found');
  if (scan.status !== 'RUNNING')
    throw new AppError(
      409,
      'INVALID_SCAN_TRANSITION',
      'Only running scans can be completed',
    );
  return prisma.scan.update({
    where: { id },
    data: { status: outcome, finishedAt: new Date() },
    include: scanInclude,
  });
}

export async function ingestResults(id, results) {
  return prisma.$transaction(async (tx) => {
    const scan = await tx.scan.findUnique({ where: { id } });
    if (!scan) throw new AppError(404, 'SCAN_NOT_FOUND', 'Scan was not found');
    if (scan.status !== 'RUNNING')
      throw new AppError(
        409,
        'INVALID_SCAN_STATE',
        'Results can only be ingested into a running scan',
      );

    const assetIds = [...new Set(results.map((entry) => entry.assetId))];
    const cveIds = [
      ...new Set(
        results
          .filter((entry) => typeof entry.cveId === 'number')
          .map((entry) => entry.cveId),
      ),
    ];
    const cveCodes = [
      ...new Set(
        results
          .filter((entry) => typeof entry.cveId === 'string')
          .map((entry) => entry.cveId.toUpperCase()),
      ),
    ];
    const [assets, cves] = await Promise.all([
      tx.asset.findMany({ where: { id: { in: assetIds } } }),
      tx.cve.findMany({
        where: { OR: [{ id: { in: cveIds } }, { cveId: { in: cveCodes } }] },
      }),
    ]);
    const assetMap = new Map(assets.map((asset) => [asset.id, asset]));
    const cveMap = new Map();
    for (const cve of cves) {
      cveMap.set(cve.id, cve);
      cveMap.set(cve.cveId, cve);
    }
    const missingAssets = assetIds.filter((assetId) => !assetMap.has(assetId));
    const missingCves = results
      .map((entry) => entry.cveId)
      .filter(
        (value) =>
          !cveMap.has(value) && !cveMap.has(String(value).toUpperCase()),
      );
    if (missingCves.length || missingAssets.length) {
      const details = [
        ...[...new Set(missingCves)].map((cveId) => ({
          field: 'cveId',
          value: cveId,
          message: `CVE ${cveId} is not in the database`,
        })),
        ...missingAssets.map((assetId) => ({
          field: 'assetId',
          value: assetId,
          message: `Asset ${assetId} is not in the database`,
        })),
      ];
      throw new AppError(
        400,
        'UNKNOWN_SCAN_REFERENCE',
        'One or more scan results reference unknown records',
        details,
      );
    }

    const output = [];
    let created = 0;
    let updated = 0;
    for (const item of results) {
      const asset = assetMap.get(item.assetId);
      const cve =
        cveMap.get(item.cveId) ?? cveMap.get(String(item.cveId).toUpperCase());
      const risk = calculateRisk({
        cvssScore: cve.cvssScore,
        criticality: asset.criticality,
        exploitAvailable: cve.exploitAvailable,
      });
      const current = await tx.vulnerability.findUnique({
        where: { assetId_cveId: { assetId: asset.id, cveId: cve.id } },
      });
      if (current) {
        const finding = await tx.vulnerability.update({
          where: { id: current.id },
          data: {
            scanId: id,
            detectedAt: item.detectedAt ?? new Date(),
            status: current.status === 'FIXED' ? 'OPEN' : current.status,
            fixedAt: current.status === 'FIXED' ? null : current.fixedAt,
            ...risk,
          },
          include: {
            asset: { select: { id: true, name: true } },
            cve: { select: { id: true, cveId: true, title: true } },
          },
        });
        output.push(finding);
        updated += 1;
      } else {
        const finding = await tx.vulnerability.create({
          data: {
            assetId: asset.id,
            cveId: cve.id,
            scanId: id,
            detectedAt: item.detectedAt ?? new Date(),
            ...risk,
          },
          include: {
            asset: { select: { id: true, name: true } },
            cve: { select: { id: true, cveId: true, title: true } },
          },
        });
        output.push(finding);
        created += 1;
      }
    }
    return { created, updated, data: output };
  });
}
