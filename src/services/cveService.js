import { prisma } from '../config/prisma.js';
import { AppError } from '../utils/AppError.js';
import { calculateRisk, severityFromCvss } from '../utils/risk.js';
import { pagedList, parseId } from './common.js';

function identifierWhere(identifier) {
  const numericId = parseId(identifier);
  return numericId
    ? { id: numericId }
    : { cveId: String(identifier).toUpperCase() };
}

export async function listCves(query) {
  const where = {};
  if (query.severity) where.severity = query.severity;
  if (query.exploitAvailable !== undefined)
    where.exploitAvailable = query.exploitAvailable;
  if (query.minCvss !== undefined)
    where.cvssScore = { gte: Number(query.minCvss) };
  if (query.search) {
    where.OR = [
      { cveId: { contains: query.search, mode: 'insensitive' } },
      { title: { contains: query.search, mode: 'insensitive' } },
      { description: { contains: query.search, mode: 'insensitive' } },
    ];
  }
  return pagedList({
    model: prisma.cve,
    query,
    where,
    include: { _count: { select: { vulnerabilities: true } } },
    sortFields: [
      'id',
      'cveId',
      'title',
      'cvssScore',
      'severity',
      'publishedAt',
      'createdAt',
    ],
    defaultSort: 'publishedAt',
  });
}

export async function getCve(identifier) {
  const cve = await prisma.cve.findUnique({
    where: identifierWhere(identifier),
    include: { _count: { select: { vulnerabilities: true } } },
  });
  if (!cve) throw new AppError(404, 'CVE_NOT_FOUND', 'CVE was not found');
  return cve;
}

export async function createCve(input) {
  return prisma.cve.create({
    data: {
      ...input,
      cveId: input.cveId.toUpperCase(),
      severity: severityFromCvss(input.cvssScore),
    },
  });
}

export async function updateCve(identifier, input) {
  const where = identifierWhere(identifier);
  let cvePk;
  await prisma.$transaction(async (tx) => {
    const current = await tx.cve.findUnique({ where });
    if (!current) throw new AppError(404, 'CVE_NOT_FOUND', 'CVE was not found');
    cvePk = current.id;
    const data = { ...input };
    if (data.cveId) data.cveId = data.cveId.toUpperCase();
    if (data.cvssScore !== undefined)
      data.severity = severityFromCvss(data.cvssScore);
    const updated = await tx.cve.update({ where, data });
    const riskInputsChanged =
      (input.cvssScore !== undefined &&
        Number(input.cvssScore) !== Number(current.cvssScore)) ||
      (input.exploitAvailable !== undefined &&
        input.exploitAvailable !== current.exploitAvailable);
    if (riskInputsChanged) {
      const findings = await tx.vulnerability.findMany({
        where: { cveId: updated.id },
        include: { asset: { select: { criticality: true } } },
      });
      for (const finding of findings) {
        const risk = calculateRisk({
          cvssScore: updated.cvssScore,
          criticality: finding.asset.criticality,
          exploitAvailable: updated.exploitAvailable,
        });
        await tx.vulnerability.update({
          where: { id: finding.id },
          data: risk,
        });
      }
    }
  });
  return getCve(cvePk);
}

export async function deleteCve(identifier) {
  await prisma.cve.delete({ where: identifierWhere(identifier) });
}

export async function listAffectedAssets(identifier, query) {
  const cve = await prisma.cve.findUnique({
    where: identifierWhere(identifier),
    select: { id: true },
  });
  if (!cve) throw new AppError(404, 'CVE_NOT_FOUND', 'CVE was not found');
  return pagedList({
    model: prisma.vulnerability,
    query,
    where: { cveId: cve.id },
    include: {
      asset: {
        include: {
          owner: { select: { id: true, email: true, fullName: true } },
        },
      },
      scan: { select: { id: true, name: true, status: true } },
    },
    sortFields: ['id', 'riskScore', 'riskLevel', 'status', 'detectedAt'],
    defaultSort: 'riskScore',
  });
}
