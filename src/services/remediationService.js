import { prisma } from '../config/prisma.js';
import { AppError } from '../utils/AppError.js';
import { pagedList } from './common.js';

const taskInclude = {
  assignee: { select: { id: true, email: true, fullName: true, role: true } },
  vulnerability: {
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
};

function taskWhere(query) {
  const where = {};
  if (query.status) where.status = query.status;
  if (query.priority) where.priority = query.priority;
  if (query.assigneeId) where.assigneeId = Number(query.assigneeId);
  if (query.overdue === true) {
    where.AND = [
      { dueDate: { lt: new Date() } },
      { status: { notIn: ['DONE', 'CANCELLED'] } },
    ];
  }
  if (query.overdue === false) {
    where.AND = [
      {
        OR: [
          { dueDate: null },
          { dueDate: { gte: new Date() } },
          { status: { in: ['DONE', 'CANCELLED'] } },
        ],
      },
    ];
  }
  return where;
}

export async function listTasks(query) {
  return pagedList({
    model: prisma.remediationTask,
    query,
    where: taskWhere(query),
    include: taskInclude,
    sortFields: [
      'id',
      'status',
      'priority',
      'dueDate',
      'createdAt',
      'completedAt',
    ],
  });
}

export async function listMyTasks(query, userId) {
  return pagedList({
    model: prisma.remediationTask,
    query,
    where: { ...taskWhere(query), assigneeId: userId },
    include: taskInclude,
    sortFields: [
      'id',
      'status',
      'priority',
      'dueDate',
      'createdAt',
      'completedAt',
    ],
  });
}

export async function getTask(id) {
  const task = await prisma.remediationTask.findUnique({
    where: { id },
    include: taskInclude,
  });
  if (!task)
    throw new AppError(404, 'TASK_NOT_FOUND', 'Remediation task was not found');
  return task;
}

export async function createTask(input) {
  return prisma.$transaction(async (tx) => {
    const [finding, assignee] = await Promise.all([
      tx.vulnerability.findUnique({ where: { id: input.vulnerabilityId } }),
      tx.user.findUnique({
        where: { id: input.assigneeId },
        select: { id: true, isActive: true },
      }),
    ]);
    if (!finding)
      throw new AppError(
        404,
        'VULNERABILITY_NOT_FOUND',
        'Vulnerability was not found',
      );
    if (finding.status === 'FIXED')
      throw new AppError(
        409,
        'VULNERABILITY_FIXED',
        'A fixed vulnerability cannot receive a new remediation task',
      );
    if (!assignee || !assignee.isActive)
      throw new AppError(
        400,
        'INVALID_ASSIGNEE',
        'Assignee does not exist or is inactive',
      );
    const task = await tx.remediationTask.create({
      data: input,
    });
    await tx.vulnerability.update({
      where: { id: finding.id },
      data: { status: 'IN_PROGRESS', fixedAt: null },
    });
    return tx.remediationTask.findUnique({
      where: { id: task.id },
      include: taskInclude,
    });
  });
}

export async function updateTask(id, input) {
  return prisma.$transaction(async (tx) => {
    const current = await tx.remediationTask.findUnique({
      where: { id },
      include: { vulnerability: true },
    });
    if (!current)
      throw new AppError(
        404,
        'TASK_NOT_FOUND',
        'Remediation task was not found',
      );
    if (current.status === 'DONE' && input.status && input.status !== 'DONE') {
      throw new AppError(
        409,
        'TASK_ALREADY_COMPLETED',
        'A completed remediation task cannot be reopened',
      );
    }
    if (input.assigneeId !== undefined) {
      const assignee = await tx.user.findUnique({
        where: { id: input.assigneeId },
        select: { id: true, isActive: true },
      });
      if (!assignee || !assignee.isActive)
        throw new AppError(
          400,
          'INVALID_ASSIGNEE',
          'Assignee does not exist or is inactive',
        );
    }
    const data = { ...input };
    if (input.status === 'DONE')
      data.completedAt = current.completedAt ?? new Date();
    if (input.status && input.status !== 'DONE') data.completedAt = null;
    const updated = await tx.remediationTask.update({
      where: { id },
      data,
    });
    if (input.status === 'DONE') {
      await tx.vulnerability.update({
        where: { id: current.vulnerabilityId },
        data: { status: 'FIXED', fixedAt: new Date() },
      });
    } else if (input.status === 'CANCELLED') {
      const activeCount = await tx.remediationTask.count({
        where: {
          vulnerabilityId: current.vulnerabilityId,
          status: { in: ['TODO', 'IN_PROGRESS'] },
        },
      });
      if (activeCount === 0 && current.vulnerability.status === 'IN_PROGRESS') {
        await tx.vulnerability.update({
          where: { id: current.vulnerabilityId },
          data: { status: 'OPEN' },
        });
      }
    } else if (input.status === 'TODO' || input.status === 'IN_PROGRESS') {
      if (current.vulnerability.status === 'FIXED') {
        throw new AppError(
          409,
          'VULNERABILITY_FIXED',
          'A task cannot be reopened for a fixed vulnerability',
        );
      }
      await tx.vulnerability.update({
        where: { id: current.vulnerabilityId },
        data: { status: 'IN_PROGRESS', fixedAt: null },
      });
    }
    return tx.remediationTask.findUnique({
      where: { id: updated.id },
      include: taskInclude,
    });
  });
}

export async function deleteTask(id) {
  await prisma.$transaction(async (tx) => {
    const current = await tx.remediationTask.findUnique({ where: { id } });
    if (!current)
      throw new AppError(
        404,
        'TASK_NOT_FOUND',
        'Remediation task was not found',
      );
    await tx.remediationTask.delete({ where: { id } });
    if (current.status === 'TODO' || current.status === 'IN_PROGRESS') {
      const activeCount = await tx.remediationTask.count({
        where: {
          vulnerabilityId: current.vulnerabilityId,
          status: { in: ['TODO', 'IN_PROGRESS'] },
        },
      });
      if (activeCount === 0) {
        const finding = await tx.vulnerability.findUnique({
          where: { id: current.vulnerabilityId },
        });
        if (finding?.status === 'IN_PROGRESS') {
          await tx.vulnerability.update({
            where: { id: finding.id },
            data: { status: 'OPEN' },
          });
        }
      }
    }
  });
}
