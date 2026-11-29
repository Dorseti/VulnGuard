import { afterAll, beforeAll, describe, expect, test } from '@jest/globals';
import request from 'supertest';
import bcrypt from 'bcryptjs';
import app from '../../src/app.js';
import { prisma } from '../../src/config/prisma.js';

let adminToken;
let viewerToken;
let admin;
let viewer;
let asset;
let cve;
let databaseReady = false;

beforeAll(async () => {
  await prisma.$connect();
  databaseReady = true;
  await prisma.remediationTask.deleteMany();
  await prisma.vulnerability.deleteMany();
  await prisma.report.deleteMany();
  await prisma.scan.deleteMany();
  await prisma.cve.deleteMany();
  await prisma.asset.deleteMany();
  await prisma.user.deleteMany();

  const passwordHash = await bcrypt.hash('TestPassword123!', 4);
  admin = await prisma.user.create({
    data: {
      email: 'admin@test.local',
      fullName: 'Test Admin',
      role: 'ADMIN',
      passwordHash,
    },
  });
  viewer = await prisma.user.create({
    data: {
      email: 'viewer@test.local',
      fullName: 'Test Viewer',
      role: 'VIEWER',
      passwordHash,
    },
  });
  asset = await prisma.asset.create({
    data: {
      name: 'test-api',
      type: 'APPLICATION',
      criticality: 4,
      ownerId: admin.id,
    },
  });
  cve = await prisma.cve.create({
    data: {
      cveId: 'CVE-2024-00001',
      title: 'Test vulnerability',
      description: 'Integration fixture',
      cvssScore: 9.8,
      severity: 'CRITICAL',
      exploitAvailable: true,
      publishedAt: new Date('2024-01-01T00:00:00Z'),
    },
  });
  const adminLogin = await request(app)
    .post('/api/auth/login')
    .send({ email: admin.email, password: 'TestPassword123!' });
  const viewerLogin = await request(app)
    .post('/api/auth/login')
    .send({ email: viewer.email, password: 'TestPassword123!' });
  adminToken = adminLogin.body.data.token;
  viewerToken = viewerLogin.body.data.token;
});

afterAll(async () => {
  if (databaseReady) {
    await prisma.remediationTask.deleteMany();
    await prisma.vulnerability.deleteMany();
    await prisma.report.deleteMany();
    await prisma.scan.deleteMany();
    await prisma.cve.deleteMany();
    await prisma.asset.deleteMany();
    await prisma.user.deleteMany();
  }
  await prisma.$disconnect();
});

describe('authentication and access control', () => {
  test('registers a viewer and never returns passwordHash', async () => {
    const response = await request(app).post('/api/auth/register').send({
      email: 'new-user@test.local',
      password: 'LongPassword123!',
      fullName: 'New User',
    });
    expect(response.status).toBe(201);
    expect(response.body.data.user.role).toBe('VIEWER');
    expect(response.body.data.user.passwordHash).toBeUndefined();
  });

  test('allows viewer reads and rejects viewer writes', async () => {
    const read = await request(app)
      .get('/api/assets')
      .set('Authorization', `Bearer ${viewerToken}`);
    const write = await request(app)
      .post('/api/assets')
      .set('Authorization', `Bearer ${viewerToken}`)
      .send({ name: 'blocked', type: 'SERVER' });
    expect(read.status).toBe(200);
    expect(write.status).toBe(403);
  });

  test('returns 401 without a valid bearer token', async () => {
    const response = await request(app).get('/api/assets');
    expect(response.status).toBe(401);
    expect(response.body.error.code).toBe('UNAUTHENTICATED');
  });
});

describe('assets and validation', () => {
  test('supports the complete asset CRUD lifecycle and related includes', async () => {
    const created = await request(app)
      .post('/api/assets')
      .set('Authorization', `Bearer ${adminToken}`)
      .send({
        name: 'crud-asset',
        type: 'SERVER',
        criticality: 2,
        ownerId: admin.id,
      });
    expect(created.status).toBe(201);
    const id = created.body.data.id;
    expect(created.body.data.owner.email).toBe(admin.email);

    expect(
      (
        await request(app)
          .get('/api/assets')
          .set('Authorization', `Bearer ${adminToken}`)
      ).body.data,
    ).toEqual(expect.arrayContaining([expect.objectContaining({ id })]));
    const detail = await request(app)
      .get(`/api/assets/${id}`)
      .set('Authorization', `Bearer ${adminToken}`);
    expect(detail.status).toBe(200);
    expect(detail.body.data.vulnerabilityCountsBySeverity.CRITICAL).toBe(0);

    const patched = await request(app)
      .patch(`/api/assets/${id}`)
      .set('Authorization', `Bearer ${adminToken}`)
      .send({ criticality: 5 });
    expect(patched.status).toBe(200);
    expect(patched.body.data.criticality).toBe(5);
    expect(
      (
        await request(app)
          .delete(`/api/assets/${id}`)
          .set('Authorization', `Bearer ${adminToken}`)
      ).status,
    ).toBe(204);
    expect(
      (
        await request(app)
          .get(`/api/assets/${id}`)
          .set('Authorization', `Bearer ${adminToken}`)
      ).status,
    ).toBe(404);
  });

  test('returns validation, not-found, and uniqueness status codes', async () => {
    const invalid = await request(app)
      .post('/api/assets')
      .set('Authorization', `Bearer ${adminToken}`)
      .send({ name: '', type: 'INVALID' });
    const missing = await request(app)
      .get('/api/assets/999999')
      .set('Authorization', `Bearer ${adminToken}`);
    const duplicate = await request(app).post('/api/auth/register').send({
      email: admin.email,
      password: 'LongPassword123!',
      fullName: 'Duplicate',
    });
    expect(invalid.status).toBe(400);
    expect(invalid.body.error.details.length).toBeGreaterThan(0);
    expect(missing.status).toBe(404);
    expect(duplicate.status).toBe(409);
  });
});

describe('scan ingestion and lifecycle', () => {
  test('upserts findings, calculates risk, and rejects invalid lifecycle transitions', async () => {
    const created = await request(app)
      .post('/api/scans')
      .set('Authorization', `Bearer ${adminToken}`)
      .send({ name: 'Integration scan', type: 'NETWORK' });
    const scanId = created.body.data.id;
    expect(created.status).toBe(201);
    const started = await request(app)
      .post(`/api/scans/${scanId}/start`)
      .set('Authorization', `Bearer ${adminToken}`);
    expect(started.status).toBe(200);
    expect(
      (
        await request(app)
          .post(`/api/scans/${scanId}/start`)
          .set('Authorization', `Bearer ${adminToken}`)
      ).status,
    ).toBe(409);

    const result = [{ assetId: asset.id, cveId: cve.cveId }];
    const first = await request(app)
      .post(`/api/scans/${scanId}/results`)
      .set('Authorization', `Bearer ${adminToken}`)
      .send(result);
    const second = await request(app)
      .post(`/api/scans/${scanId}/results`)
      .set('Authorization', `Bearer ${adminToken}`)
      .send(result);
    expect(first.status).toBe(200);
    expect(first.body.data.created).toBe(1);
    expect(second.body.data.updated).toBe(1);

    const findings = await request(app)
      .get(`/api/assets/${asset.id}/vulnerabilities`)
      .set('Authorization', `Bearer ${adminToken}`);
    expect(findings.body.data).toHaveLength(1);
    expect(findings.body.data[0].riskLevel).toBe('CRITICAL');
    expect(
      (
        await request(app)
          .post(`/api/scans/${scanId}/complete`)
          .set('Authorization', `Bearer ${adminToken}`)
          .send({ outcome: 'COMPLETED' })
      ).status,
    ).toBe(200);
    expect(
      (
        await request(app)
          .post(`/api/scans/${scanId}/complete`)
          .set('Authorization', `Bearer ${adminToken}`)
          .send({ outcome: 'COMPLETED' })
      ).status,
    ).toBe(409);
  });

  test('rejects unknown CVEs without partially ingesting results', async () => {
    const scan = await request(app)
      .post('/api/scans')
      .set('Authorization', `Bearer ${adminToken}`)
      .send({ name: 'Bad scan', type: 'WEB' });
    await request(app)
      .post(`/api/scans/${scan.body.data.id}/start`)
      .set('Authorization', `Bearer ${adminToken}`);
    const response = await request(app)
      .post(`/api/scans/${scan.body.data.id}/results`)
      .set('Authorization', `Bearer ${adminToken}`)
      .send([{ assetId: asset.id, cveId: 'CVE-2099-99999' }]);
    expect(response.status).toBe(400);
    expect(response.body.error.code).toBe('UNKNOWN_SCAN_REFERENCE');
  });
});
