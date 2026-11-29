import bcrypt from 'bcryptjs';
import { PrismaPg } from '@prisma/adapter-pg';
import { PrismaClient } from '@prisma/client';
import { calculateRisk, severityFromCvss } from '../src/utils/risk.js';

const adapter = new PrismaPg({ connectionString: process.env.DATABASE_URL });
const prisma = new PrismaClient({ adapter });

const users = [
  {
    email: 'admin@vulnguard.local',
    fullName: 'VulnGuard Administrator',
    role: 'ADMIN',
    password: 'Admin123!',
  },
  {
    email: 'analyst@vulnguard.local',
    fullName: 'Security Analyst',
    role: 'ANALYST',
    password: 'Analyst123!',
  },
  {
    email: 'viewer@vulnguard.local',
    fullName: 'Read-only Viewer',
    role: 'VIEWER',
    password: 'Viewer123!',
  },
];

const cveEntries = [
  [
    'CVE-2021-44228',
    'Apache Log4j2 JNDI remote code execution',
    'JNDI lookup processing in Apache Log4j2 can allow an unauthenticated attacker to execute code.',
    10.0,
    true,
    '2021-12-10',
  ],
  [
    'CVE-2021-44832',
    'Apache Log4j2 JDBC Appender remote code execution',
    'An attacker with control of logging configuration can execute code through a JDBC Appender.',
    6.6,
    true,
    '2021-12-28',
  ],
  [
    'CVE-2022-22965',
    'Spring Framework remote code execution',
    'A data binding issue in Spring Framework can permit remote code execution in vulnerable deployments.',
    9.8,
    true,
    '2022-04-01',
  ],
  [
    'CVE-2021-45046',
    'Apache Log4j2 denial of service and data exposure',
    'Certain non-default Pattern Layout configurations can enable denial of service and information disclosure.',
    9.0,
    true,
    '2021-12-14',
  ],
  [
    'CVE-2021-45105',
    'Apache Log4j2 denial of service',
    'Recursive lookup evaluation in Apache Log4j2 can cause uncontrolled recursion and denial of service.',
    5.9,
    true,
    '2021-12-18',
  ],
  [
    'CVE-2017-5638',
    'Apache Struts Jakarta multipart remote code execution',
    'A crafted Content-Type header can trigger remote code execution in Apache Struts.',
    10.0,
    true,
    '2017-03-11',
  ],
  [
    'CVE-2014-0160',
    'OpenSSL Heartbleed information disclosure',
    'A missing bounds check in the TLS heartbeat extension can expose process memory.',
    7.5,
    true,
    '2014-04-07',
  ],
  [
    'CVE-2019-0708',
    'Microsoft Remote Desktop Services remote code execution',
    'A pre-authentication remote code execution vulnerability affects older Remote Desktop Services.',
    9.8,
    true,
    '2019-05-16',
  ],
  [
    'CVE-2021-26855',
    'Microsoft Exchange Server SSRF',
    'A server-side request forgery vulnerability can allow an unauthenticated attacker to access Exchange resources.',
    9.8,
    true,
    '2021-03-03',
  ],
  [
    'CVE-2021-34527',
    'Windows Print Spooler remote code execution',
    'Improper handling of privileged file operations in Print Spooler can permit code execution.',
    8.8,
    true,
    '2021-07-02',
  ],
  [
    'CVE-2022-26134',
    'Atlassian Confluence OGNL injection',
    'An unauthenticated attacker can execute arbitrary code through an OGNL injection vulnerability.',
    9.8,
    true,
    '2022-06-02',
  ],
  [
    'CVE-2023-34362',
    'MOVEit Transfer SQL injection',
    'SQL injection in MOVEit Transfer can lead to unauthorized database access and data exposure.',
    9.8,
    true,
    '2023-06-02',
  ],
  [
    'CVE-2023-4966',
    'Citrix NetScaler information disclosure',
    'Insufficient input validation can expose sensitive information from vulnerable NetScaler appliances.',
    7.5,
    true,
    '2023-10-10',
  ],
  [
    'CVE-2023-22515',
    'Atlassian Confluence privilege escalation',
    'A broken access control issue can allow an unauthenticated attacker to create an administrator account.',
    9.8,
    true,
    '2023-10-04',
  ],
  [
    'CVE-2024-3400',
    'Palo Alto PAN-OS command injection',
    'A command injection vulnerability in the GlobalProtect gateway can lead to unauthenticated code execution.',
    10.0,
    true,
    '2024-04-12',
  ],
  [
    'CVE-2024-21762',
    'FortiOS out-of-bounds write',
    'An out-of-bounds write in FortiOS and FortiProxy can allow unauthenticated remote code execution.',
    9.8,
    true,
    '2024-02-09',
  ],
  [
    'CVE-2021-21972',
    'VMware vCenter Server remote code execution',
    'A vulnerable vCenter plug-in can permit unauthenticated remote code execution.',
    9.8,
    true,
    '2021-02-24',
  ],
  [
    'CVE-2020-1472',
    'Microsoft Netlogon Zerologon privilege escalation',
    'A cryptographic flaw in Netlogon can allow an unauthenticated attacker to impersonate a domain controller.',
    10.0,
    true,
    '2020-08-11',
  ],
  [
    'CVE-2022-1388',
    'F5 BIG-IP iControl REST authentication bypass',
    'An authentication bypass can allow an attacker to execute system commands on BIG-IP devices.',
    9.8,
    true,
    '2022-05-04',
  ],
  [
    'CVE-2023-23397',
    'Microsoft Outlook privilege escalation',
    'A crafted reminder can cause Outlook to disclose Net-NTLM credentials to an attacker-controlled host.',
    9.8,
    true,
    '2023-03-14',
  ],
  [
    'CVE-2024-1709',
    'ConnectWise ScreenConnect authentication bypass',
    'An authentication bypass in ScreenConnect can permit unauthorized access to vulnerable servers.',
    10.0,
    true,
    '2024-02-19',
  ],
  [
    'CVE-2024-21412',
    'Microsoft SmartScreen security feature bypass',
    'A security feature bypass can evade Microsoft Defender SmartScreen protections.',
    8.1,
    true,
    '2024-02-13',
  ],
  [
    'CVE-2019-11510',
    'Pulse Secure VPN arbitrary file read',
    'An unauthenticated attacker can read arbitrary files from vulnerable Pulse Connect Secure appliances.',
    10.0,
    true,
    '2019-04-24',
  ],
  [
    'CVE-2018-13379',
    'FortiOS SSL VPN path traversal',
    'A path traversal vulnerability can disclose sensitive files from FortiOS SSL VPN.',
    9.8,
    true,
    '2018-06-04',
  ],
  [
    'CVE-2017-0144',
    'Microsoft SMBv1 remote code execution',
    'A remote code execution vulnerability in SMBv1 was exploited by the WannaCry ransomware campaign.',
    8.1,
    true,
    '2017-03-14',
  ],
  [
    'CVE-2019-10149',
    'Exim mail transfer agent remote command execution',
    'A flaw in Exim can permit remote command execution under particular configurations.',
    9.8,
    true,
    '2019-06-06',
  ],
  [
    'CVE-2020-0688',
    'Microsoft Exchange validation key remote code execution',
    'A known validation key can allow an authenticated attacker to execute code on Exchange Server.',
    8.8,
    true,
    '2020-02-11',
  ],
  [
    'CVE-2021-4034',
    'Polkit pkexec local privilege escalation',
    'An out-of-bounds write in pkexec can allow a local unprivileged user to gain root privileges.',
    7.8,
    true,
    '2022-01-25',
  ],
  [
    'CVE-2022-0847',
    'Linux kernel Dirty Pipe privilege escalation',
    'A flaw in the pipe implementation can allow local users to overwrite read-only files.',
    7.8,
    true,
    '2022-03-07',
  ],
  [
    'CVE-2024-23897',
    'Jenkins CLI arbitrary file read',
    'A CLI parsing issue can allow unauthenticated or low-privilege users to read arbitrary files.',
    8.8,
    true,
    '2024-01-24',
  ],
];

const assetEntries = [
  [
    'payments-api-01',
    'SERVER',
    '10.20.1.11',
    'payments-api-01.prod.local',
    'Ubuntu 22.04',
    'PRODUCTION',
    5,
  ],
  [
    'customer-portal',
    'APPLICATION',
    '10.20.1.21',
    'portal.prod.local',
    'Node.js 20',
    'PRODUCTION',
    5,
  ],
  [
    'orders-db-primary',
    'DATABASE',
    '10.20.1.31',
    'orders-db-01.prod.local',
    'PostgreSQL 15',
    'PRODUCTION',
    5,
  ],
  [
    'edge-firewall-01',
    'NETWORK_DEVICE',
    '10.20.1.1',
    'edge-fw-01.prod.local',
    'FortiOS 7.2',
    'PRODUCTION',
    5,
  ],
  [
    'finance-workstation-07',
    'WORKSTATION',
    '10.20.2.47',
    'fin-ws-07.corp.local',
    'Windows 11',
    'PRODUCTION',
    4,
  ],
  [
    'staging-api',
    'SERVER',
    '10.30.1.12',
    'staging-api.lab.local',
    'Ubuntu 22.04',
    'STAGING',
    3,
  ],
  [
    'ci-jenkins-01',
    'APPLICATION',
    '10.30.1.50',
    'jenkins.lab.local',
    'Jenkins LTS',
    'STAGING',
    4,
  ],
  [
    'analytics-db',
    'DATABASE',
    '10.30.2.16',
    'analytics-db.lab.local',
    'PostgreSQL 14',
    'STAGING',
    3,
  ],
  [
    'vpn-gateway-01',
    'NETWORK_DEVICE',
    '10.20.1.2',
    'vpn.prod.local',
    'PAN-OS 11.1',
    'PRODUCTION',
    5,
  ],
  [
    'dev-workstation-22',
    'WORKSTATION',
    '10.40.4.22',
    'dev-ws-22.dev.local',
    'Windows 11',
    'DEV',
    2,
  ],
  [
    'legacy-app-01',
    'APPLICATION',
    '10.20.3.40',
    'legacy.prod.local',
    'Apache Struts 2',
    'PRODUCTION',
    4,
  ],
  [
    'mail-relay-01',
    'SERVER',
    '10.20.3.25',
    'mail.prod.local',
    'Exim 4',
    'PRODUCTION',
    4,
  ],
];

const scanEntries = [
  { name: 'Production network sweep', type: 'NETWORK' },
  { name: 'Web application assessment', type: 'WEB' },
  { name: 'Authenticated server audit', type: 'AUTHENTICATED' },
];

async function main() {
  await prisma.remediationTask.deleteMany();
  await prisma.vulnerability.deleteMany();
  await prisma.report.deleteMany();
  await prisma.scan.deleteMany();
  await prisma.cve.deleteMany();
  await prisma.asset.deleteMany();
  await prisma.user.deleteMany();

  const createdUsers = {};
  for (const entry of users) {
    const { password, ...user } = entry;
    createdUsers[user.role] = await prisma.user.create({
      data: { ...user, passwordHash: await bcrypt.hash(password, 12) },
    });
  }

  const cves = [];
  for (const [
    cveId,
    title,
    description,
    cvssScore,
    exploitAvailable,
    published,
  ] of cveEntries) {
    cves.push(
      await prisma.cve.create({
        data: {
          cveId,
          title,
          description,
          cvssScore,
          severity: severityFromCvss(cvssScore),
          exploitAvailable,
          publishedAt: new Date(`${published}T00:00:00.000Z`),
          referenceUrl: `https://nvd.nist.gov/vuln/detail/${cveId}`,
        },
      }),
    );
  }

  const assets = [];
  for (let i = 0; i < assetEntries.length; i += 1) {
    const [name, type, ipAddress, hostname, os, environment, criticality] =
      assetEntries[i];
    assets.push(
      await prisma.asset.create({
        data: {
          name,
          type,
          ipAddress,
          hostname,
          os,
          environment,
          criticality,
          ownerId:
            i % 2 === 0 ? createdUsers.ANALYST.id : createdUsers.ADMIN.id,
        },
      }),
    );
  }

  const scans = [];
  for (let i = 0; i < scanEntries.length; i += 1) {
    const finishedAt = new Date(Date.now() - [1, 7, 15][i] * 86400000);
    scans.push(
      await prisma.scan.create({
        data: {
          ...scanEntries[i],
          status: 'COMPLETED',
          initiatedById: createdUsers.ANALYST.id,
          startedAt: new Date(finishedAt.getTime() - 3600000),
          finishedAt,
        },
      }),
    );
  }

  const findings = [];
  for (let i = 0; i < 40; i += 1) {
    const asset = assets[i % assets.length];
    const cve = cves[(i * 7) % cves.length];
    const assessment = calculateRisk({
      cvssScore: cve.cvssScore,
      criticality: asset.criticality,
      exploitAvailable: cve.exploitAvailable,
    });
    const status =
      i % 13 === 0 ? 'FIXED' : i % 11 === 0 ? 'ACCEPTED_RISK' : 'OPEN';
    findings.push(
      await prisma.vulnerability.create({
        data: {
          assetId: asset.id,
          cveId: cve.id,
          scanId: scans[i % scans.length].id,
          status,
          riskScore: assessment.riskScore,
          riskLevel: assessment.riskLevel,
          detectedAt: new Date(Date.now() - (i % 45) * 86400000),
          fixedAt:
            status === 'FIXED'
              ? new Date(Date.now() - ((i % 5) + 1) * 86400000)
              : null,
        },
      }),
    );
  }

  const taskFindings = findings.slice(1, 7);
  for (let i = 0; i < taskFindings.length; i += 1) {
    const finding = taskFindings[i];
    const completed = i >= 4;
    await prisma.remediationTask.create({
      data: {
        vulnerabilityId: finding.id,
        assigneeId:
          i % 2 === 0 ? createdUsers.ANALYST.id : createdUsers.ADMIN.id,
        status: completed ? 'DONE' : i === 1 ? 'IN_PROGRESS' : 'TODO',
        priority: ['URGENT', 'HIGH', 'MEDIUM', 'HIGH', 'LOW', 'URGENT'][i],
        dueDate: new Date(Date.now() + (i < 2 ? -4 : 7 + i) * 86400000),
        completedAt: completed ? new Date(Date.now() - 2 * 86400000) : null,
        comment: completed
          ? 'Patch applied and verified.'
          : 'Apply vendor patch and validate service health.',
      },
    });
    await prisma.vulnerability.update({
      where: { id: finding.id },
      data: completed
        ? { status: 'FIXED', fixedAt: new Date(Date.now() - 2 * 86400000) }
        : { status: 'IN_PROGRESS' },
    });
  }

  const reportData = {
    totalAssets: assets.length,
    totalVulnerabilities: findings.length,
    openVulnerabilities: await prisma.vulnerability.count({
      where: { status: 'OPEN' },
    }),
    generatedAt: new Date().toISOString(),
  };
  await prisma.report.create({
    data: {
      title: 'Initial security posture summary',
      type: 'SUMMARY',
      parameters: {},
      data: reportData,
      generatedById: createdUsers.ADMIN.id,
    },
  });
  await prisma.report.create({
    data: {
      title: 'Critical findings by asset',
      type: 'BY_SEVERITY',
      parameters: { severity: 'CRITICAL' },
      data: {
        topAssets: assets
          .slice(0, 5)
          .map((asset) => ({ id: asset.id, name: asset.name })),
      },
      generatedById: createdUsers.ANALYST.id,
    },
  });

  console.log(
    `Seeded ${users.length} users, ${assets.length} assets, ${cves.length} CVEs, ${findings.length} findings.`,
  );
}

main()
  .catch((error) => {
    console.error(error);
    process.exitCode = 1;
  })
  .finally(async () => prisma.$disconnect());
