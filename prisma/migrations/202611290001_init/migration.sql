CREATE TYPE "UserRole" AS ENUM ('ADMIN', 'ANALYST', 'VIEWER');
CREATE TYPE "AssetType" AS ENUM ('SERVER', 'APPLICATION', 'DATABASE', 'NETWORK_DEVICE', 'WORKSTATION');
CREATE TYPE "Environment" AS ENUM ('PRODUCTION', 'STAGING', 'DEV');
CREATE TYPE "ScanType" AS ENUM ('NETWORK', 'WEB', 'AUTHENTICATED');
CREATE TYPE "ScanStatus" AS ENUM ('PENDING', 'RUNNING', 'COMPLETED', 'FAILED');
CREATE TYPE "Severity" AS ENUM ('NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL');
CREATE TYPE "VulnerabilityStatus" AS ENUM ('OPEN', 'IN_PROGRESS', 'FIXED', 'ACCEPTED_RISK', 'FALSE_POSITIVE');
CREATE TYPE "RiskLevel" AS ENUM ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL');
CREATE TYPE "RemediationStatus" AS ENUM ('TODO', 'IN_PROGRESS', 'DONE', 'CANCELLED');
CREATE TYPE "TaskPriority" AS ENUM ('LOW', 'MEDIUM', 'HIGH', 'URGENT');
CREATE TYPE "ReportType" AS ENUM ('SUMMARY', 'BY_ASSET', 'BY_SEVERITY', 'REMEDIATION');

CREATE TABLE "users" (
  "id" SERIAL NOT NULL,
  "email" VARCHAR(255) NOT NULL,
  "password_hash" VARCHAR(255) NOT NULL,
  "full_name" VARCHAR(160) NOT NULL,
  "role" "UserRole" NOT NULL DEFAULT 'VIEWER',
  "is_active" BOOLEAN NOT NULL DEFAULT true,
  "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "users_pkey" PRIMARY KEY ("id")
);
CREATE TABLE "assets" (
  "id" SERIAL NOT NULL,
  "name" VARCHAR(160) NOT NULL,
  "type" "AssetType" NOT NULL,
  "ip_address" VARCHAR(45),
  "hostname" VARCHAR(255),
  "os" VARCHAR(160),
  "environment" "Environment" NOT NULL DEFAULT 'PRODUCTION',
  "criticality" INTEGER NOT NULL DEFAULT 3,
  "owner_id" INTEGER,
  "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "assets_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "assets_criticality_check" CHECK ("criticality" BETWEEN 1 AND 5)
);
CREATE TABLE "scans" (
  "id" SERIAL NOT NULL,
  "name" VARCHAR(160) NOT NULL,
  "type" "ScanType" NOT NULL,
  "status" "ScanStatus" NOT NULL DEFAULT 'PENDING',
  "started_at" TIMESTAMPTZ(6),
  "finished_at" TIMESTAMPTZ(6),
  "initiated_by_id" INTEGER NOT NULL,
  "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "scans_pkey" PRIMARY KEY ("id")
);
CREATE TABLE "cves" (
  "id" SERIAL NOT NULL,
  "cve_id" VARCHAR(32) NOT NULL,
  "title" VARCHAR(255) NOT NULL,
  "description" TEXT NOT NULL,
  "cvss_score" DECIMAL(3,1) NOT NULL,
  "severity" "Severity" NOT NULL,
  "exploit_available" BOOLEAN NOT NULL DEFAULT false,
  "published_at" TIMESTAMPTZ(6) NOT NULL,
  "reference_url" VARCHAR(500),
  "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "cves_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "cves_cvss_score_check" CHECK ("cvss_score" BETWEEN 0 AND 10),
  CONSTRAINT "cves_id_format_check" CHECK ("cve_id" ~ '^CVE-[0-9]{4}-[0-9]{4,}$')
);
CREATE TABLE "vulnerabilities" (
  "id" SERIAL NOT NULL,
  "asset_id" INTEGER NOT NULL,
  "cve_id" INTEGER NOT NULL,
  "scan_id" INTEGER,
  "status" "VulnerabilityStatus" NOT NULL DEFAULT 'OPEN',
  "risk_score" INTEGER NOT NULL,
  "risk_level" "RiskLevel" NOT NULL,
  "detected_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "fixed_at" TIMESTAMPTZ(6),
  "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "vulnerabilities_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "vulnerabilities_risk_score_check" CHECK ("risk_score" BETWEEN 0 AND 100)
);
CREATE TABLE "remediation_tasks" (
  "id" SERIAL NOT NULL,
  "vulnerability_id" INTEGER NOT NULL,
  "assignee_id" INTEGER NOT NULL,
  "status" "RemediationStatus" NOT NULL DEFAULT 'TODO',
  "priority" "TaskPriority" NOT NULL DEFAULT 'MEDIUM',
  "due_date" TIMESTAMPTZ(6),
  "comment" TEXT,
  "completed_at" TIMESTAMPTZ(6),
  "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "remediation_tasks_pkey" PRIMARY KEY ("id")
);
CREATE TABLE "reports" (
  "id" SERIAL NOT NULL,
  "title" VARCHAR(200) NOT NULL,
  "type" "ReportType" NOT NULL,
  "parameters" JSONB NOT NULL DEFAULT '{}',
  "data" JSONB NOT NULL,
  "generated_by_id" INTEGER NOT NULL,
  "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "reports_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "users_email_key" ON "users"("email");
CREATE INDEX "users_role_is_active_idx" ON "users"("role", "is_active");
CREATE INDEX "assets_owner_id_idx" ON "assets"("owner_id");
CREATE INDEX "assets_type_idx" ON "assets"("type");
CREATE INDEX "assets_environment_idx" ON "assets"("environment");
CREATE INDEX "assets_criticality_idx" ON "assets"("criticality");
CREATE INDEX "assets_name_idx" ON "assets"("name");
CREATE INDEX "scans_initiated_by_id_idx" ON "scans"("initiated_by_id");
CREATE INDEX "scans_status_created_at_idx" ON "scans"("status", "created_at");
CREATE UNIQUE INDEX "cves_cve_id_key" ON "cves"("cve_id");
CREATE INDEX "cves_severity_idx" ON "cves"("severity");
CREATE INDEX "cves_exploit_available_idx" ON "cves"("exploit_available");
CREATE INDEX "cves_cvss_score_idx" ON "cves"("cvss_score");
CREATE INDEX "cves_published_at_idx" ON "cves"("published_at");
CREATE UNIQUE INDEX "vulnerabilities_asset_id_cve_id_key" ON "vulnerabilities"("asset_id", "cve_id");
CREATE INDEX "vulnerabilities_asset_id_idx" ON "vulnerabilities"("asset_id");
CREATE INDEX "vulnerabilities_cve_id_idx" ON "vulnerabilities"("cve_id");
CREATE INDEX "vulnerabilities_scan_id_idx" ON "vulnerabilities"("scan_id");
CREATE INDEX "vulnerabilities_status_idx" ON "vulnerabilities"("status");
CREATE INDEX "vulnerabilities_risk_level_risk_score_idx" ON "vulnerabilities"("risk_level", "risk_score");
CREATE INDEX "vulnerabilities_detected_at_idx" ON "vulnerabilities"("detected_at");
CREATE INDEX "remediation_tasks_vulnerability_id_idx" ON "remediation_tasks"("vulnerability_id");
CREATE INDEX "remediation_tasks_assignee_id_idx" ON "remediation_tasks"("assignee_id");
CREATE INDEX "remediation_tasks_status_due_date_idx" ON "remediation_tasks"("status", "due_date");
CREATE INDEX "remediation_tasks_priority_idx" ON "remediation_tasks"("priority");
CREATE INDEX "reports_type_created_at_idx" ON "reports"("type", "created_at");
CREATE INDEX "reports_generated_by_id_idx" ON "reports"("generated_by_id");

ALTER TABLE "assets" ADD CONSTRAINT "assets_owner_id_fkey" FOREIGN KEY ("owner_id") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "scans" ADD CONSTRAINT "scans_initiated_by_id_fkey" FOREIGN KEY ("initiated_by_id") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "vulnerabilities" ADD CONSTRAINT "vulnerabilities_asset_id_fkey" FOREIGN KEY ("asset_id") REFERENCES "assets"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "vulnerabilities" ADD CONSTRAINT "vulnerabilities_cve_id_fkey" FOREIGN KEY ("cve_id") REFERENCES "cves"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "vulnerabilities" ADD CONSTRAINT "vulnerabilities_scan_id_fkey" FOREIGN KEY ("scan_id") REFERENCES "scans"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "remediation_tasks" ADD CONSTRAINT "remediation_tasks_vulnerability_id_fkey" FOREIGN KEY ("vulnerability_id") REFERENCES "vulnerabilities"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "remediation_tasks" ADD CONSTRAINT "remediation_tasks_assignee_id_fkey" FOREIGN KEY ("assignee_id") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "reports" ADD CONSTRAINT "reports_generated_by_id_fkey" FOREIGN KEY ("generated_by_id") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
