const ASSET_WEIGHTS = Object.freeze({ 1: 0.6, 2: 0.75, 3: 0.9, 4: 1, 5: 1.1 });

export function riskLevelFromScore(score) {
  if (!Number.isInteger(score) || score < 0 || score > 100) {
    throw new RangeError('Risk score must be an integer from 0 to 100');
  }
  if (score >= 90) return 'CRITICAL';
  if (score >= 70) return 'HIGH';
  if (score >= 40) return 'MEDIUM';
  return 'LOW';
}

export function calculateRisk({ cvssScore, criticality, exploitAvailable }) {
  const score = Number(cvssScore);
  if (!Number.isFinite(score) || score < 0 || score > 10) {
    throw new RangeError('CVSS score must be a number from 0 to 10');
  }
  const assetWeight = ASSET_WEIGHTS[criticality];
  if (!assetWeight)
    throw new RangeError('Criticality must be an integer from 1 to 5');
  if (typeof exploitAvailable !== 'boolean') {
    throw new TypeError('exploitAvailable must be a boolean');
  }

  const riskScore = Math.min(
    100,
    Math.round(score * 10 * assetWeight * (exploitAvailable ? 1.2 : 1)),
  );
  return { riskScore, riskLevel: riskLevelFromScore(riskScore) };
}

export function severityFromCvss(cvssScore) {
  const score = Number(cvssScore);
  if (!Number.isFinite(score) || score < 0 || score > 10) {
    throw new RangeError('CVSS score must be a number from 0 to 10');
  }
  if (score === 0) return 'NONE';
  if (score < 4) return 'LOW';
  if (score < 7) return 'MEDIUM';
  if (score < 9) return 'HIGH';
  return 'CRITICAL';
}
