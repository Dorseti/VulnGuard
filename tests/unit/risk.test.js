import { describe, expect, test } from '@jest/globals';
import {
  calculateRisk,
  riskLevelFromScore,
  severityFromCvss,
} from '../../src/utils/risk.js';

describe('calculateRisk', () => {
  test('applies asset criticality and exploit multipliers with a 100 point cap', () => {
    expect(
      calculateRisk({ cvssScore: 10, criticality: 5, exploitAvailable: true }),
    ).toEqual({ riskScore: 100, riskLevel: 'CRITICAL' });
    expect(
      calculateRisk({
        cvssScore: 8.8,
        criticality: 4,
        exploitAvailable: false,
      }),
    ).toEqual({ riskScore: 88, riskLevel: 'HIGH' });
    expect(
      calculateRisk({
        cvssScore: 5.9,
        criticality: 1,
        exploitAvailable: false,
      }),
    ).toEqual({ riskScore: 35, riskLevel: 'LOW' });
  });

  test('classifies exact risk thresholds', () => {
    expect(riskLevelFromScore(39)).toBe('LOW');
    expect(riskLevelFromScore(40)).toBe('MEDIUM');
    expect(riskLevelFromScore(70)).toBe('HIGH');
    expect(riskLevelFromScore(90)).toBe('CRITICAL');
  });

  test('rejects out-of-range scores and criticalities', () => {
    expect(() =>
      calculateRisk({
        cvssScore: 10.1,
        criticality: 3,
        exploitAvailable: false,
      }),
    ).toThrow(RangeError);
    expect(() =>
      calculateRisk({ cvssScore: 9, criticality: 6, exploitAvailable: false }),
    ).toThrow(RangeError);
    expect(() => riskLevelFromScore(101)).toThrow(RangeError);
  });

  test('maps CVSS scores to the standard severity bands', () => {
    expect([0, 0.1, 4, 7, 9, 10].map(severityFromCvss)).toEqual([
      'NONE',
      'LOW',
      'MEDIUM',
      'HIGH',
      'CRITICAL',
      'CRITICAL',
    ]);
  });
});
