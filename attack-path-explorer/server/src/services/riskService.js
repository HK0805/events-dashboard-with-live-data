const SEVERITY_BASE_SCORE = {
  CRITICAL: 9,
  HIGH: 7,
  MEDIUM: 4,
  LOW: 2,
  UNKNOWN: 1
};

function normalize(value, fallback = 'UNKNOWN') {
  return (value || fallback).toUpperCase();
}

function clampScore(score) {
  if (score < 0) {
    return 0;
  }

  if (score > 10) {
    return 10;
  }

  return score;
}

export function computeVulnerabilityRiskScore({ severity, attackVector, privilegesRequired }) {
  const normalizedSeverity = normalize(severity);
  const normalizedAttackVector = normalize(attackVector);
  const normalizedPrivilegesRequired = normalize(privilegesRequired);

  let score = SEVERITY_BASE_SCORE[normalizedSeverity] ?? SEVERITY_BASE_SCORE.UNKNOWN;

  if (normalizedAttackVector === 'NETWORK') {
    score += 2;
  }

  if (normalizedPrivilegesRequired === 'NONE' || normalizedPrivilegesRequired === 'LOW') {
    score += 1;
  }

  return clampScore(score);
}

export function summarizePathRisk(pathNodes = []) {
  const vulnerabilityRiskScores = pathNodes
    .filter((node) => node.type === 'vulnerability')
    .map((node) => ({
      id: node.id,
      label: node.label,
      riskScore: Number(node.riskScore) || 0
    }));

  const totalRiskScore = vulnerabilityRiskScores.reduce((sum, node) => sum + node.riskScore, 0);
  const averageRiskScore =
    vulnerabilityRiskScores.length > 0 ? Number((totalRiskScore / vulnerabilityRiskScores.length).toFixed(2)) : 0;

  return {
    vulnerabilityRiskScores,
    totalRiskScore,
    averageRiskScore
  };
}
