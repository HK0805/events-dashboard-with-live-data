import { Router } from 'express';
import { findAttackPath } from '../services/pathService.js';

const router = Router();

router.get('/', async (req, res) => {
  const source = req.query.source;
  const target = req.query.target;

  if (!source || !target) {
    res.status(400).json({
      source: source || '',
      target: target || '',
      path: [],
      edges: [],
      found: false,
      message: 'source and target query parameters are required',
      vulnerabilityRiskScores: [],
      totalRiskScore: 0,
      averageRiskScore: 0
    });
    return;
  }

  try {
    const result = await findAttackPath(source, target);
    res.json(result);
  } catch (_error) {
    res.status(500).json({
      source,
      target,
      path: [],
      edges: [],
      found: false,
      message: 'Failed to compute path',
      vulnerabilityRiskScores: [],
      totalRiskScore: 0,
      averageRiskScore: 0
    });
  }
});

export default router;
