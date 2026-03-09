import { Router } from 'express';
import { findAttackPaths } from '../services/pathService.js';

const router = Router();

router.get('/', async (req, res) => {
  const source = req.query.source;
  const target = req.query.target;
  const requestedLimit = Number(req.query.limit);
  const limit = Number.isFinite(requestedLimit) && requestedLimit > 0
    ? Math.min(Math.floor(requestedLimit), 20)
    : 3;

  if (!source || !target) {
    res.status(400).json({
      source: source || '',
      target: target || '',
      paths: [],
      message: 'source and target query parameters are required'
    });
    return;
  }

  try {
    const result = await findAttackPaths(source, target, limit);
    res.json(result);
  } catch (_error) {
    res.status(500).json({
      source,
      target,
      paths: [],
      message: 'Failed to compute paths'
    });
  }
});

export default router;
