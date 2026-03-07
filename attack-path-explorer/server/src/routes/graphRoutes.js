import { Router } from 'express';
import { buildAttackGraph } from '../services/graphService.js';

const router = Router();

router.get('/', async (_req, res) => {
  try {
    const graph = await buildAttackGraph();
    res.json(graph);
  } catch (_error) {
    res.status(500).json({ error: 'Failed to build graph' });
  }
});

export default router;
