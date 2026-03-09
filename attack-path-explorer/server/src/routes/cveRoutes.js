import { Router } from 'express';
import { getStoredCVEs } from '../services/cveService.js';

const router = Router();

router.get('/', async (req, res) => {
  const requestedLimit = Number(req.query.limit);
  const limit = Number.isFinite(requestedLimit) && requestedLimit > 0
    ? Math.min(Math.floor(requestedLimit), 200)
    : 50;

  try {
    const cves = await getStoredCVEs(limit);
    res.json(cves);
  } catch (error) {
    res.status(500).json({ error: 'Failed to load CVEs' });
  }
});

export default router;
