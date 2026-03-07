import { Router } from 'express';
import { getStoredCVEs } from '../services/cveService.js';

const router = Router();

router.get('/', async (_req, res) => {
  try {
    const cves = await getStoredCVEs();
    res.json(cves);
  } catch (error) {
    res.status(500).json({ error: 'Failed to load CVEs' });
  }
});

export default router;
