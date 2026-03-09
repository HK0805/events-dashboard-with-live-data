import cors from 'cors';
import express from 'express';
import { initDatabase } from './db/database.js';
import { runInitialCveSync } from './jobs/cveSyncJob.js';
import cveRoutes from './routes/cveRoutes.js';
import graphRoutes from './routes/graphRoutes.js';
import pathRoutes from './routes/pathRoutes.js';
import pathsRoutes from './routes/pathsRoutes.js';
import { logError, logInfo } from './utils/logger.js';

const app = express();
const port = Number(process.env.PORT) || 4000;

app.use(
  cors({
    origin(origin, callback) {
      if (!origin || /^http:\/\/localhost:\d+$/.test(origin)) {
        callback(null, true);
        return;
      }

      callback(new Error('CORS blocked: only localhost origins are allowed'));
    }
  })
);
app.use(express.json());

app.get('/health', (_req, res) => {
  res.json({ status: 'ok' });
});

app.use('/api/cves', cveRoutes);
app.use('/api/graph', graphRoutes);
app.use('/api/path', pathRoutes);
app.use('/api/paths', pathsRoutes);

async function start() {
  try {
    await initDatabase();
    logInfo('Database initialized');

    try {
      const count = await runInitialCveSync();
      logInfo(`Fetched ${count} CVEs from NVD`);
    } catch (error) {
      logError('Unable to fetch CVEs from NVD on startup', error.message || error);
    }

    app.listen(port, () => {
      logInfo(`Server running at http://localhost:${port}`);
    });
  } catch (error) {
    logError('Server startup failed', error);
    process.exit(1);
  }
}

start();
