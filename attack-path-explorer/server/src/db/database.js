import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import sqlite3 from 'sqlite3';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const dataDir = path.resolve(__dirname, '../../data');

fs.mkdirSync(dataDir, { recursive: true });

const dbPath = path.join(dataDir, 'attack-path-explorer.db');
const db = new sqlite3.Database(dbPath);

export function run(query, params = []) {
  return new Promise((resolve, reject) => {
    db.run(query, params, function onRun(err) {
      if (err) {
        reject(err);
        return;
      }
      resolve(this);
    });
  });
}

export function all(query, params = []) {
  return new Promise((resolve, reject) => {
    db.all(query, params, (err, rows) => {
      if (err) {
        reject(err);
        return;
      }
      resolve(rows);
    });
  });
}

export async function initDatabase() {
  await run(`
    CREATE TABLE IF NOT EXISTS cves (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      cveId TEXT NOT NULL UNIQUE,
      description TEXT,
      severity TEXT,
      publishedAt TEXT,
      lastModifiedAt TEXT,
      attackVector TEXT,
      privilegesRequired TEXT,
      rawJson TEXT
    )
  `);
}
