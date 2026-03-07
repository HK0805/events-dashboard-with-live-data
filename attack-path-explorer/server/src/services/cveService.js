import axios from 'axios';
import { all, run } from '../db/database.js';

const NVD_API_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=20';

function pickEnglishDescription(descriptions = []) {
  const english = descriptions.find((item) => item.lang === 'en');
  return english?.value || 'No description available';
}

function pickCvssMetric(metrics = {}) {
  return (
    metrics.cvssMetricV31?.[0] ||
    metrics.cvssMetricV30?.[0] ||
    metrics.cvssMetricV2?.[0] ||
    null
  );
}

export async function fetchRecentCVEs() {
  const response = await axios.get(NVD_API_URL, {
    timeout: 15000,
    headers: {
      'User-Agent': 'attack-path-explorer'
    }
  });

  const vulnerabilities = response.data?.vulnerabilities || [];

  for (const entry of vulnerabilities) {
    const cve = entry.cve;
    const metric = pickCvssMetric(cve.metrics);
    const cvssData = metric?.cvssData || {};

    await run(
      `
      INSERT INTO cves (
        cveId, description, severity, publishedAt, lastModifiedAt, attackVector, privilegesRequired, rawJson
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(cveId) DO UPDATE SET
        description = excluded.description,
        severity = excluded.severity,
        publishedAt = excluded.publishedAt,
        lastModifiedAt = excluded.lastModifiedAt,
        attackVector = excluded.attackVector,
        privilegesRequired = excluded.privilegesRequired,
        rawJson = excluded.rawJson
    `,
      [
        cve.id,
        pickEnglishDescription(cve.descriptions),
        cvssData.baseSeverity || metric?.baseSeverity || 'UNKNOWN',
        cve.published || null,
        cve.lastModified || null,
        cvssData.attackVector || cvssData.accessVector || 'UNKNOWN',
        cvssData.privilegesRequired || 'UNKNOWN',
        JSON.stringify(cve)
      ]
    );
  }

  return vulnerabilities.length;
}

export async function getStoredCVEs() {
  return all(
    `
      SELECT
        id,
        cveId,
        description,
        severity,
        publishedAt,
        lastModifiedAt,
        attackVector,
        privilegesRequired,
        rawJson
      FROM cves
      ORDER BY datetime(publishedAt) DESC
    `
  );
}
