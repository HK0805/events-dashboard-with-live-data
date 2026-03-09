import axios from 'axios';
import { all, run } from '../db/database.js';

const NVD_API_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const RESULTS_PER_PAGE = 50;
const DEFAULT_SYNC_WINDOW_DAYS = Number(process.env.CVE_SYNC_WINDOW_DAYS) || 7;
const MAX_SYNC_RESULTS = Number(process.env.CVE_SYNC_MAX_RESULTS) || 1000;

function formatNvdDate(date) {
  // NVD accepts ISO timestamp; keep millisecond precision and omit trailing timezone marker.
  return date.toISOString().replace('Z', '');
}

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
  const now = new Date();
  const startDate = new Date(now.getTime() - DEFAULT_SYNC_WINDOW_DAYS * 24 * 60 * 60 * 1000);
  const startDateIso = formatNvdDate(startDate);
  const endDateIso = formatNvdDate(now);

  let startIndex = 0;
  let totalResults = Number.POSITIVE_INFINITY;
  const fetched = [];

  while (startIndex < totalResults && fetched.length < MAX_SYNC_RESULTS) {
    const remaining = MAX_SYNC_RESULTS - fetched.length;
    const pageSize = Math.min(RESULTS_PER_PAGE, remaining);

    const response = await axios.get(NVD_API_URL, {
      params: {
        lastModStartDate: startDateIso,
        lastModEndDate: endDateIso,
        resultsPerPage: pageSize,
        startIndex
      },
      timeout: 15000,
      headers: {
        'User-Agent': 'attack-path-explorer'
      }
    });

    const pageItems = response.data?.vulnerabilities || [];
    totalResults = Number(response.data?.totalResults) || 0;

    if (pageItems.length === 0) {
      break;
    }

    fetched.push(...pageItems);
    startIndex += pageItems.length;
  }

  const uniqueByCveId = new Map();
  for (const item of fetched) {
    const cveId = item?.cve?.id;
    if (cveId) {
      uniqueByCveId.set(cveId, item);
    }
  }

  const vulnerabilities = Array.from(uniqueByCveId.values()).sort((a, b) => {
    const aDate = new Date(a?.cve?.published || 0).getTime();
    const bDate = new Date(b?.cve?.published || 0).getTime();
    return bDate - aDate;
  });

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

export async function getStoredCVEs(limit = null) {
  const query = `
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
      ORDER BY datetime(publishedAt) DESC, datetime(lastModifiedAt) DESC
  `;

  if (limit === null || Number.isNaN(Number(limit))) {
    return all(query);
  }

  return all(`${query} LIMIT ?`, [Number(limit)]);
}
