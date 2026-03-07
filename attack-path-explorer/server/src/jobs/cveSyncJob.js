import { fetchRecentCVEs } from '../services/cveService.js';

export async function runInitialCveSync() {
  return fetchRecentCVEs();
}
