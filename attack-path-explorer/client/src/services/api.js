const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:4000';

async function parseJson(response) {
  if (!response.ok) {
    throw new Error(`Request failed with status ${response.status}`);
  }

  return response.json();
}

export async function getHealth() {
  const response = await fetch(`${API_BASE_URL}/health`);
  return parseJson(response);
}

export async function getCVEs() {
  const response = await fetch(`${API_BASE_URL}/api/cves`);
  return parseJson(response);
}

export async function getGraph() {
  const response = await fetch(`${API_BASE_URL}/api/graph`);
  return parseJson(response);
}

export async function getPath(source, target) {
  const params = new URLSearchParams({ source, target });
  const response = await fetch(`${API_BASE_URL}/api/path?${params.toString()}`);
  return parseJson(response);
}

export async function getPaths(source, target, limit = 5) {
  const params = new URLSearchParams({ source, target, limit: String(limit) });
  const response = await fetch(`${API_BASE_URL}/api/paths?${params.toString()}`);
  return parseJson(response);
}
