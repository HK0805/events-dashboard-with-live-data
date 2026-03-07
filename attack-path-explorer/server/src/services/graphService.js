import { getStoredCVEs } from './cveService.js';
import { computeVulnerabilityRiskScore } from './riskService.js';

const STATIC_ENVIRONMENT_NODES = [
  { id: 'internet', label: 'Internet', type: 'entry' },
  { id: 'web-server', label: 'Web Server', type: 'asset' },
  { id: 'app-server', label: 'App Server', type: 'asset' },
  { id: 'db-server', label: 'DB Server', type: 'asset' },
  { id: 'admin-workstation', label: 'Admin Workstation', type: 'asset' },
  { id: 'database', label: 'Database', type: 'asset' },
  { id: 'sensitive-records', label: 'Sensitive Records', type: 'data' },
  { id: 'initial-access', label: 'Initial Access', type: 'privilege' }
];

const INCLUDED_SEVERITIES = new Set(['HIGH', 'CRITICAL']);

function normalizeSeverity(value) {
  return (value || 'UNKNOWN').toUpperCase();
}

function normalizeAttackVector(value) {
  return (value || 'UNKNOWN').toUpperCase();
}

function createGraphBuilder() {
  const nodeMap = new Map();
  const edgeMap = new Map();

  function addNode(node) {
    if (!nodeMap.has(node.id)) {
      nodeMap.set(node.id, node);
    }
  }

  function addEdge(source, target, label) {
    const id = `${source}->${target}`;
    if (!edgeMap.has(id)) {
      edgeMap.set(id, { id, source, target, label });
    }
  }

  return {
    addNode,
    addEdge,
    toGraph() {
      return {
        nodes: Array.from(nodeMap.values()),
        edges: Array.from(edgeMap.values())
      };
    }
  };
}

export async function buildAttackGraph() {
  const cves = await getStoredCVEs();
  const graph = createGraphBuilder();

  for (const node of STATIC_ENVIRONMENT_NODES) {
    graph.addNode(node);
  }

  for (const cve of cves) {
    const severity = normalizeSeverity(cve.severity);
    const attackVector = normalizeAttackVector(cve.attackVector);

    if (!INCLUDED_SEVERITIES.has(severity) || attackVector !== 'NETWORK') {
      continue;
    }

    const vulnerabilityNodeId = `vuln-${cve.cveId}`;
    const riskScore = computeVulnerabilityRiskScore({
      severity: cve.severity,
      attackVector: cve.attackVector,
      privilegesRequired: cve.privilegesRequired
    });

    graph.addNode({
      id: vulnerabilityNodeId,
      label: `${cve.cveId} (${severity})`,
      type: 'vulnerability',
      riskScore
    });

    graph.addEdge('internet', vulnerabilityNodeId, 'network exploit');
    graph.addEdge(vulnerabilityNodeId, 'web-server', 'targets');
  }

  graph.addEdge('web-server', 'initial-access', 'compromise');
  graph.addEdge('initial-access', 'app-server', 'pivot');
  graph.addEdge('app-server', 'database', 'reach');
  graph.addEdge('database', 'sensitive-records', 'access');

  return graph.toGraph();
}
