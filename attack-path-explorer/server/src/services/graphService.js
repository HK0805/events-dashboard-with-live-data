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
const ASSET_KEYWORDS = [
  {
    asset: 'web-server',
    keywords: ['web', 'server', 'http', 'apache', 'nginx', 'iis', 'tomcat']
  },
  {
    asset: 'app-server',
    keywords: [
      'app',
      'framework',
      'node',
      'java',
      'spring',
      'django',
      'flask',
      'rails',
      'express'
    ]
  },
  {
    asset: 'db-server',
    keywords: [
      'sql',
      'mysql',
      'postgresql',
      'postgres',
      'mongodb',
      'redis',
      'elasticsearch',
      'oracle'
    ]
  },
  {
    asset: 'database',
    keywords: ['database']
  },
  {
    asset: 'admin-workstation',
    keywords: ['admin', 'workstation', 'windows', 'desktop', 'browser', 'outlook', 'office']
  }
];

function normalizeSeverity(value) {
  return (value || 'UNKNOWN').toUpperCase();
}

function normalizeAttackVector(value) {
  return (value || 'UNKNOWN').toUpperCase();
}

function explainNode(node) {
  if (node.type === 'entry') {
    return 'Represents the attacker starting point.';
  }

  if (node.type === 'privilege') {
    return 'Represents gained foothold or privilege escalation in the attack chain.';
  }

  if (node.type === 'data') {
    return 'Represents the final sensitive target in this attack scenario.';
  }

  if (node.type === 'asset') {
    return 'Represents a reachable system that can be affected in the attack chain.';
  }

  if (node.type === 'vulnerability') {
    return `Exploitable ${node.severity || 'UNKNOWN'} vulnerability via ${node.attackVector || 'UNKNOWN'} vector; mapped to ${node.mappedAsset || 'unknown asset'} with risk score ${node.riskScore ?? 0}.`;
  }

  return 'Represents an element in the modeled attack chain.';
}

function explainEdge(label) {
  switch (label) {
    case 'network exploit':
      return 'Remote exploitation attempt from the internet.';
    case 'targets':
      return 'The vulnerability affects the connected asset.';
    case 'compromise':
      return 'Attacker gains foothold on the next stage.';
    case 'pivot':
      return 'Attacker moves laterally to another system.';
    case 'reach':
      return 'Attacker can access a downstream system.';
    case 'access':
      return 'Attacker reaches sensitive data.';
    default:
      return 'Represents a possible transition in the attack chain.';
  }
}

function createGraphBuilder() {
  const nodeMap = new Map();
  const edgeMap = new Map();

  function addNode(node) {
    if (!nodeMap.has(node.id)) {
      nodeMap.set(node.id, {
        ...node,
        explanation: node.explanation || explainNode(node)
      });
    }
  }

  function addEdge(source, target, label) {
    const id = `${source}->${target}`;
    if (!edgeMap.has(id)) {
      edgeMap.set(id, {
        id,
        source,
        target,
        label,
        explanation: explainEdge(label)
      });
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

function mapCveToAsset(description) {
  const normalizedDescription = (description || '').toLowerCase();

  for (const rule of ASSET_KEYWORDS) {
    if (rule.keywords.some((keyword) => normalizedDescription.includes(keyword))) {
      return rule.asset;
    }
  }

  return 'web-server';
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
    const mappedAsset = mapCveToAsset(cve.description);

    graph.addNode({
      id: vulnerabilityNodeId,
      label: `${cve.cveId} (${severity})`,
      type: 'vulnerability',
      riskScore,
      mappedAsset,
      severity,
      attackVector,
      privilegesRequired: cve.privilegesRequired || 'UNKNOWN',
      cveDescription: cve.description || 'No description available'
    });

    graph.addEdge('internet', vulnerabilityNodeId, 'network exploit');
    graph.addEdge(vulnerabilityNodeId, mappedAsset, 'targets');
  }

  graph.addEdge('web-server', 'initial-access', 'compromise');
  graph.addEdge('admin-workstation', 'initial-access', 'phishing compromise');
  graph.addEdge('initial-access', 'app-server', 'pivot');
  graph.addEdge('app-server', 'database', 'reach');
  graph.addEdge('db-server', 'database', 'data channel');
  graph.addEdge('database', 'sensitive-records', 'access');

  return graph.toGraph();
}
