import { buildAttackGraph } from './graphService.js';
import { summarizePathRisk } from './riskService.js';

function buildAdjacency(edges) {
  const adjacency = new Map();

  for (const edge of edges) {
    if (!adjacency.has(edge.source)) {
      adjacency.set(edge.source, []);
    }
    adjacency.get(edge.source).push(edge);
  }

  return adjacency;
}

function buildPathResult(source, target, nodePath, edgePath) {
  const riskSummary = summarizePathRisk(nodePath);
  return {
    source,
    target,
    path: nodePath,
    edges: edgePath,
    found: true,
    ...riskSummary
  };
}

function bfsShortestPath(graph, source, target) {
  const nodeById = new Map(graph.nodes.map((node) => [node.id, node]));

  if (!nodeById.has(source) || !nodeById.has(target)) {
    return {
      source,
      target,
      path: [],
      edges: [],
      found: false,
      message: 'No path found',
      vulnerabilityRiskScores: [],
      totalRiskScore: 0,
      averageRiskScore: 0
    };
  }

  if (source === target) {
    return buildPathResult(source, target, [nodeById.get(source)], []);
  }

  const adjacency = buildAdjacency(graph.edges);
  const visited = new Set([source]);
  const queue = [source];
  const previousNode = new Map();
  const previousEdge = new Map();

  while (queue.length > 0) {
    const current = queue.shift();
    const outgoingEdges = adjacency.get(current) || [];

    for (const edge of outgoingEdges) {
      const next = edge.target;
      if (visited.has(next)) {
        continue;
      }

      visited.add(next);
      previousNode.set(next, current);
      previousEdge.set(next, edge);

      if (next === target) {
        queue.length = 0;
        break;
      }

      queue.push(next);
    }
  }

  if (!previousNode.has(target)) {
    return {
      source,
      target,
      path: [],
      edges: [],
      found: false,
      message: 'No path found',
      vulnerabilityRiskScores: [],
      totalRiskScore: 0,
      averageRiskScore: 0
    };
  }

  const edgePath = [];
  const nodePath = [];
  let cursor = target;

  nodePath.push(nodeById.get(cursor));
  while (cursor !== source) {
    const edge = previousEdge.get(cursor);
    edgePath.push(edge);

    const parent = previousNode.get(cursor);
    nodePath.push(nodeById.get(parent));
    cursor = parent;
  }

  edgePath.reverse();
  nodePath.reverse();

  return buildPathResult(source, target, nodePath, edgePath);
}

export async function findAttackPath(source, target) {
  const graph = await buildAttackGraph();
  return bfsShortestPath(graph, source, target);
}

export async function findAttackPaths(source, target, limit = 3) {
  const graph = await buildAttackGraph();
  const nodeById = new Map(graph.nodes.map((node) => [node.id, node]));

  if (!nodeById.has(source) || !nodeById.has(target)) {
    return {
      source,
      target,
      paths: [],
      message: 'No paths found'
    };
  }

  const safeLimit = Number.isFinite(Number(limit)) ? Math.max(1, Math.floor(Number(limit))) : 3;
  const adjacency = buildAdjacency(graph.edges);
  const maxDepth = Math.max(4, Math.min(graph.nodes.length + 2, 16));
  const queue = [{ nodeId: source, nodePath: [source], edgePath: [] }];
  const collectedPaths = [];
  const uniquePathSignatures = new Set();

  while (queue.length > 0 && collectedPaths.length < safeLimit) {
    const current = queue.shift();

    if (current.nodeId === target) {
      const signature = current.nodePath.join('>');
      if (!uniquePathSignatures.has(signature)) {
        uniquePathSignatures.add(signature);
        const resolvedNodePath = current.nodePath.map((id) => nodeById.get(id)).filter(Boolean);
        collectedPaths.push(buildPathResult(source, target, resolvedNodePath, current.edgePath));
      }
      continue;
    }

    if (current.nodePath.length > maxDepth) {
      continue;
    }

    const outgoingEdges = adjacency.get(current.nodeId) || [];
    for (const edge of outgoingEdges) {
      if (current.nodePath.includes(edge.target)) {
        continue;
      }

      queue.push({
        nodeId: edge.target,
        nodePath: [...current.nodePath, edge.target],
        edgePath: [...current.edgePath, edge]
      });
    }
  }

  const paths = collectedPaths.sort((a, b) => {
    if (b.totalRiskScore !== a.totalRiskScore) {
      return b.totalRiskScore - a.totalRiskScore;
    }
    return a.path.length - b.path.length;
  });

  return {
    source,
    target,
    paths
  };
}
