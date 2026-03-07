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
    return {
      source,
      target,
      path: [nodeById.get(source)],
      edges: [],
      found: true,
      ...summarizePathRisk([nodeById.get(source)])
    };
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

export async function findAttackPath(source, target) {
  const graph = await buildAttackGraph();
  return bfsShortestPath(graph, source, target);
}
