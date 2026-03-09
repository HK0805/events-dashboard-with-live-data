import { useMemo } from 'react';
import dagre from '@dagrejs/dagre';
import ReactFlow, { Background, Controls } from 'reactflow';
import 'reactflow/dist/style.css';

const MAX_VULNERABILITIES_IN_FULL_GRAPH = 8;
const DAGRE_NODE_DIMENSIONS = {
  entry: { width: 240, height: 78 },
  'vuln-group': { width: 270, height: 82 },
  'vuln-overflow': { width: 240, height: 72 },
  vulnerability: { width: 255, height: 100 },
  asset: { width: 220, height: 78 },
  privilege: { width: 220, height: 78 },
  data: { width: 240, height: 78 },
  default: { width: 220, height: 78 }
};

function nodeStyleByType(type) {
  switch (type) {
    case 'entry':
      return {
        background: '#10233f',
        border: '1px solid rgba(96, 165, 250, 0.72)',
        color: '#f8fbff'
      };
    case 'vuln-group':
      return {
        background: '#141f33',
        border: '1px solid rgba(78, 95, 129, 0.7)',
        color: '#dbe7ff'
      };
    case 'vulnerability':
      return {
        background: '#3b1824',
        border: '1px solid rgba(251, 113, 133, 0.65)',
        color: '#ffe7ec'
      };
    case 'vuln-overflow':
      return {
        background: '#2b1d24',
        border: '1px dashed rgba(244, 114, 182, 0.6)',
        color: '#fbd3e0'
      };
    case 'asset':
      return {
        background: '#281a3f',
        border: '1px solid rgba(167, 139, 250, 0.62)',
        color: '#f4eeff'
      };
    case 'privilege':
      return {
        background: '#3c2a0c',
        border: '1px solid rgba(251, 191, 36, 0.64)',
        color: '#fff2cc'
      };
    case 'data':
      return {
        background: '#102c28',
        border: '1px solid rgba(52, 211, 153, 0.58)',
        color: '#dcfff5',
        fontWeight: 700
      };
    default:
      return {
        background: '#141d2f',
        border: '1px solid rgba(118, 138, 175, 0.4)',
        color: '#e2e8f0'
      };
  }
}

function edgeBaseStyle(isHighlighted, hasPathHighlight) {
  if (isHighlighted) {
    return {
      stroke: '#46d7ff',
      strokeWidth: 3,
      opacity: 1,
      filter: 'drop-shadow(0 0 5px rgba(70, 215, 255, 0.35))'
    };
  }

  if (hasPathHighlight) {
    return {
      stroke: '#4b5f7f',
      strokeWidth: 1.2,
      opacity: 0.32
    };
  }

  return {
    stroke: '#5c6f90',
    strokeWidth: 1.5,
    opacity: 0.7
  };
}

function getNodeDimension(type) {
  return DAGRE_NODE_DIMENSIONS[type] || DAGRE_NODE_DIMENSIONS.default;
}

function applyDagreLayout(rawNodes, rawEdges) {
  const dagreGraph = new dagre.graphlib.Graph();
  dagreGraph.setDefaultEdgeLabel(() => ({}));
  dagreGraph.setGraph({
    rankdir: 'LR',
    nodesep: 48,
    ranksep: 92,
    marginx: 24,
    marginy: 24
  });

  for (const node of rawNodes) {
    const { width, height } = getNodeDimension(node.type);
    dagreGraph.setNode(node.id, { width, height });
  }

  for (const edge of rawEdges) {
    dagreGraph.setEdge(edge.source, edge.target);
  }

  dagre.layout(dagreGraph);

  return rawNodes.map((node) => {
    const dagreNode = dagreGraph.node(node.id);
    const { width, height } = getNodeDimension(node.type);

    return {
      ...node,
      width,
      height,
      position: {
        x: dagreNode.x - width / 2,
        y: dagreNode.y - height / 2
      }
    };
  });
}

function buildDisplayGraph(graph, highlightedNodeIds, focusedPathOnly, selectedPath) {
  const nodeById = new Map(graph.nodes.map((node) => [node.id, node]));
  const vulnerabilityNodes = graph.nodes.filter((node) => node.type === 'vulnerability');

  if (focusedPathOnly && Array.isArray(selectedPath?.path) && selectedPath.path.length > 0) {
    const seenNodes = new Set();
    const nodes = selectedPath.path.filter((node) => {
      if (!node?.id || seenNodes.has(node.id)) {
        return false;
      }
      seenNodes.add(node.id);
      return true;
    });
    const edges = Array.isArray(selectedPath?.edges) ? selectedPath.edges : [];
    return { nodes, edges, remappedEdgeHighlights: null };
  }

  const highlightedVulnerabilityIds = new Set(
    highlightedNodeIds
      .map((id) => nodeById.get(id))
      .filter((node) => node?.type === 'vulnerability')
      .map((node) => node.id)
  );

  const sortedVulns = [...vulnerabilityNodes].sort((a, b) => {
    const riskDiff = (b.riskScore || 0) - (a.riskScore || 0);
    if (riskDiff !== 0) {
      return riskDiff;
    }
    return a.label.localeCompare(b.label);
  });

  const topVulns = sortedVulns.slice(0, MAX_VULNERABILITIES_IN_FULL_GRAPH);
  const visibleVulnIds = new Set(topVulns.map((node) => node.id));

  for (const id of highlightedVulnerabilityIds) {
    visibleVulnIds.add(id);
  }

  const visibleVulnerabilities = sortedVulns.filter((node) => visibleVulnIds.has(node.id));
  const hiddenVulnerabilities = sortedVulns.filter((node) => !visibleVulnIds.has(node.id));

  const nonVulnerabilityNodes = graph.nodes.filter((node) => node.type !== 'vulnerability');

  const groupingNode = {
    id: 'entry-vulnerabilities-group',
    type: 'vuln-group',
    label: `Entry Vulnerabilities (${vulnerabilityNodes.length})`,
    explanation: 'Aggregates all external entry-point vulnerabilities.'
  };

  const overflowNode = hiddenVulnerabilities.length > 0
    ? {
        id: 'entry-vulnerabilities-overflow',
        type: 'vuln-overflow',
        label: `+ ${hiddenVulnerabilities.length} more vulnerabilities`,
        explanation: 'Additional vulnerabilities are collapsed in this view.'
      }
    : null;

  const nodes = [...nonVulnerabilityNodes, groupingNode, ...visibleVulnerabilities];
  if (overflowNode) {
    nodes.push(overflowNode);
  }

  const edges = [];

  edges.push({
    id: 'internet->entry-vulnerabilities-group',
    source: 'internet',
    target: 'entry-vulnerabilities-group',
    label: 'entry set',
    explanation: 'External attack surface represented as grouped entry vulnerabilities.'
  });

  for (const vuln of visibleVulnerabilities) {
    edges.push({
      id: `entry-vulnerabilities-group->${vuln.id}`,
      source: 'entry-vulnerabilities-group',
      target: vuln.id,
      label: 'contains',
      explanation: 'This vulnerability is included in the visible entry set.'
    });
  }

  const vulnToAssetEdges = graph.edges.filter(
    (edge) => nodeById.get(edge.source)?.type === 'vulnerability' && nodeById.has(edge.target)
  );

  for (const edge of vulnToAssetEdges) {
    if (visibleVulnIds.has(edge.source)) {
      edges.push(edge);
    }
  }

  if (overflowNode) {
    edges.push({
      id: 'entry-vulnerabilities-group->entry-vulnerabilities-overflow',
      source: 'entry-vulnerabilities-group',
      target: 'entry-vulnerabilities-overflow',
      label: 'collapsed',
      explanation: 'Additional lower-priority vulnerabilities are collapsed for readability.'
    });

    const hiddenAssetCounts = new Map();
    for (const edge of vulnToAssetEdges) {
      if (!visibleVulnIds.has(edge.source)) {
        hiddenAssetCounts.set(edge.target, (hiddenAssetCounts.get(edge.target) || 0) + 1);
      }
    }

    for (const [assetId, count] of hiddenAssetCounts.entries()) {
      edges.push({
        id: `entry-vulnerabilities-overflow->${assetId}`,
        source: 'entry-vulnerabilities-overflow',
        target: assetId,
        label: `${count} hidden`,
        explanation: `Represents ${count} hidden vulnerabilities mapped to this asset.`
      });
    }
  }

  const infrastructureEdges = graph.edges.filter((edge) => {
    const sourceType = nodeById.get(edge.source)?.type;
    const targetType = nodeById.get(edge.target)?.type;
    return sourceType !== 'vulnerability' && targetType !== 'vulnerability';
  });

  edges.push(...infrastructureEdges);

  const remappedEdgeHighlights = new Set();
  if (highlightedVulnerabilityIds.size > 0) {
    remappedEdgeHighlights.add('internet->entry-vulnerabilities-group');
    for (const vulnId of highlightedVulnerabilityIds) {
      remappedEdgeHighlights.add(`entry-vulnerabilities-group->${vulnId}`);
    }
  }

  return { nodes, edges, remappedEdgeHighlights };
}

export default function GraphView({
  graph,
  highlightedNodeIds = [],
  highlightedEdgeIds = [],
  focusedPathOnly = false,
  selectedPath = null,
  onNodeSelect = null
}) {
  const displayGraph = useMemo(
    () => buildDisplayGraph(graph, highlightedNodeIds, focusedPathOnly, selectedPath),
    [graph, highlightedNodeIds, focusedPathOnly, selectedPath]
  );

  const nodeLookup = useMemo(
    () => new Map(displayGraph.nodes.map((node) => [node.id, node])),
    [displayGraph.nodes]
  );

  const highlightedNodes = useMemo(() => {
    const set = new Set(highlightedNodeIds);
    if (!focusedPathOnly && highlightedNodeIds.length > 0) {
      set.add('entry-vulnerabilities-group');
    }
    return set;
  }, [highlightedNodeIds, focusedPathOnly]);

  const highlightedEdges = useMemo(() => {
    const set = new Set(highlightedEdgeIds);
    if (displayGraph.remappedEdgeHighlights) {
      for (const id of displayGraph.remappedEdgeHighlights) {
        set.add(id);
      }
    }
    return set;
  }, [highlightedEdgeIds, displayGraph.remappedEdgeHighlights]);

  const hasPathHighlight = highlightedNodes.size > 0;

  const nodes = useMemo(() => {
    const rawNodes = displayGraph.nodes.map((node) => {
      const isHighlighted = highlightedNodes.has(node.id);
      const riskPart =
        node.type === 'vulnerability' && typeof node.riskScore === 'number'
          ? ` | Risk ${node.riskScore}`
          : '';
      const severityPart =
        node.type === 'vulnerability' && node.severity
          ? ` (${node.severity})`
          : '';

      return {
        ...node,
        data: { label: `${node.label}${severityPart}${riskPart}` },
        style: {
          ...nodeStyleByType(node.type),
          borderRadius: 12,
          padding: 10,
          fontSize: 12,
          lineHeight: 1.35,
          borderWidth: isHighlighted ? 3 : 1.2,
          borderColor: isHighlighted ? '#46d7ff' : undefined,
          boxShadow: isHighlighted
            ? '0 0 0 2px rgba(70, 215, 255, 0.2), 0 8px 18px rgba(9, 15, 29, 0.45)'
            : '0 6px 14px rgba(8, 12, 23, 0.3)'
        }
      };
    });

    return applyDagreLayout(rawNodes, displayGraph.edges);
  }, [displayGraph.nodes, displayGraph.edges, highlightedNodes]);

  const edges = useMemo(
    () =>
      displayGraph.edges.map((edge) => {
        const isHighlighted = highlightedEdges.has(edge.id);

        return {
          id: edge.id,
          source: edge.source,
          target: edge.target,
          label: edge.label,
          type: 'smoothstep',
          animated: isHighlighted,
          style: edgeBaseStyle(isHighlighted, hasPathHighlight),
          labelStyle: { fontSize: 11, fill: '#dce8ff', fontWeight: 500 },
          labelBgPadding: [7, 3],
          labelBgBorderRadius: 8,
          labelBgStyle: {
            fill: 'rgba(8, 13, 24, 0.92)',
            fillOpacity: 1,
            stroke: 'rgba(78, 101, 139, 0.72)',
            strokeWidth: 1
          }
        };
      }),
    [displayGraph.edges, highlightedEdges, hasPathHighlight]
  );

  function handleNodeClick(_event, node) {
    if (!onNodeSelect) {
      return;
    }

    const selected = nodeLookup.get(node.id);
    if (selected) {
      onNodeSelect(selected);
    }
  }

  return (
    <div className="panel mt-4 h-[680px] overflow-hidden p-2">
      <ReactFlow
        fitView
        defaultViewport={{ x: 0, y: 0, zoom: 0.8 }}
        nodes={nodes}
        edges={edges}
        onNodeClick={handleNodeClick}
        minZoom={0.3}
        maxZoom={1.8}
      >
        <Background color="#23334f" gap={22} />
        <Controls />
      </ReactFlow>
    </div>
  );
}
