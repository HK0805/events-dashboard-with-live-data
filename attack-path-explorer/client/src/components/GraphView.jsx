import { useMemo } from 'react';
import ReactFlow, { Background, Controls } from 'reactflow';
import 'reactflow/dist/style.css';

const BASE_POSITIONS = {
  internet: { x: 0, y: 180 },
  'web-server': { x: 300, y: 180 },
  'initial-access': { x: 550, y: 180 },
  'app-server': { x: 800, y: 180 },
  database: { x: 1050, y: 180 },
  'sensitive-records': { x: 1300, y: 180 },
  'db-server': { x: 1050, y: 30 },
  'admin-workstation': { x: 550, y: 30 }
};

function nodeStyleByType(type) {
  switch (type) {
    case 'entry':
      return { background: '#dbeafe', border: '1px solid #60a5fa' };
    case 'asset':
      return { background: '#f1f5f9', border: '1px solid #94a3b8' };
    case 'vulnerability':
      return { background: '#fee2e2', border: '1px solid #f87171' };
    case 'privilege':
      return { background: '#fef9c3', border: '1px solid #facc15' };
    case 'data':
      return { background: '#dcfce7', border: '1px solid #4ade80' };
    default:
      return { background: '#ffffff', border: '1px solid #cbd5e1' };
  }
}

export default function GraphView({ graph, highlightedNodeIds = [], highlightedEdgeIds = [] }) {
  const highlightedNodes = useMemo(() => new Set(highlightedNodeIds), [highlightedNodeIds]);
  const highlightedEdges = useMemo(() => new Set(highlightedEdgeIds), [highlightedEdgeIds]);

  const nodes = useMemo(() => {
    const vulnerabilityNodes = graph.nodes.filter((node) => node.type === 'vulnerability');

    return graph.nodes.map((node) => {
      const staticPosition = BASE_POSITIONS[node.id];
      const vulnIndex = vulnerabilityNodes.findIndex((item) => item.id === node.id);
      const vulnPosition = { x: 300, y: 320 + vulnIndex * 100 };
      const isHighlighted = highlightedNodes.has(node.id);

      return {
        id: node.id,
        data: {
          label:
            node.type === 'vulnerability' && typeof node.riskScore === 'number'
              ? `${node.label} | Risk ${node.riskScore}`
              : node.label
        },
        position: staticPosition || vulnPosition,
        style: {
          ...nodeStyleByType(node.type),
          borderRadius: 8,
          padding: 6,
          width: 180,
          fontSize: 12,
          borderWidth: isHighlighted ? 3 : 1,
          borderColor: isHighlighted ? '#0f172a' : undefined,
          boxShadow: isHighlighted ? '0 0 0 2px rgba(15, 23, 42, 0.15)' : 'none'
        }
      };
    });
  }, [graph.nodes, highlightedNodes]);

  const edges = useMemo(
    () =>
      graph.edges.map((edge) => ({
        id: edge.id,
        source: edge.source,
        target: edge.target,
        label: edge.label,
        animated: edge.source === 'internet' || highlightedEdges.has(edge.id),
        style: {
          stroke: highlightedEdges.has(edge.id) ? '#0f172a' : '#475569',
          strokeWidth: highlightedEdges.has(edge.id) ? 3 : 1.5
        },
        labelStyle: { fontSize: 11, fill: '#334155' }
      })),
    [graph.edges, highlightedEdges]
  );

  return (
    <div className="mt-4 h-[620px] rounded border border-slate-200 bg-white">
      <ReactFlow fitView defaultViewport={{ x: 0, y: 0, zoom: 0.7 }} nodes={nodes} edges={edges}>
        <Background color="#e2e8f0" gap={20} />
        <Controls />
      </ReactFlow>
    </div>
  );
}
