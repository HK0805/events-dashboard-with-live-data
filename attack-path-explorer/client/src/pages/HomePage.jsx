import { useEffect, useState } from 'react';
import CVECard from '../components/CVECard.jsx';
import GraphView from '../components/GraphView.jsx';
import { getCVEs, getGraph, getHealth, getPath } from '../services/api.js';

export default function HomePage() {
  const [activeView, setActiveView] = useState('cves');
  const [healthStatus, setHealthStatus] = useState('checking...');
  const [cves, setCves] = useState([]);
  const [cveError, setCveError] = useState('');
  const [graphError, setGraphError] = useState('');
  const [loadingCVEs, setLoadingCVEs] = useState(true);
  const [loadingGraph, setLoadingGraph] = useState(true);
  const [graph, setGraph] = useState({ nodes: [], edges: [] });
  const [sourceNode, setSourceNode] = useState('internet');
  const [targetNode, setTargetNode] = useState('sensitive-records');
  const [pathLoading, setPathLoading] = useState(false);
  const [pathError, setPathError] = useState('');
  const [pathResult, setPathResult] = useState(null);

  useEffect(() => {
    async function loadHealth() {
      try {
        const response = await getHealth();
        setHealthStatus(response.status || 'unknown');
      } catch (_error) {
        setHealthStatus('unreachable');
      }
    }

    async function loadCVEs() {
      setLoadingCVEs(true);
      try {
        const response = await getCVEs();
        setCves(Array.isArray(response) ? response : []);
      } catch (loadError) {
        setCveError(loadError.message || 'Failed to load CVEs');
      } finally {
        setLoadingCVEs(false);
      }
    }

    async function loadGraph() {
      setLoadingGraph(true);
      try {
        const response = await getGraph();
        setGraph({
          nodes: Array.isArray(response.nodes) ? response.nodes : [],
          edges: Array.isArray(response.edges) ? response.edges : []
        });
      } catch (loadError) {
        setGraphError(loadError.message || 'Failed to load graph');
      } finally {
        setLoadingGraph(false);
      }
    }

    loadHealth();
    loadCVEs();
    loadGraph();
  }, []);

  async function handleFindPath() {
    setPathLoading(true);
    setPathError('');
    try {
      const response = await getPath(sourceNode, targetNode);
      setPathResult(response);
    } catch (error) {
      setPathResult(null);
      setPathError(error.message || 'Failed to find attack path');
    } finally {
      setPathLoading(false);
    }
  }

  const highlightedNodeIds = pathResult?.found
    ? pathResult.path.map((node) => node.id)
    : [];
  const highlightedEdgeIds = pathResult?.found
    ? pathResult.edges.map((edge) => edge.id)
    : [];

  return (
    <main className="mx-auto min-h-screen max-w-5xl p-6">
      <h1 className="text-2xl font-bold text-slate-900">Attack Path Explorer</h1>
      <p className="mt-2 text-sm text-slate-700">Backend status: {healthStatus}</p>
      <div className="mt-4 flex gap-2">
        <button
          className={`rounded px-3 py-1 text-sm ${
            activeView === 'cves' ? 'bg-slate-900 text-white' : 'bg-slate-200 text-slate-900'
          }`}
          onClick={() => setActiveView('cves')}
          type="button"
        >
          CVE List
        </button>
        <button
          className={`rounded px-3 py-1 text-sm ${
            activeView === 'graph' ? 'bg-slate-900 text-white' : 'bg-slate-200 text-slate-900'
          }`}
          onClick={() => setActiveView('graph')}
          type="button"
        >
          Graph View
        </button>
      </div>

      {activeView === 'cves' && (
        <section className="mt-6">
          <h2 className="text-lg font-semibold text-slate-900">Recent CVEs</h2>

          {loadingCVEs && <p className="mt-2 text-sm text-slate-600">Loading CVEs...</p>}
          {!loadingCVEs && cveError && <p className="mt-2 text-sm text-red-600">{cveError}</p>}

          {!loadingCVEs && !cveError && cves.length === 0 && (
            <p className="mt-2 text-sm text-slate-600">No CVEs available yet.</p>
          )}

          <div className="mt-4 grid gap-3">
            {cves.map((cve) => (
              <CVECard key={cve.cveId} cve={cve} />
            ))}
          </div>
        </section>
      )}

      {activeView === 'graph' && (
        <section className="mt-6">
          <h2 className="text-lg font-semibold text-slate-900">Attack Graph (v1)</h2>
          {loadingGraph && <p className="mt-2 text-sm text-slate-600">Loading graph...</p>}
          {!loadingGraph && graphError && (
            <p className="mt-2 text-sm text-red-600">{graphError}</p>
          )}
          {!loadingGraph && !graphError && (
            <>
              <div className="mt-4 flex flex-wrap items-end gap-3">
                <label className="text-sm text-slate-700">
                  Source
                  <select
                    className="ml-2 rounded border border-slate-300 bg-white px-2 py-1 text-sm"
                    value={sourceNode}
                    onChange={(event) => setSourceNode(event.target.value)}
                  >
                    {graph.nodes.map((node) => (
                      <option key={`source-${node.id}`} value={node.id}>
                        {node.label}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="text-sm text-slate-700">
                  Target
                  <select
                    className="ml-2 rounded border border-slate-300 bg-white px-2 py-1 text-sm"
                    value={targetNode}
                    onChange={(event) => setTargetNode(event.target.value)}
                  >
                    {graph.nodes.map((node) => (
                      <option key={`target-${node.id}`} value={node.id}>
                        {node.label}
                      </option>
                    ))}
                  </select>
                </label>
                <button
                  className="rounded bg-slate-900 px-3 py-1 text-sm text-white disabled:opacity-60"
                  onClick={handleFindPath}
                  type="button"
                  disabled={pathLoading}
                >
                  {pathLoading ? 'Finding...' : 'Find Attack Path'}
                </button>
              </div>

              {pathError && <p className="mt-2 text-sm text-red-600">{pathError}</p>}

              {pathResult && !pathResult.found && (
                <p className="mt-2 text-sm text-amber-700">
                  {pathResult.message || 'No path found between selected nodes.'}
                </p>
              )}

              <GraphView
                graph={graph}
                highlightedNodeIds={highlightedNodeIds}
                highlightedEdgeIds={highlightedEdgeIds}
              />

              {pathResult?.found && (
                <div className="mt-4 grid gap-4 md:grid-cols-2">
                  <div className="rounded border border-slate-200 bg-white p-4">
                    <h3 className="text-sm font-semibold text-slate-900">Attack Path Steps</h3>
                    <ol className="mt-2 list-decimal space-y-1 pl-5 text-sm text-slate-700">
                      {pathResult.path.map((node) => (
                        <li key={`step-${node.id}`}>{node.label}</li>
                      ))}
                    </ol>
                  </div>

                  <div className="rounded border border-slate-200 bg-white p-4">
                    <h3 className="text-sm font-semibold text-slate-900">Risk Summary</h3>
                    <div className="mt-2 space-y-1 text-sm text-slate-700">
                      <p>Total Risk Score: {pathResult.totalRiskScore ?? 0}</p>
                      <p>Average Risk Score: {pathResult.averageRiskScore ?? 0}</p>
                      <p>
                        Vulnerabilities on Path:{' '}
                        {pathResult.vulnerabilityRiskScores?.length ?? 0}
                      </p>
                    </div>

                    <div className="mt-3">
                      <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                        Vulnerability Scores
                      </h4>
                      {pathResult.vulnerabilityRiskScores?.length > 0 ? (
                        <ul className="mt-2 space-y-1 text-sm text-slate-700">
                          {pathResult.vulnerabilityRiskScores.map((item) => (
                            <li key={`risk-${item.id}`}>
                              {item.label}: {item.riskScore}
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <p className="mt-2 text-sm text-slate-600">
                          No vulnerability nodes in this path.
                        </p>
                      )}
                    </div>
                  </div>
                </div>
              )}
            </>
          )}
        </section>
      )}
    </main>
  );
}
