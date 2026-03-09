import { useEffect, useState } from 'react';
import CVECard from '../components/CVECard.jsx';
import GraphView from '../components/GraphView.jsx';
import { getCVEs, getGraph, getHealth, getPath, getPaths } from '../services/api.js';

function healthBadgeClass(status) {
  if (status === 'ok') {
    return 'border-emerald-400/45 bg-emerald-500/20 text-emerald-200';
  }

  if (status === 'unreachable') {
    return 'border-rose-400/45 bg-rose-500/20 text-rose-200';
  }

  return 'border-slate-400/45 bg-slate-500/20 text-slate-200';
}

function typeBadgeClass(type) {
  if (type === 'vulnerability') {
    return 'border-rose-400/45 bg-rose-500/20 text-rose-200';
  }

  if (type === 'asset') {
    return 'border-sky-400/45 bg-sky-500/20 text-sky-200';
  }

  if (type === 'entry') {
    return 'border-indigo-400/45 bg-indigo-500/20 text-indigo-200';
  }

  if (type === 'privilege') {
    return 'border-amber-400/45 bg-amber-500/20 text-amber-200';
  }

  if (type === 'data') {
    return 'border-emerald-400/45 bg-emerald-500/20 text-emerald-200';
  }

  return 'border-slate-400/45 bg-slate-500/20 text-slate-200';
}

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
  const [pathsLoading, setPathsLoading] = useState(false);
  const [pathsError, setPathsError] = useState('');
  const [pathsResult, setPathsResult] = useState([]);
  const [selectedPathIndex, setSelectedPathIndex] = useState(0);
  const [graphMode, setGraphMode] = useState('full');
  const [selectedNode, setSelectedNode] = useState(null);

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
    setPathsError('');
    try {
      const response = await getPath(sourceNode, targetNode);
      setPathResult(response);
      if (response?.found) {
        setPathsResult([]);
        setSelectedPathIndex(0);
        setGraphMode('path-only');
      }
    } catch (error) {
      setPathResult(null);
      setPathError(error.message || 'Failed to find attack path');
    } finally {
      setPathLoading(false);
    }
  }

  async function handleFindPaths() {
    setPathsLoading(true);
    setPathsError('');
    setPathError('');
    try {
      const response = await getPaths(sourceNode, targetNode, 5);
      const list = Array.isArray(response.paths) ? response.paths : [];
      setPathsResult(list);

      if (list.length > 0) {
        setSelectedPathIndex(0);
        setPathResult(list[0]);
        setGraphMode('path-only');
      } else {
        setPathResult(null);
      }
    } catch (error) {
      setPathsResult([]);
      setPathResult(null);
      setPathsError(error.message || 'Failed to find attack paths');
    } finally {
      setPathsLoading(false);
    }
  }

  function handleSelectPath(index) {
    setSelectedPathIndex(index);
    setPathResult(pathsResult[index] || null);
    setGraphMode('path-only');
  }

  const hasSelectedPath = Boolean(pathResult?.found && pathResult?.path?.length > 0);
  const effectiveGraphMode = hasSelectedPath ? graphMode : 'full';

  const highlightedNodeIds = hasSelectedPath ? pathResult.path.map((node) => node.id) : [];
  const highlightedEdgeIds = hasSelectedPath ? pathResult.edges.map((edge) => edge.id) : [];

  return (
    <main className="app-shell">
      <header className="panel px-5 py-5 md:px-7 md:py-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <p className="mono text-xs uppercase tracking-[0.24em] text-slate-400">Threat Analysis Workspace</p>
            <h1 className="title-main mt-2 text-slate-50">Attack Path Explorer</h1>
            <p className="mt-2 max-w-2xl text-sm leading-6 text-muted">
              Explore how real-world CVEs can be chained into practical attack paths toward sensitive assets.
            </p>
          </div>
          <div className="grid gap-2 sm:min-w-[210px]">
            <div className={`inline-flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-medium ${healthBadgeClass(healthStatus)}`}>
              <span className="h-2 w-2 rounded-full bg-current" />
              Backend: {healthStatus}
            </div>
            <div className="panel-muted px-3 py-2 text-xs text-slate-300">
              <p>Total CVEs: <span className="mono text-slate-100">{cves.length}</span></p>
              <p>Graph Nodes: <span className="mono text-slate-100">{graph.nodes.length}</span></p>
            </div>
          </div>
        </div>
      </header>

      <section className="panel mt-6 p-3 md:p-4">
        <div className="flex flex-wrap gap-2">
          <button
            className={`control-pill ${activeView === 'cves' ? 'control-pill-active' : ''}`}
            onClick={() => setActiveView('cves')}
            type="button"
          >
            CVE List
          </button>
          <button
            className={`control-pill ${activeView === 'graph' ? 'control-pill-active' : ''}`}
            onClick={() => setActiveView('graph')}
            type="button"
          >
            Graph View
          </button>
        </div>
      </section>

      {activeView === 'cves' && (
        <section className="panel mt-6 p-5 md:p-6">
          <div className="flex items-center justify-between gap-3">
            <h2 className="title-section text-slate-100">Recent CVEs</h2>
            <span className="mono rounded-full border border-slate-600/60 bg-slate-800/60 px-3 py-1 text-xs text-slate-200">
              Latest {cves.length}
            </span>
          </div>

          {loadingCVEs && <p className="state-info mt-4">Loading recent vulnerabilities...</p>}
          {!loadingCVEs && cveError && <p className="state-error mt-4">{cveError}</p>}
          {!loadingCVEs && !cveError && cves.length === 0 && (
            <p className="state-info mt-4">No CVEs available yet. Run sync and refresh.</p>
          )}

          {!loadingCVEs && !cveError && cves.length > 0 && (
            <div className="mt-5 grid gap-4 lg:grid-cols-2">
              {cves.map((cve) => (
                <CVECard key={cve.cveId} cve={cve} />
              ))}
            </div>
          )}
        </section>
      )}

      {activeView === 'graph' && (
        <section className="mt-6 space-y-4">
          <div className="panel p-5 md:p-6">
            <div className="flex items-center justify-between gap-4">
              <h2 className="title-section text-slate-100">Attack Graph Analysis</h2>
              <span className="mono rounded-full border border-cyan-400/35 bg-cyan-500/10 px-3 py-1 text-xs text-cyan-200">
                v1 model
              </span>
            </div>

            {loadingGraph && <p className="state-info mt-4">Building graph model...</p>}
            {!loadingGraph && graphError && <p className="state-error mt-4">{graphError}</p>}

            {!loadingGraph && !graphError && (
              <>
                <div className="panel-muted mt-4 p-4">
                  <div className="grid gap-3 lg:grid-cols-[1fr_1fr_auto_auto]">
                    <label className="text-sm text-slate-300">
                      <span className="mb-1.5 block text-xs uppercase tracking-wide text-slate-400">Source</span>
                      <select
                        className="select-dark w-full"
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

                    <label className="text-sm text-slate-300">
                      <span className="mb-1.5 block text-xs uppercase tracking-wide text-slate-400">Target</span>
                      <select
                        className="select-dark w-full"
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
                      className="btn-primary h-fit w-full lg:w-auto"
                      onClick={handleFindPath}
                      type="button"
                      disabled={pathLoading}
                    >
                      {pathLoading ? 'Finding...' : 'Find Attack Path'}
                    </button>

                    <button
                      className="btn-secondary h-fit w-full lg:w-auto"
                      onClick={handleFindPaths}
                      type="button"
                      disabled={pathsLoading}
                    >
                      {pathsLoading ? 'Finding...' : 'Find Attack Paths'}
                    </button>
                  </div>
                </div>

                {pathError && <p className="state-error mt-4">{pathError}</p>}
                {pathsError && <p className="state-error mt-4">{pathsError}</p>}

                {pathResult && !pathResult.found && (
                  <p className="state-warn mt-4">
                    {pathResult.message || 'No path found between selected nodes.'}
                  </p>
                )}

                {!pathResult && pathsResult.length === 0 && !pathsLoading && (
                  <p className="state-info mt-4">
                    Find a single path or multiple attack paths to start interactive analysis.
                  </p>
                )}

                {pathsResult.length > 0 && (
                  <div className="panel-muted mt-4 p-4">
                    <p className="text-xs uppercase tracking-wide text-slate-400">Available Paths</p>
                    <div className="mt-3 flex flex-wrap gap-2">
                      {pathsResult.map((item, index) => (
                        <button
                          key={`path-option-${index}`}
                          className={`control-pill ${index === selectedPathIndex ? 'control-pill-active' : ''}`}
                          onClick={() => handleSelectPath(index)}
                          type="button"
                        >
                          Path {index + 1}
                          <span className="ml-2 rounded-full border border-rose-400/35 bg-rose-500/15 px-2 py-0.5 text-xs text-rose-200">
                            Risk {item.totalRiskScore ?? 0}
                          </span>
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                <div className="mt-4 flex flex-wrap gap-2">
                  <button
                    className={`control-pill ${effectiveGraphMode === 'full' ? 'control-pill-active' : ''}`}
                    onClick={() => setGraphMode('full')}
                    type="button"
                  >
                    Full Graph
                  </button>
                  <button
                    className={`control-pill ${effectiveGraphMode === 'path-only' ? 'control-pill-active' : ''}`}
                    onClick={() => setGraphMode('path-only')}
                    type="button"
                    disabled={!hasSelectedPath}
                  >
                    Selected Path Only
                  </button>
                </div>

                <GraphView
                  graph={graph}
                  highlightedNodeIds={highlightedNodeIds}
                  highlightedEdgeIds={highlightedEdgeIds}
                  focusedPathOnly={effectiveGraphMode === 'path-only'}
                  selectedPath={hasSelectedPath ? pathResult : null}
                  onNodeSelect={setSelectedNode}
                />

                {selectedNode && (
                  <div className="panel mt-4 p-5">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="title-section text-slate-100">Node Details</h3>
                      <span className={`rounded-full border px-2.5 py-1 text-xs ${typeBadgeClass(selectedNode.type)}`}>
                        {selectedNode.type}
                      </span>
                    </div>
                    <div className="mt-3 space-y-2 text-sm text-slate-300">
                      <p><span className="text-slate-400">Label:</span> {selectedNode.label}</p>
                      {typeof selectedNode.riskScore === 'number' && (
                        <p><span className="text-slate-400">Risk Score:</span> <span className="mono text-rose-200">{selectedNode.riskScore}</span></p>
                      )}
                      {selectedNode.mappedAsset && (
                        <p><span className="text-slate-400">Mapped Asset:</span> {selectedNode.mappedAsset}</p>
                      )}
                      {selectedNode.cveDescription && (
                        <p className="leading-6"><span className="text-slate-400">CVE Description:</span> {selectedNode.cveDescription}</p>
                      )}
                      {selectedNode.explanation && (
                        <p className="leading-6"><span className="text-slate-400">Explanation:</span> {selectedNode.explanation}</p>
                      )}
                    </div>
                  </div>
                )}

                {pathResult?.found && (
                  <div className="mt-4 grid gap-4 lg:grid-cols-2">
                    <div className="panel p-5">
                      <h3 className="title-section text-slate-100">Path Walkthrough</h3>
                      <ol className="mt-4 list-decimal space-y-4 pl-5 text-sm text-slate-200">
                        {pathResult.path.map((node, index) => (
                          <li key={`step-${node.id}`}>
                            <p className="font-medium text-slate-100">{node.label}</p>
                            <p className="mt-1 text-xs uppercase tracking-wide text-slate-400">{node.type}</p>
                            {node.explanation && <p className="mt-1 leading-6 text-slate-300">{node.explanation}</p>}
                            {pathResult.edges?.[index] && (
                              <p className="mt-2 rounded-lg border border-slate-700/70 bg-slate-900/60 px-3 py-2 text-xs text-slate-300">
                                <span className="mono text-cyan-200">{pathResult.edges[index].label}</span>
                                {pathResult.edges[index].explanation
                                  ? ` — ${pathResult.edges[index].explanation}`
                                  : ''}
                              </p>
                            )}
                          </li>
                        ))}
                      </ol>
                    </div>

                    <div className="panel p-5">
                      <h3 className="title-section text-slate-100">Risk Summary</h3>
                      <div className="mt-4 grid grid-cols-3 gap-3">
                        <div className="panel-muted px-3 py-3 text-center">
                          <p className="text-xs uppercase tracking-wide text-slate-400">Total</p>
                          <p className="mono mt-1 text-xl text-rose-200">{pathResult.totalRiskScore ?? 0}</p>
                        </div>
                        <div className="panel-muted px-3 py-3 text-center">
                          <p className="text-xs uppercase tracking-wide text-slate-400">Average</p>
                          <p className="mono mt-1 text-xl text-amber-200">{pathResult.averageRiskScore ?? 0}</p>
                        </div>
                        <div className="panel-muted px-3 py-3 text-center">
                          <p className="text-xs uppercase tracking-wide text-slate-400">Vulns</p>
                          <p className="mono mt-1 text-xl text-sky-200">{pathResult.vulnerabilityRiskScores?.length ?? 0}</p>
                        </div>
                      </div>

                      <div className="mt-4">
                        <h4 className="text-xs uppercase tracking-wide text-slate-400">Vulnerability Scores</h4>
                        {pathResult.vulnerabilityRiskScores?.length > 0 ? (
                          <ul className="mt-2 space-y-2 text-sm text-slate-200">
                            {pathResult.vulnerabilityRiskScores.map((item) => (
                              <li key={`risk-${item.id}`} className="panel-muted flex items-center justify-between px-3 py-2">
                                <span className="mono text-xs text-slate-300">{item.label}</span>
                                <span className="rounded-full border border-rose-400/35 bg-rose-500/20 px-2 py-1 text-xs text-rose-200">
                                  {item.riskScore}
                                </span>
                              </li>
                            ))}
                          </ul>
                        ) : (
                          <p className="state-info mt-3">No vulnerability nodes in this path.</p>
                        )}
                      </div>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        </section>
      )}
    </main>
  );
}
