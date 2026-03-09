# Attack Path Explorer

Attack Path Explorer ingests real CVE vulnerability data from the NVD API, stores it locally, builds an attack graph over a sample environment, and analyzes how an attacker could move from an entry point to sensitive assets. It supports single and multiple attack path discovery, vulnerability/path risk scoring, and an interactive UI to visualize paths, inspect explanations, and explore node-level details.

## Key Features

- Recent CVE ingestion from NVD (rolling modified-date window)
- Attack graph generation from CVEs + environment model
- Asset-aware vulnerability mapping (web/app/db/admin targets)
- Single-path and multi-path attack path search
- Vulnerability and path risk scoring
- Focused path rendering (`Full Graph` vs `Selected Path Only`)
- Step-by-step path explanations (node + transition context)
- Node details panel (risk, mapped asset, CVE description, explanation)

## Tech Stack

- Node.js
- Express
- SQLite
- React
- Vite
- React Flow

## Architecture Overview

```text
NVD API
  -> ingestion service
  -> SQLite
  -> graph builder
  -> pathfinding + risk scoring
  -> React UI
```

## Local Setup

### 1) Start Backend

```bash
cd server
npm install
npm run dev
```

Backend default: `http://localhost:4000`

### 2) Start Frontend

```bash
cd client
npm install
npm run dev
```

Frontend default: `http://localhost:5173`

## Example API Endpoints

- `GET /health`
- `GET /api/cves`
- `GET /api/graph`
- `GET /api/path?source=internet&target=sensitive-records`
- `GET /api/paths?source=internet&target=sensitive-records&limit=5`

## Example Demo Flow

1. Open the CVE List to review recently ingested vulnerabilities.
2. Switch to Graph View to see the generated attack graph.
3. Run attack path search (single or multiple paths).
4. Inspect risk summary for the selected path.
5. Click any graph node to view detailed node context.

## Why This Project Is Interesting

Most vulnerability dashboards stop at listing CVEs. Attack Path Explorer goes further by modeling how vulnerabilities can be chained through systems, helping translate raw vulnerability data into attacker movement scenarios and practical defensive insight.

## Future Improvements

- Better exploit likelihood modeling
- Richer asset inference from CVE context
- Weighted path ranking and prioritization
- Deployment-ready environment (containerization + hosted demo)
