# Attack Path Explorer

![Node.js](https://img.shields.io/badge/node-%3E%3D18-green)
![React](https://img.shields.io/badge/react-frontend-blue)
![Express](https://img.shields.io/badge/express-backend-black)
![SQLite](https://img.shields.io/badge/database-sqlite-lightgrey)
![License](https://img.shields.io/badge/license-MIT-informational)

Attack Path Explorer is a cybersecurity analysis application that ingests real CVE data from the NVD API, models vulnerabilities inside a system graph, identifies possible attacker routes to sensitive assets, computes risk scores, and visualizes everything in an interactive investigation UI. Instead of only listing vulnerabilities, it helps explain how attackers could chain weaknesses across infrastructure.

## Screenshots And Demo

> Replace these placeholders with real images/GIFs from your local demo.

![Dashboard](docs/screenshots/dashboard.png)
![Graph View](docs/screenshots/graph-view.png)
![Attack Path](docs/screenshots/attack-path.png)
![Node Details](docs/screenshots/node-details.png)

![Demo GIF Placeholder](docs/screenshots/demo.gif)

## Main Features

- Real CVE ingestion from NVD
- Attack graph generation
- Asset-aware vulnerability mapping
- Single-path attack analysis
- Multiple-path attack discovery
- Risk scoring engine
- Interactive graph visualization
- Focused path rendering
- Node details panel
- Step-by-step attack path explanation

## Tech Stack

### Backend

- Node.js
- Express
- SQLite

### Frontend

- React
- Vite
- React Flow

### External Data Source

- NVD CVE API

## Architecture Overview

```mermaid
flowchart LR
    A["NVD CVE API"] --> B["CVE Ingestion Service"]
    B --> C[("SQLite Database")]
    C --> D["Attack Graph Builder"]
    D --> E["Pathfinding Engine"]
    D --> F["Risk Scoring Engine"]
    E --> G["Express API"]
    F --> G
    G --> H["React Frontend"]
    H --> I["Graph Visualization"]
    H --> J["CVE Dashboard"]
    H --> K["Attack Path Explorer"]
```

More details: [Architecture Notes](docs/architecture.md)

## Data Model

### CVE Table

- `cveId`
- `description`
- `severity`
- `attackVector`
- `privilegesRequired`
- `publishedDate`

### Graph Nodes

- entry nodes
- vulnerabilities
- assets
- privileges
- sensitive data

### Graph Edges

- network exploit
- targets
- compromise
- pivot
- reach
- access

## Example Attack Path

`Internet -> CVE-2024-XXXX -> Web Server -> Initial Access -> App Server -> Database -> Sensitive Records`

## API Endpoints

- `GET /health`
- `GET /api/cves`
- `GET /api/graph`
- `GET /api/path`
- `GET /api/paths`

## Local Development

1. Clone the repository.

2. Start backend:

```bash
cd attack-path-explorer/server
npm install
npm run dev
```

3. Start frontend:

```bash
cd attack-path-explorer/client
npm install
npm run dev
```

4. Open:

`http://localhost:5173`

## Demo Flow

1. Open the dashboard
2. View CVE list
3. Switch to Graph View
4. Find an attack path
5. Inspect risk summary
6. Click a node to view details

## Why This Project Is Interesting

Traditional vulnerability dashboards usually stop at CVE lists. Attack Path Explorer models adversarial movement by connecting vulnerabilities to assets and showing realistic-looking attack routes toward sensitive data, making prioritization and communication much clearer.

## Future Improvements

- exploit probability modeling
- improved asset inference
- attack simulation scenarios
- deployment to cloud infrastructure

## Repository Structure

```text
events-dashboard-with-live-data
│
├── README.md
├── docs
│   ├── architecture.md
│   └── screenshots
│
└── attack-path-explorer
    ├── client
    ├── server
    └── README_DEV.md
```
