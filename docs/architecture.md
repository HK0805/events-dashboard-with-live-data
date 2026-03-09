# Architecture Deep Dive

This document explains how Attack Path Explorer transforms raw CVE data into attack-path analysis.

## High-Level Pipeline

```mermaid
flowchart TD
    A["NVD API Pull"] --> B["CVE Normalization"]
    B --> C["SQLite Storage"]
    C --> D["Graph Construction"]
    D --> E["Path Search"]
    D --> F["Risk Scoring"]
    E --> G["REST API Responses"]
    F --> G
    G --> H["React + React Flow UI"]
```

## Backend Responsibilities

- Ingestion service fetches recent CVEs from NVD and upserts into SQLite.
- Graph service maps vulnerabilities to assets and builds attack graph nodes/edges.
- Path service returns single-path and multi-path analysis results.
- Risk service computes node/path risk metrics used in API responses.

## Frontend Responsibilities

- CVE dashboard presents recent vulnerabilities.
- Graph view renders full graph and focused selected-path mode.
- Path analysis panels show step-by-step explanations and risk summaries.
- Node details panel supports inspection of graph entities.

## API Surface

```mermaid
sequenceDiagram
    participant UI as React UI
    participant API as Express API
    participant DB as SQLite
    participant NVD as NVD API

    Note over API,NVD: Startup / sync job
    API->>NVD: Fetch CVEs
    API->>DB: Upsert CVEs

    UI->>API: GET /api/cves
    API->>DB: Read CVEs
    API-->>UI: CVE list JSON

    UI->>API: GET /api/graph
    API->>DB: Read CVEs
    API-->>UI: Graph JSON

    UI->>API: GET /api/path or /api/paths
    API->>DB: Read CVEs / build graph
    API-->>UI: Path + risk JSON
```

## Data Objects

### CVE Record

- Canonical CVE ID
- Human-readable description
- Severity and exploitability attributes
- Raw JSON for traceability

### Graph Node Types

- `entry`
- `vulnerability`
- `asset`
- `privilege`
- `data`

### Graph Edge Labels

- `network exploit`
- `targets`
- `compromise`
- `pivot`
- `reach`
- `access`

## Notes For Portfolio Reviewers

- The project demonstrates full-stack data-to-insight workflow:
  ingest -> model -> analyze -> visualize.
- Design focus: make attack-path reasoning understandable for humans.
- Architecture is local-first and easy to run without paid infrastructure.
