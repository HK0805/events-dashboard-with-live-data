# Attack Path Explorer (Phase 1 + Phase 2 Foundation)

Minimal local-first foundation for ingesting NVD CVEs and displaying them in a React UI.

## Project Structure

```
attack-path-explorer/
  client/
  server/
  README.md
```

## Backend (Express + SQLite)

### Features
- `GET /health` returns `{ "status": "ok" }`
- CORS enabled for localhost frontend origins
- SQLite database with `cves` table
- Startup sync from NVD API (20 recent CVEs)
- `GET /api/cves` returns stored CVEs

### Run

```bash
cd server
npm install
npm run dev
```

Backend runs on `http://localhost:4000` by default.

## Frontend (React + Vite + Tailwind)

### Features
- Fetches backend health status
- Fetches CVEs from backend
- Displays CVE cards with ID, severity, published date, and short description

### Run

```bash
cd client
npm install
npm run dev
```

Frontend runs on `http://localhost:5173` by default.

## Notes
- No attack graph/path logic yet (intentionally out of scope for this phase).
- All services are local and free (SQLite + public NVD API).
