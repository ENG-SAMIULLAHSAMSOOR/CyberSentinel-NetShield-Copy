# Advanced CyberSentinel SOC Dashboard Handover

## Current development phase

Phase 5 - Live host/network monitoring dashboard foundation.

## Completed tasks

- Located existing SOC dashboard implementation in `cybersentinel/modules/soc_dashboard`.
- Confirmed the dashboard is designed for local access on port 8768.
- Confirmed the live monitoring database and health data are present.
- Confirmed Docker, Docker Compose, Python, and Git are installed.
- Node.js LTS installed with winget; npm dependencies installed in the frontend.
- Confirmed ports 8768, 8769, and 8770 are not currently serving HTTP.
- Identified active CyberSentinel containers and persistent volumes.
- Recovered the existing dashboard server on port 8768.
- Verified dashboard HTML returns HTTP 200.
- Verified unauthorized `/api/summary` requests return HTTP 401.
- Verified authorized `/api/health` requests return HTTP 200.
- Created a React/TypeScript/Vite frontend and verified its production build.
- Started the professional dashboard on port 8770 and verified HTTP 200.
- Created real `/api/system`, `/api/network`, and `/api/infrastructure` telemetry endpoints.
- Verified all telemetry endpoints return HTTP 200.
- Installed Node.js LTS and project-local Python `psutil` dependency.
- Added interface link state, MTU, speed, packet/error/drop counters, and local IP address metadata to live network telemetry.
- Added per-interface byte/packet delta rates to the frontend, bounded to 90 in-memory samples.
- Reworked the SOC overview into a dense monitoring-console layout with sensor status, compact KPIs, interface cards, event/source charts, and full-width historical graphs.
- Added local dark/light theme toggle, bounded history-window selector, refresh interval selector, fullscreen control, and global event search.
- Matched the supplied visual reference with compact sensor health/rate rows, categorical bar charts, and a live inbound/outbound area trend.
- Tree-shook ECharts imports, reducing the production JavaScript bundle from about 1.36 MB to about 835 KB.
- Verified the browser-rendered overview and light theme; live interface rates and packet rates displayed from host counters.
- Fixed event search to include event IDs, record IDs, channel, host, port, time, and evidence fields.
- Fixed event timestamps to render correctly when stored as numeric Unix epoch values.
- Added a direct event-ID filter API and verified event ID 4624 results.
- Preserved existing data, containers, and Docker volumes; no destructive commands were executed.

## Partially completed tasks

- Repository inspection: Git status could not be checked because `C:\Users\User\Downloads\second one cyberS\CyberSentinel` is not a Git repository.
- Incident response, threat intelligence, authentication activity, and detailed event evidence views remain future phases.

## Remaining tasks

- Add durable historical telemetry storage and optional SSE/WebSocket streaming.
- Add event details/raw evidence, auth activity, filtering UI, and event pagination.
- Add incident management and threat intelligence integrations.
- Prepare an APIShield integration against its inspected contract.
- Add security hardening, Docker deployment, and restart scripts.
- Run existing regression tests and full dashboard verification.

## Files created

- `docs/ADVANCED_DASHBOARD_HANDOVER.md`
- `docs/ADVANCED_DASHBOARD_CHECKLIST.md`
- `cybersentinel/modules/soc_dashboard/frontend/` (React/Vite frontend)
- `scripts/advanced-soc-dashboard.ps1`
- `requirements-dashboard.txt`

## Files modified

- `cybersentinel/modules/soc_dashboard/server.py`
- `cybersentinel/modules/soc_dashboard/service.py`
- `cybersentinel/modules/soc_dashboard/frontend/src/App.tsx`
- `cybersentinel/modules/soc_dashboard/frontend/src/App.css`
- `cybersentinel/modules/soc_dashboard/frontend/src/index.css`
- `cybersentinel/modules/soc_dashboard/frontend/vite.config.ts`
- `docs/ADVANCED_DASHBOARD_HANDOVER.md`
- `docs/ADVANCED_DASHBOARD_CHECKLIST.md`

## Dependency changes

- Added Node.js LTS.
- Added Node packages with npm: React, Vite, TypeScript, and Apache ECharts.
- Created `.venv` and `requirements-dashboard.txt`.
- Added `psutil` for host CPU, memory, disk, network, process, uptime, and listening-port telemetry.

## Architecture decisions

- Reuse the existing read-only Python SOC service and local dashboard on port 8768.
- Keep the dashboard bound to `127.0.0.1`.
- Retain existing bearer-token access and read-only report behavior.
- Do not fabricate telemetry or threat results.
- Keep host telemetry separate from Docker container telemetry.

## Exact terminal commands executed

- `docker ps -a --filter "name=cybersentinel"`
- `docker volume ls --format "table {{.Name}}\t{{.Driver}}"`
- `Get-NetTCPConnection -State Listen`
- `python --version`
- `git --version`
- `docker --version`
- `docker compose version`
- `Get-Command node,npm,npx -ErrorAction SilentlyContinue`
- `git --no-pager status --short --branch` (reported that the project root is not a Git repository)
- `npm run build` in `cybersentinel/modules/soc_dashboard/frontend` (successful)
- `.venv\Scripts\python.exe -m py_compile .\cybersentinel\modules\soc_dashboard\service.py .\cybersentinel\modules\soc_dashboard\server.py` (successful)
- Direct service checks confirmed interface enumeration, event pagination, and event-ID filtering.

## Exact startup commands

```powershell
Set-Location "C:\Users\User\Downloads\second one cyberS\CyberSentinel"
.venv\Scripts\python.exe .\cybersentinel\modules\soc_dashboard\server.py
.\scripts\advanced-soc-dashboard.ps1 -Action Status
.\scripts\advanced-soc-dashboard.ps1 -Action Start
.\scripts\advanced-soc-dashboard.ps1 -Action Restart
.\scripts\advanced-soc-dashboard.ps1 -Action Stop
```

Retrieve the current valid token without regenerating it:

```powershell
(Get-Content -LiteralPath (Join-Path $env:LOCALAPPDATA 'CyberSentinel\soc-dashboard.token') -Raw).Trim()
```

The token file is outside the repository at `$env:LOCALAPPDATA\CyberSentinel\soc-dashboard.token`.
The server loads this file on startup and creates a new token only when the file does not exist or is empty.

Open `http://127.0.0.1:8768` and enter the token printed by the server.

## Service ports and URLs

- Existing SOC dashboard: 8768
- Advanced analytics backend: intended 8769
- Professional dashboard: intended 8770
- Signalith: 9000
- OpenSearch: 9200

## Tests executed and actual results

- Listening-port check initially found ports 8768, 8769, and 8770 unavailable.
- Docker inspection: CyberSentinel containers and persistent volumes were discovered.
- Repository status: not a Git repository.
- React/TypeScript build: successful.
- Professional dashboard HTTP check on port 8770: HTTP 200.
- `/api/summary`, `/api/health`, `/api/system`, `/api/network`, and `/api/infrastructure`: HTTP 200.
- `/api/events?limit=5`: HTTP 200; retrieved 5 of 11,002 persisted events.
- Browser login test: successful with the persisted token; SOC Overview rendered 11,002 events.
- Login screen now includes the exact local token retrieval command and clearer authentication-rejected messaging.
- React production build with Security Events view: successful.
- Dashboard status script: reported HTTP 200 for ports 8768 and 8770.
- Final `npm run build`: successful; TypeScript check passed. Vite reports a remaining 835 KB main-chunk advisory.
- Python backend modules: `py_compile` passed.
- Direct telemetry check: 6 host interfaces found, 3 currently up.
- Direct event service check: 11,002 events, 5-row page; event ID 4624 returned 2 stored records.
- Direct API requests: `/api/system`, `/api/network`, and `/api/events` returned HTTP 200 using the current local token.
- Browser verification: dashboard login succeeded; active interface cards showed actual link state, RX/TX rates, PPS, and errors; light theme toggle worked.
- Browser responsiveness check at 390px: document/body width stayed within the viewport with no horizontal overflow.
- Browser global search: routed to Security Events and returned persisted matching records.
- Browser runtime: no page errors after the event timestamp numeric-value fix.

## Current errors

- Git status is unavailable because no `.git` directory is present at the project root.
- Direct PowerShell script invocation is blocked by the current execution policy; use `-ExecutionPolicy Bypass`.
- The production frontend bundle is still above Vite's 500 KB advisory threshold.

## Known limitations

- The existing live collector uses Windows Event Log sources and Administrator privileges.
- Network and CPU/memory history is held in browser memory only and is bounded to 90 samples; it resets on refresh.
- Throughput rates require two or more samples; initial values intentionally show a baseline state.
- Automatic response remains disabled.
- Dashboard APIs use authenticated localhost-bound polling; SSE/WebSocket is not implemented.

## Security considerations

- No credentials or tokens are stored in this document.
- Keep dashboard binding on localhost unless an authenticated, authorized network deployment is explicitly designed.
- Do not expose OpenSearch or project secrets.
- Do not enable blocking or destructive response actions.
- Interface telemetry remains protected by the existing bearer-token API and is local-host-only.

## Exact next implementation task
Add focused tests for the new event query and telemetry endpoints, then implement event details/raw evidence and pagination while preserving evidence timestamps and read-only access.
