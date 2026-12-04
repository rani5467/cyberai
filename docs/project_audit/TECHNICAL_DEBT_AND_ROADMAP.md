# AegisCore — Technical Debt Analysis & Engineering Roadmap

> **Authoritative Technical Audit Document**  
> **Evaluation Date**: November 19, 2026 (Reconciled & Verified)  
> **Repository Commit**: `de9a6de5b4a1fba1af4440d20e127f3c56a4fa89` (Branch: `main`)  
> **Evaluator**: Interdisciplinary Architecture, Security, Systems Engineering & QA Audit Team  
> **Audit Reconciliation**: [`docs/project_audit/AUDIT_RECONCILIATION_REPORT.md`](file:///home/kam/Desktop/files%20(6)/docs/project_audit/AUDIT_RECONCILIATION_REPORT.md)  

---

## 1. Prioritized Engineering Problems & Technical Debt

Every issue identified in this audit has been classified by severity, root cause, and deployment impact:

### Priority 1: High — In-Memory WebSocket Connection Registry (`SEC-03`)
- **Classification**: High Architectural Block (Clustered Profile)
- **Code Location**: [`backend/app/api/ws.py:30–45`](file:///home/kam/Desktop/files%20(6)/backend/app/api/ws.py#L30-L45), [`app/api/nexus_ws.py:25–40`](file:///home/kam/Desktop/files%20(6)/backend/app/api/nexus_ws.py#L25-L40)
- **What Is Wrong**: Active client WebSockets are appended to an in-process Python list (`CONNECTED_WS = []`). Broadcast events emitted by a background mission worker only reach clients connected to that exact worker process.
- **Why It Matters**: In multi-worker deployments (`uvicorn --workers 4` or multiple Kubernetes pods), users experience frozen mission progress, missed approval modals, and disconnected terminal logs if their WebSocket connects to worker B while worker A executes the mission.
- **Evidence**: Documented as active release blocker `REQ-WS-01` in [`docs/RELEASE_BLOCKERS.md`](file:///home/kam/Desktop/files%20(6)/docs/RELEASE_BLOCKERS.md).
- **Required Resolution**: Implement an asynchronous Redis Pub/Sub broadcast backplane (e.g., using `broadcaster` or `redis.asyncio`).

---

### Priority 2: High — ChromaDB Multi-Worker Concurrency Lock
- **Classification**: High Architectural Block (Clustered Profile)
- **Code Location**: [`backend/app/nexus/memory.py:17–28`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/memory.py#L17-L28), [`app/services/security_memory.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py)
- **What Is Wrong**: `chromadb.PersistentClient(path=...)` instantiates an embedded vector database backed by a local SQLite index file. Under multi-process execution, concurrent writes trigger `sqlite3.OperationalError: database is locked`.
- **Why It Matters**: Prevents horizontal scaling across multiple container replicas or backend worker processes.
- **Evidence**: Explicitly documented as active release blocker `REQ-VEC-02` in [`docs/RELEASE_BLOCKERS.md`](file:///home/kam/Desktop/files%20(6)/docs/RELEASE_BLOCKERS.md).
- **Required Resolution**: Support `chromadb.HttpClient(host=..., port=...)` pointing to a standalone ChromaDB container service in `docker-compose.yml`.

---

### Priority 3: High — Ephemeral JWT Secret Key Auto-Generation (`SEC-01`)
- **Classification**: High Security & Multi-Worker Operability Defect
- **Code Location**: [`backend/app/core/config.py:54–60`](file:///home/kam/Desktop/files%20(6)/backend/app/core/config.py#L54-L60)
- **What Is Wrong**: When `SECRET_KEY` is omitted from the environment, an ephemeral key is generated in-memory (`secrets.token_hex(32)`) with a console warning.
- **Why It Matters**: In multi-worker deployments, each worker process has a different signing key. A JWT issued by worker 1 will fail verification on worker 2, causing session oscillation and sporadic 401s. On single-node restart, all active analyst sessions are immediately invalidated.
- **Evidence**: Code inspection of `backend/app/core/config.py`.
- **Required Resolution**: Enforce that production mode (`AEGISCORE_ENV=production`) strictly fails closed on startup if `SECRET_KEY` is not provided via environment or secrets manager.

---

### Priority 4: Medium — Auxiliary Router Authentication Omission (`SEC-02`)
- **Classification**: Medium Security Vulnerability
- **Code Location**: [`backend/app/main.py:130–175`](file:///home/kam/Desktop/files%20(6)/backend/app/main.py#L130-L175), `backend/app/api/benchmark_api.py`, `network_api.py`, `integrations_api.py`
- **What Is Wrong**: Unlike the other 41 routers which enforce `dependencies=[Depends(require_user)]` or `require_admin`, these 3 auxiliary routers declare empty dependencies (`dependencies: []`).
- **Why It Matters**: Endpoints such as `/api/v1/network/devices`, `/api/v1/network/scan-now`, and `/api/v1/benchmark/*` are accessible without a valid JWT token.
- **Evidence**: AST and runtime dependency verification confirmed empty dependency lists on these modules.
- **Required Resolution**: Add explicit `dependencies=[Depends(get_current_active_user)]` in `main.py` router mount calls for these modules.

---

### Priority 5: Medium — Regression Failures in Planner Reflection Queue
- **Classification**: Medium Agent Reliability Defect
- **Code Location**: [`backend/app/nexus/planner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py), [`tests/test_p0_p1_remediation.py:439, 609`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p0_p1_remediation.py#L439)
- **What Is Wrong**: 2 automated regression tests fail in [`test_p0_p1_remediation.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p0_p1_remediation.py):
  1. `test_untested_surface_probe_respects_surface_host` (fails to emit probe for `10.130.177.61:8820`)
  2. `test_priority_1b_probes_untested_discovered_ports` (fails to prioritize ports `8820`/`9020`)
- **Why It Matters**: In multi-port targets, the planner's heuristic reflection queue may skip secondary service ports or subordinate host surfaces.
- **Evidence**: Documented in [`docs/project_audit/VERIFIED_TEST_EXECUTION_LEDGER.md`](file:///home/kam/Desktop/files%20(6)/docs/project_audit/VERIFIED_TEST_EXECUTION_LEDGER.md).
- **Required Resolution**: Adjust reflection priority weighting in `planner.py` to ensure registered untested surfaces take precedence over duplicate root probes.

---

### Priority 6: Medium — Network Daemon In-Memory State Disconnection
- **Classification**: Medium Reliability & Persistence Defect
- **Code Location**: [`backend/app/services/network_daemon.py:215–240`](file:///home/kam/Desktop/files%20(6)/backend/app/services/network_daemon.py#L215-L240)
- **What Is Wrong**: The 60-second network discovery daemon stores discovered devices, IP/MAC tables, and vendor profiles purely in an in-memory dictionary `self.devices = {}`.
- **Why It Matters**: On backend restart or worker recycling, all discovered network history, newly appearing device alerts, and stealth node profiles are lost until the next cycle runs.
- **Evidence**: Code inspection of `network_daemon.py` confirms no imports of `app.db.models` or database sessions.
- **Required Resolution**: Persist discovered device records and network snapshots into the relational database.

---

### Priority 7: Reconciled & Resolved — Frontend TypeScript Status
- **Classification**: **RESOLVED** (Previously Misidentified as 389 Errors)
- **Status**: The codebase was verified using `cd cyberai-frontend && npx tsc --noEmit` and completed with **0 errors (exit code 0)** under strict compiler options. Zero `@ts-nocheck` or suppression annotations exist in `cyberai-frontend/src/`.
- **Audit Clarification**: The 389 error figure reported in past documentation was derived from a stale historical log (`tsc_errors.txt`) created on October 21, 2026, before the TypeScript migration was finalized.

---

## 2. Strategic Engineering Roadmap

```mermaid
flowchart TD
    subgraph PHASE_1 ["Phase 1: Production Security & Stability (Immediate)"]
        T1["Enforce Fail-Closed SECRET_KEY Requirement in Production (SEC-01)"]
        T2["Add Authentication Dependencies to Auxiliary Routers (SEC-02)"]
        T3["Fix Planner Reflection Surface Queue Regressions (2 Tests Failing)"]
        T4["Persist Network Daemon Topology to Relational Database"]
    end

    subgraph PHASE_2 ["Phase 2: Clustered Scalability & Distributed Operations"]
        T5["Implement Redis Pub/Sub WebSocket Backplane (Unblock SEC-03 / REQ-WS-01)"]
        T6["Migrate ChromaDB to Standalone HTTP Service (Unblock REQ-VEC-02)"]
        T7["Implement PostgreSQL Advisory Locking for Multi-Worker Missions"]
    end

    subgraph PHASE_3 ["Phase 3: Deep Verification & End-to-End Hardening"]
        T8["Mock Outbound Network Sockets in Runtime Acceptance Suite"]
        T9["Author Route-by-Route Integration Tests for Top Auxiliary Routers"]
        T10["Integrate Headless Playwright Live-DOM E2E Tests into CI"]
    end

    PHASE_1 --> PHASE_2 --> PHASE_3
```

### Phase 1: Production Security & Stability (Target: Release 5.2)
- **Objective**: Ensure the single-node profile is impervious to misconfiguration and unauthenticated access.
- **Deliverables**:
  - Fail-closed startup guard in `config.py` rejecting auto-generated keys when `AEGISCORE_ENV=production`.
  - Add auth dependencies to `benchmark_api.py`, `network_api.py`, and `integrations_api.py`.
  - Fix the 2 reflection ordering bugs in `planner.py` to restore 100% pass rate in `test_p0_p1_remediation.py`.
  - Create `NetworkDevice` SQLAlchemy model and save periodic discovery scans.

### Phase 2: Clustered Scalability (Target: Release 6.0)
- **Objective**: Unlock horizontal multi-worker and Kubernetes deployments.
- **Deliverables**:
  - Deploy Redis container and wire `broadcaster` into `backend/app/api/ws.py` and `nexus_ws.py`.
  - Migrate embedded ChromaDB SQLite store to an independent ChromaDB HTTP service.
  - Test multi-pod horizontal scaling behind Nginx/HAProxy with sticky sessions and distributed state.

### Phase 3: Deep Verification & End-to-End Hardening (Target: Continuous)
- **Objective**: Harden automated regression gates and remove network-dependent unit test flakiness.
- **Deliverables**:
  - Fully mock external HTTP/HTTPS connections in `test_p0_trust_boundary_and_runtime_acceptance.py`.
  - Author dedicated functional tests for `ghidra.py`, `linux_pe_api.py`, and `cloud_security_api.py`.
  - Add real-browser Playwright test suite for WebSocket approval modals and live mission telemetry.
