# 04 — Component Architecture

This catalog defines stable component IDs and logical store IDs used by Documents 05 and 06. The target catalog covers the complete V1 platform; the local six-container implementation remains separately identified.

## 1. Component diagrams — C4 Level 3

### CMP-001 — amm-edge

~~~mermaid
flowchart LR
  Client[Tester]
  subgraph Edge["CMP-001 amm-edge"]
    TCP[TCP listeners and proxy]
    UDP[UDP listeners and proxy]
    HTTP[HTTP reverse proxy]
    Limit[Per-IP token bucket and concurrency map]
    Tap[First payload tap, max 256 bytes]
    FTP[FTP passive address rewrite]
    Events[edge_events.jsonl writer]
    TCP --> Limit
    UDP --> Limit
    HTTP --> Limit
    TCP --> Tap
    UDP --> Tap
    HTTP --> Tap
    TCP --> FTP
    TCP --> Events
    UDP --> Events
    HTTP --> Events
  end
  Core[Core protocol services]
  HMI[HMI HTTP]
  Volume[(TBL-001 shared event files)]
  Client --> TCP
  Client --> UDP
  Client --> HTTP
  TCP --> Core
  UDP --> Core
  HTTP --> HMI
  Events --> Volume
~~~

**[MVP - Implemented]** TCP/UDP routes come from environment; HTTP target is HMI. Rate defaults are 10/sec, burst 20, 16 active per IP. A backend connection records its local source port for later correlation.

### CMP-002 — amm-pot-core

~~~mermaid
flowchart LR
  Edge[Edge TCP/UDP proxy]
  HMI[HMI bridge client]
  subgraph Core["CMP-002 Conpot-derived core"]
    Config[Conpot config and PBS-04 template]
    FTP[FTP virtual filesystem]
    Modbus[Modbus and UMAS]
    S7[S7comm memory areas]
    SNMP[SNMP profile]
    Bus[(TBL-003 Databus)]
    Cycle[OilPlantCycle]
    Bridge[HTTP state bridge port 9001]
    Logger[Conpot JSON logger]
    Physics[Physics JSONL writer]
    Config --> FTP
    Config --> Modbus
    Config --> S7
    Config --> SNMP
    Modbus --> Bus
    S7 --> Bus
    Cycle --> Bus
    Bridge --> Bus
    Modbus --> Logger
    S7 --> Logger
    FTP --> Logger
    SNMP --> Logger
    Cycle --> Physics
  end
  Edge --> Modbus
  Edge --> S7
  Edge --> FTP
  Edge --> SNMP
  HMI --> Bridge
  Logger --> Files[(TBL-001 event files)]
  Physics --> Files
~~~

**[MVP - Implemented]** One PBS-04 profile enables FTP, Modbus, S7comm and SNMP. Databus contains Modbus blocks and S7 memory. Physics cycle and bridge run in core process.

### CMP-003 — amm-hmi

~~~mermaid
flowchart LR
  Edge[Edge HTTP proxy]
  subgraph HMI["CMP-003 amm-hmi"]
    Routes[HTTP route dispatcher]
    Page[WinCC-style HTML and two-second polling]
    Login[Local operator/honey-token comparison]
    Session[In-memory 30 minute session map]
    Controls[Authenticated control handler]
    State[State/register/diagnostic handlers]
    Bridge[HTTP client to core 9001]
    Audit[hmi_events.jsonl writer]
    Routes --> Page
    Routes --> Login
    Login --> Session
    Routes --> Controls
    Routes --> State
    Controls --> Session
    Controls --> Bridge
    State --> Bridge
    Routes --> Audit
    Login --> Audit
    Controls --> Audit
  end
  Core[Core state bridge]
  Volume[(TBL-001 shared event files)]
  Edge --> Routes
  Bridge --> Core
  Audit --> Volume
~~~

**[MVP - Implemented]** State views are unauthenticated. Control writes require a local session. Login audit currently includes submitted password, an unresolved critical gap.

### CMP-004 — amm-shipper

~~~mermaid
flowchart LR
  subgraph Shipper["CMP-004 amm-shipper"]
    Tail[Four-file JSONL tailer]
    Cursor[Inode and byte-offset cursor]
    Join[Edge/core source-port correlation]
    Actor[Protocol/HMI actor history]
    Redact[FTP PASS redactor]
    ID[SHA-256 file/inode/offset event ID]
    Queue[Bounded persistent outbox]
    HEC[Splunk HEC client]
    AIClient[AI ingest client]
    Tail --> Cursor
    Tail --> Join
    Tail --> Actor
    Tail --> Redact
    Join --> ID
    Redact --> ID
    ID --> Queue
    Queue --> HEC
    Queue --> AIClient
  end
  Files[(TBL-001 event files)]
  State[(TBL-002 shipper state)]
  AI[CMP-005 AI]
  Splunk[CMP-006 Splunk]
  Files --> Tail
  Cursor --> State
  Queue --> State
  AIClient --> AI
  HEC --> Splunk
~~~

**[MVP - Implemented]** Sources: edge_events.jsonl, conpot_events.jsonl, hmi_events.jsonl, physics_events.jsonl. Queue cap: 50,000 events or 64 MiB. Source volume is mounted read-only.

### CMP-005 — amm-ai

~~~mermaid
flowchart LR
  Shipper[CMP-004 POST /ingest]
  subgraph AI["CMP-005 amm-ai"]
    API[FastAPI health and ingest]
    Normalize[Event normalization and protocol detection]
    Decode[Modbus and FTP decoding]
    Window[Per-source sliding windows]
    Features[16 feature extraction]
    RF[RandomForest 7 classes]
    IF[IsolationForest anomaly score]
    Rules[Rule refinement and evidence]
    Output[Analysis JSON]
    Models[(TBL-005 model files and metadata)]
    WindowStore[(TBL-004 in-memory actor windows)]
    API --> Normalize
    Normalize --> Decode
    Decode --> Window
    Window --> Features
    Features --> RF
    Features --> IF
    RF --> Rules
    IF --> Rules
    Rules --> Output
    Models --> RF
    Models --> IF
    Window --> WindowStore
  end
  Shipper --> API
  Output --> Shipper
~~~

**[MVP - Implemented]** Model artifacts are built into image from deterministic synthetic data. Actor windows are in-memory and not durable.

### CMP-006 — Splunk service and AMM-Pot app

~~~mermaid
flowchart LR
  Shipper[CMP-004 HEC client]
  subgraph Splunk["CMP-006 Splunk service and app"]
    HEC[HEC endpoint 8088]
    Index[(TBL-006 index ammpot)]
    Extract[JSON KV extraction for five sourcetypes]
    App[amm_pot app]
    Dashboard[Eight-panel AMM-Pot SOC dashboard]
    Search[Search and REST 8089]
    HEC --> Index
    Index --> Extract
    Extract --> Dashboard
    App --> Dashboard
    Index --> Search
  end
  Shipper --> HEC
  Analyst[Local SOC analyst] --> Dashboard
  Analyst --> Search
~~~

**[MVP - Implemented]** App files are mounted read-only. Splunk image tag is floating; exact release needs verification.

### V1 platform components

**[V1 - Planned]** CMP-010 Control Plane API/UI, CMP-011 identity/tenant/policy/profile registry, CMP-012 enrollment/signed release manager, CMP-013 fleet health/audit/retention. They may deploy as separate containers or managed services; packaging and framework are not selected. They are not part of current Compose.

### CMP-010..013 — V1 Control Plane component view

**[V1 - Planned]** This is a logical component diagram, not a statement that these are four selected containers or a deployed service.

~~~mermaid
flowchart LR
  Admin[Tenant and site admins]
  IdP[Customer identity provider]
  Sensor[Authenticated sensor agents]
  Store[(TBL-007..014 PostgreSQL metadata)]
  Objects[(Signed artifact object store)]
  Audit[External audit/monitoring sink]
  subgraph CP["V1 Control Plane"]
    UI[Admin web UI]
    API[Versioned Control Plane API]
    Identity[CMP-011 identity, tenant and policy]
    Profiles[CMP-011 profile registry]
    Lifecycle[CMP-012 enrollment and release]
    Fleet[CMP-013 health, audit and retention]
    UI --> API
    API --> Identity
    API --> Profiles
    API --> Lifecycle
    API --> Fleet
  end
  Admin --> UI
  Identity <-->|OIDC or SAML| IdP
  Identity --> Store
  Profiles --> Store
  Profiles --> Objects
  Lifecycle --> Store
  Lifecycle --> Objects
  Sensor <-->|signed config and health| Lifecycle
  Sensor --> Fleet
  Fleet --> Store
  Fleet --> Audit
~~~

## 2. Component catalog

| ID | Name | Responsibility | Owned data | Dependencies | Related requirements |
| --- | --- | --- | --- | --- | --- |
| CMP-001 | Edge gateway | Traffic routing, limits, client evidence | Edge JSONL records and in-memory limiter state | CMP-002, CMP-003, Docker networks | FR-001, FR-002; NFR-001, NFR-004 |
| CMP-002 | Persona/process core | PLC protocol persona, shared process and bridge | TBL-003; Conpot/physics JSONL | Conpot deps; CMP-001, CMP-003 | FR-001, FR-003, FR-004, FR-007 |
| CMP-003 | HMI decoy | HMI UI/API, local auth, control bridge, audit | In-memory sessions; HMI JSONL | CMP-002, CMP-001 | FR-005, FR-006; NFR-005, NFR-006 |
| CMP-004 | Shipper | Tail/correlate/redact/queue/deliver | TBL-002; derived event payloads | CMP-001/002/003 logs; CMP-005/006 | FR-008..011; NFR-011, NFR-014 |
| CMP-005 | AI service | Feature windows, classification and evidence | TBL-004, TBL-005 | FastAPI, NumPy, sklearn; CMP-004 | FR-012, FR-013 |
| CMP-006 | Splunk + AMM app | Index/search/dashboard | TBL-006 | Splunk image; CMP-004 | FR-014 |
| CMP-007 | Event contracts/transport | Versioned schema, sensor buffer and platform routing | Future event envelopes and delivery state | CMP-004, CMP-009, CMP-013 | FR-008..011, NFR-011, NFR-014 |
| CMP-008 | Analytics governance | Model registry, evaluation, policy and feedback gates | Model versions, evaluation evidence | CMP-005, CMP-013 | FR-012, FR-013, FR-020 |
| CMP-009 | SIEM/case connector | Customer-specific delivery and case mapping | Connector config and delivery status | CMP-004, CMP-006, customer tools | FR-014, FR-021 |
| CMP-010 | Control Plane API/UI | Tenant/site/sensor/profile admin | Control API resources | CMP-011..013, TBL-007..014 | FR-016, NFR-007 |
| CMP-011 | Identity/tenant/policy/profile registry | IdP, RBAC, tenant scope, approved profile | TBL-007..010, identity metadata | Customer IdP, PostgreSQL | FR-016, FR-017, FR-020 |
| CMP-012 | Enrollment/release lifecycle | Device identity, signed config/image, staged update/rollback | Enrollment and release state | Registry, signing service, CMP-013 | FR-018 |
| CMP-013 | Fleet health/audit/governance | Health, event retention, audit, backup/export/delete | TBL-014 and operational state | CMP-007, CMP-010..012, object store | FR-019..021; NFR-011..014 |

### TBL store catalog

These identifiers are the canonical store names used in Documents 05 and 06.

| ID | Logical store | Status | Component/owner | Purpose |
| --- | --- | --- | --- | --- |
| TBL-001 | Service JSONL event files | [MVP - Implemented] | CMP-001, CMP-002, CMP-003 | Edge, Conpot, HMI and physics event records |
| TBL-002 | Shipper state and outbox | [MVP - Implemented] | CMP-004 | File cursors, joins, actor history and pending delivery |
| TBL-003 | Conpot Databus/process image | [MVP - Implemented] | CMP-002 | Volatile shared Modbus/S7/HMI state |
| TBL-004 | AI actor windows | [MVP - Implemented] | CMP-005 | Per-source recent event deques |
| TBL-005 | AI model artifacts and metadata | [MVP - Implemented] | CMP-005 | Synthetic model binaries and metadata |
| TBL-006 | Splunk ammpot index | [MVP - Implemented] | CMP-006 | Indexed event documents |
| TBL-007 | Tenants | [V1 - Planned] | CMP-011 | Tenant identity and residency policy |
| TBL-008 | Sites | [V1 - Planned] | CMP-011 | Tenant-owned deployment locations |
| TBL-009 | Decoy nodes | [V1 - Planned] | CMP-011/CMP-013 | Sensor identity, profile, status and heartbeat |
| TBL-010 | Plant profiles | [V1 - Planned] | CMP-011 | Versioned approved persona metadata |
| TBL-011 | Honey tokens | [V1 - Planned] | CMP-011 | Nonsecret token metadata and secret references |
| TBL-012 | Threat actors | [V1 - Planned] | CMP-008/CMP-013 | Tenant-scoped pseudonymous behavior clusters |
| TBL-013 | Incidents | [V1 - Planned] | CMP-009/CMP-013 | Case workflow and event references |
| TBL-014 | Audit logs | [V1 - Planned] | CMP-013 | Append-only privileged action records |

## 3. Interfaces, inputs, outputs, state, errors, scaling

### CMP-001 Edge
- **Provided:** TCP routes 502→core 5020, 102→10201, 2121/passive→same, HTTP edge 8080→HMI 8080; UDP 16100→core 1161.
- **Required:** internal core/HMI reachability; writable event volume.
- **Inputs/outputs:** source socket, protocol bytes, HTTP request; forwarded response; edge JSONL.
- **State:** per-IP tokens/concurrency in memory; event writer mutex.
- **Errors:** rate_limited, backend_connect_failed, session timeout, reverse proxy failures.
- **Scale:** one process; limiter map max 10,000 IP records; no horizontal shared state. Multiple replicas would fragment limits and source-port correlation.

### CMP-002 Core
- **Provided:** Modbus :5020, S7comm :10201, FTP :2121/passive 30000–30015, SNMP UDP :1161, private bridge :9001.
- **Required:** Databus, profile files, log volume, tmpfs and env credentials.
- **State:** volatile process image, model internals, generated runtime FTP profile.
- **Errors:** protocol parser/session errors; bridge 400 invalid values/body, 404 path, 413 body limit; event append failure logged.
- **Scale:** one persona per process; replicated sensors require unique identity/config and independent state.

### CMP-003 HMI
- **Provided:** GET /, /api/state, /api/registers, /diagnostics, /backup/PBS04_Register_Map.csv; POST /login, /logout, /api/control.
- **Required:** core bridge and secrets; writable HMI event volume.
- **State:** 30-minute session map in memory; restart invalidates sessions.
- **Errors:** 401 auth/control, 400 invalid login/control, 502 bridge unavailable, 404 unknown route.
- **Scale:** single process; sessions are not shared across replicas. Current HTTP has no TLS.

### CMP-004 Shipper
- **Provided:** no inbound user API; pulls JSONL and pushes AI/HEC.
- **Required:** shared event files, writable state volume, HEC token, AI and Splunk network.
- **State:** cursors, edge correlation map, actor histories, pending deliveries, retry timers.
- **Errors:** malformed source line becomes parse-error record; network/non-2xx retries; outbox full pauses reading.
- **Scale:** single writer by design; multiple replicas could duplicate file reads/state and are unsupported.

### CMP-005 AI
- **Provided:** GET /health, POST /ingest on 9200.
- **Required:** model artifacts generated at image build; incoming JSON.
- **State:** per-IP deques in memory, max 500 events/IP over 300 sec.
- **Errors:** FastAPI validation errors; malformed evidence may normalize to unknown; no auth/rate-limit endpoint.
- **Scale:** one Uvicorn worker configured; state is process-local; replicas produce different actor windows.

### CMP-006 Splunk
- **Provided:** HEC internal :8088; UI host loopback :8000; REST loopback :8089.
- **Required:** HEC token/password env, persistent Splunk data volume, app mount.
- **State:** indexed events, configuration, users and app.
- **Errors:** HEC non-2xx causes shipper retry; startup may take minutes.
- **Scale:** MVP image/resources are for lab only; enterprise sizing/licensing/HA [Needs Verification].

### CMP-007 through CMP-013 — V1 contracts
All are **[V1 - Planned]**. APIs require versioning, authn/authz, tenant scope, idempotency and audit. Inputs include enrollment, profile releases, health, connector configuration, and analyst feedback. Outputs include signed policy, delivery/health state, alerts and audit. Errors must be typed and support retry or operator action. Horizontal scaling depends on DB/event-store design. No service framework or deployment units are selected.

### CMP-007 — V1 event pipeline contract

**[V1 - Planned]** Provides authenticated sensor event batch intake and delivery receipts. Inputs: versioned event envelopes with tenant/site/sensor, schema revision, event ID and sensitivity class. Outputs: per-event accepted/rejected receipt, retry advice, dead-letter/health state. State: bounded local sensor spool and server-side delivery metadata; high-volume event body may remain in customer SIEM/event store. Errors: auth/tenant mismatch is terminal and audited; schema mismatch is quarantined; transient service errors retry with idempotency key. Scale: batch horizontally; sensor queue is local and independent.

### CMP-008 — V1 analytics governance

**[V1 - Planned]** Provides internal model registry, evaluation record, policy and feedback-approval interfaces. Inputs: model artifact digest, feature schema, validation metrics, approved analyst feedback. Outputs: signed model metadata, deployment eligibility, evaluation report. State: model metadata/evidence in controlled registry; artifacts in object storage. Errors: signature/schema mismatch blocks release; missing evaluation prevents promotion. Scale: inference and evaluation workers may scale separately; model version stays immutable.

### CMP-009 — V1 SIEM/case connector

**[V1 - Planned]** Provides per-tenant connector configuration/test and delivery-status interface; consumes CMP-007 events and CMP-005 analysis; translates fields to selected SIEM/SOAR/case contract. Inputs: event IDs, mapping, secret reference, destination. Outputs: sink receipt, alert/case reference and retry status. State: connector metadata and per-sink cursor/status, never raw credential. Errors: TLS/auth/schema rejection is surfaced; transient errors retry; permanent records go to controlled dead letter. Scale: workers partition by tenant/destination, preserve ordering where required.

### CMP-010 — V1 Control Plane API and UI

**[V1 - Planned]** Provides browser UI and versioned REST API for tenants, sites, nodes, profiles, policy, connector and incident workflows. Inputs: IdP-authenticated admin request with expected revision and idempotency key. Outputs: authorized resource response, audit reference, asynchronous job status. State: no direct business state outside CMP-011..013. Errors: 401/403 auth/policy, 404 scoped resource, 409 revision conflict, 422 validation, 429 policy/rate limit, 5xx transient. Scale: stateless API/web instances behind authenticated ingress.

### CMP-011 — V1 identity, tenant, policy and profile registry

**[V1 - Planned]** Provides auth callback/claim mapping, tenant/resource authorization, profile CRUD/approval and honey-token metadata. Inputs: OIDC/SAML identity assertions, admin policy changes, profile schema/artifact metadata. Outputs: policy decision, tenant-scoped resource list, approved profile revision and token reference. State: TBL-007..011 plus external IdP subject mappings; no password or token secret bytes. Errors: fail closed on admin mutation, reject cross-tenant IDs, retain audit context. Scale: stateless policy/API with relational transactions and measured caching.

### CMP-012 — V1 sensor enrollment and signed release

**[V1 - Planned]** Provides short-lived enrollment, sensor certificate identity, signed config/profile/image manifest fetch, stage/ack/rollback. Inputs: bootstrap credential, sensor public identity, current software/config revision, health result. Outputs: signed artifact reference, desired revision, revocation/rollback decision. State: enrollment and rollout state, signature metadata, artifact digest/object URI. Errors: bad signature, expired enrollment, invalid schema or unhealthy canary does not activate; sensor continues last good revision. Scale: stateless artifact delivery with durable rollout state; signing key isolated from API runtime.

### CMP-013 — V1 fleet health, audit and data governance

**[V1 - Planned]** Provides sensor heartbeat, queue/delivery health, audit query, retention/export/delete workflow and backup status. Inputs: signed/identified health report, audit context, tenant retention request. Outputs: fleet status, alert, deletion/export job status and audit trail. State: TBL-014 plus node operational metadata, backup pointers and retention jobs. Errors: stale heartbeat is unknown/offline by policy; failed delete/export is visible and retryable; audit write failure blocks privileged mutation. Scale: ingest partitions by tenant/node, with audit retention and monitoring independent from sensor protocol path.

## 4. Interactions and sequence diagrams

### Sensor profile enrollment — planned

~~~mermaid
sequenceDiagram
  participant Admin as Tenant or site admin
  participant CP as CMP-010 Control Plane
  participant Id as CMP-011 identity and policy
  participant Release as CMP-012 enrollment/release
  participant Sensor as Sensor node
  participant Health as CMP-013 fleet health

  Admin->>CP: Assign approved profile to sensor
  CP->>Id: Authorize tenant, role, site and action
  Id-->>CP: Policy decision and audit context
  CP->>Release: Create signed config revision
  Sensor->>Release: Outbound authenticated enrollment/poll
  Release-->>Sensor: Signed profile and expiry
  Sensor->>Sensor: Verify signature and stage config
  Sensor-->>Health: Health/version/active profile acknowledgement
  Health-->>CP: Update fleet inventory
  alt Invalid signature or invalid schema
    Sensor-->>Health: Reject config and report failure
    Sensor->>Sensor: Continue last-known-good profile
  else Healthy activation
    Sensor-->>Release: Acknowledge active revision
  end
~~~

### Current data path

~~~mermaid
sequenceDiagram
  participant Edge as CMP-001
  participant Core as CMP-002
  participant HMI as CMP-003
  participant Volume as TBL-001
  participant Ship as CMP-004
  participant AI as CMP-005
  participant SIEM as CMP-006
  Edge->>Core: Forward protocol session
  Edge->>HMI: Proxy HTTP
  Core-->>Volume: Protocol and physics events
  HMI-->>Volume: HMI events
  Edge-->>Volume: Edge events
  Ship->>Volume: Tail read-only
  Ship->>AI: Ingest selected source event
  AI-->>Ship: Analysis result
  Ship->>SIEM: HEC source and actionable analysis
~~~

## 5. Dependency matrix, cycles and SPOFs

Legend: A→B means A requires or sends data to B.

| Component | Depends on | Reverse dependency | Cycles / notes |
| --- | --- | --- | --- |
| CMP-001 | CMP-002, CMP-003, volume | Tester only | Edge is only exposed bridge |
| CMP-002 | profile, Databus, storage | CMP-001, CMP-003 | Core serves HMI bridge but does not call HMI |
| CMP-003 | CMP-002, volume | CMP-001 | HMI→core is one-way request/response; no service cycle |
| CMP-004 | volume, state disk, CMP-005/006 | All event producers | Shipper sends analytics/SIEM but neither can call decoy |
| CMP-005 | model artifact, CMP-004 caller | CMP-004 | No direct cycle |
| CMP-006 | persistent volume, CMP-004 HEC | CMP-004 | No direct cycle |
| CMP-007 | producers, CMP-004, CMP-009 | CMP-010/013 | V1 event flow; avoid sync dependency |
| CMP-010 | CMP-011..013 | Admin/Sensor | API orchestration; services must not call UI |
| CMP-011 | IdP, PostgreSQL | CMP-010/012 | Identity and policy is shared V1 dependency |
| CMP-012 | signing, registry, CMP-013 | Sensor | Release manager must not change running sensor unsafely |
| CMP-013 | DB/object store/CMP-007 | CMP-010..012 | Monitoring failure must not stop decoy service |

**Current SPOFs:** edge per host, core persona/process image, HMI, one shipper state file, one AI process/window, Splunk instance, host disk/volumes, Docker daemon. There is no HA. Event volume is a shared coupling point. Shipper is the single reader/state owner. **V1 SPOFs to remove/contain:** Control Plane API, identity, DB, signing service, event routing and registry require availability/failure analysis; sensor must continue safely when any is unavailable.

## 6. Reusable, shared, and third-party components

| Component/dependency | Current use | Version evidence/status |
| --- | --- | --- |
| Conpot | Protocol server/template engine in isolated core | Source copy commit dbf83d5; package 0.6.0; GPL-2.0-only |
| pymodbus | Modbus server dependency | pyproject pin 3.11.4 |
| FastAPI/Uvicorn | AI API | 0.115.8 / 0.34.0 pins |
| NumPy/scikit-learn/joblib | Feature and model implementation | 2.2.3 / 1.6.1 / 1.4.2 pins |
| Go standard library | Edge/HMI/shipper networking, JSON, synchronization | go.mod declares 1.23; no external Go module requirements |
| Python core dependencies | Protocol core | uv.lock exists; pyproject has ranges/pins and one VCS dependency; image installs uv unpinned |
| Splunk | Local index, HEC, UI/search | splunk/splunk:latest; exact version [Needs Verification] |
| Docker/Compose | Current local packaging and network isolation | Host/runtime versions [Needs Verification] |
| PostgreSQL, object storage, OIDC, signing | Target platform services | [V1 - Planned], product choices not selected |
| TimescaleDB | Optional time-series extension | [V1 - Planned], use only after workload validation |

GPL-2.0 boundary is not legally determined by the process/container architecture. Track upstream notices and modifications and obtain counsel review before distribution.

## 7. Component test strategy

This section maps existing tests and proposed gaps; tests are not asserted to have been run as part of this documentation task.

| Component | Existing test/evidence | Missing V1 test coverage |
| --- | --- | --- |
| CMP-001 | tests/red_team_sim.py scans ports, verifies rate/concurrency limit, persistent Modbus session and FTP/SNMP/HTTP paths; verify_stack checks network boundaries | Fuzzing, flood/resource envelopes, IPv6/proxy spoofing, payload privacy, TLS |
| CMP-002 | red_team_sim checks Modbus writes, S7 DB1, S7 STOP/START, UMAS, SNMP, shared physics and alarm | Protocol conformance per profile, property tests, deterministic replay, profile schema/security |
| CMP-003 | red_team_sim tests public pages, invalid login, unauthenticated control denial, honey login and state update | Password non-leak assertion currently expected to fail until fixed; CSRF, cookie flags, brute force, RBAC |
| CMP-004 | amm-shipper/main_test.go checks write detection, time-skew/source correlation, causal actor attribution, telemetry suppression, FTP redaction | Crash recovery, source rotation/truncation, queue full, HEC/AI outage and duplicate semantics |
| CMP-005 | amm-ai/test_app.py checks byte/Modbus decoding, FTP features, token behavior and synthetic prototype separation | API auth/rate limits, benchmark on representative labels, drift/calibration, adversarial inputs |
| CMP-006 | verify_stack.sh queries five sourcetypes, AI evidence, joins, process chart query and dashboard XML | Pinned-version compatibility, retention/restore, load/licensing and role test |
| CMP-010..013 | No current tests | Tenant isolation, IdP, signed update/rollback, audit, retention/delete/export, restore and multi-site failure |

## 8. Repository and folder structure

### Current repository

~~~text
AMM-Pot/
├── README.md
├── UPSTREAM.md
├── docker-compose.yml
├── .env.example
├── amm-edge/
│   ├── Dockerfile
│   ├── go.mod
│   └── main.go
├── amm-hmi/
│   ├── Dockerfile
│   ├── go.mod
│   └── main.go
├── amm-shipper/
│   ├── Dockerfile
│   ├── go.mod
│   ├── main.go
│   └── main_test.go
├── amm-ai/
│   ├── Dockerfile
│   ├── app.py
│   ├── train.py
│   ├── requirements.txt
│   └── test_app.py
├── amm-pot-core/
│   ├── Dockerfile
│   ├── LICENSE.txt
│   ├── UPSTREAM source copy under conpot/
│   ├── entrypoint.py
│   ├── pyproject.toml
│   ├── uv.lock
│   └── conpot/templates/oil_pump_station/
├── splunk/apps/amm_pot/
│   ├── default/
│   │   ├── app.conf
│   │   ├── indexes.conf
│   │   └── props.conf
│   └── local/data/ui/views/ammpot_soc.xml
├── tests/
│   ├── red_team_sim.py
│   └── verify_stack.sh
└── work/bin/docker-compose
~~~

### V1 additions — planned logical layout

~~~text
platform/
├── control-plane-api/
├── control-plane-web/
├── identity-policy/
├── profile-registry/
├── enrollment-release/
├── fleet-health-audit/
├── event-contracts/
├── siem-connectors/
├── migrations/
└── deploy/
sensor-package/
├── signed-manifests/
├── host-network-policy/
├── update-agent/
└── offline-install/
profiles/
├── schema/
└── pbs04/
docs/
├── security/
├── operations/
└── api/
~~~

These paths are design proposals, not existing repository directories. The V1 source boundary, language choices and release repository layout remain open.
