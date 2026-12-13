# 03 — Software Architecture Document

This document describes the target enterprise software architecture and its current six-container foundation. **[MVP - Implemented]** identifies repository behavior; **[V1 - Planned]** and **[Later - Roadmap]** identify target components or behavior.

## 1. Architectural goals, constraints and quality scenarios

### Goals

- Preserve a locally safe sensor data plane independent of Control Plane availability (FR-001, FR-018, FR-019).
- Provide a coherent, versioned plant persona and process image (FR-003, FR-004).
- Collect evidence out of band and expose correlation uncertainty (FR-008..011).
- Separate source evidence, derived analytics, model governance and SIEM delivery (FR-012..014, FR-021).
- Add tenant, role, lifecycle, recovery and data-governance services for enterprise use (FR-016..020).
- Keep vendor-specific integrations behind service boundaries.

### Constraints

- Current Conpot-derived core declares GPL-2.0-only; legal boundary unresolved.
- Current Compose stack is six services, one profile, one host; no orchestration/fleet services.
- Current AI model is trained on synthetic generated data.
- Current edge/HMI use HTTP/cleartext protocol surfaces; local setup default binds loopback.
- Current event and actor state are mostly process memory or local files.
- Hardware, VM environment, customer egress and regulatory constraints are not yet specified.

### Quality attribute scenarios

| Attribute | Scenario and acceptance |
| --- | --- |
| Safety | If a profile or network changes, automated policy test demonstrates sensor cannot route to a real PLC or Control Plane via decoy interface. |
| Availability | If WAN/Control Plane is down for 30 minutes, sensor continues approved decoy profile and queues within declared capacity; health reports last contact and queue age. |
| Performance | At NFR-001 reference load, process cycle p99 <150 ms, gateway-added p95 <50 ms, HMI API p95 <500 ms. [V1 - Planned], not measured. |
| Security | A tenant user attempts cross-tenant object access; API and DB reject it and audit denial. [V1 - Planned] |
| Privacy | A supplied login password appears nowhere in application logs, queue, SIEM or support trace. Current HMI violates this scenario. |
| Recoverability | Restore a Control Plane backup and redeploy a sensor to RPO/RTO targets in Document 01; record measured result. |
| Observability | Within 60 seconds of sensor buffer growth or sink failure, operator sees queue bytes/age and failed destination. [V1 - Planned] |
| Explainability | Every AI alert carries original event IDs, feature window, model/rule version, evidence and confidence limits. |
| Maintainability | A signed profile/image can be rolled out to a canary and rolled back without source modification or loss of last-good config. [V1 - Planned] |

## 2. Architecture style and justification

The solution uses an **isolated multi-service sensor** with a local event-driven telemetry pipeline, a shared-databus PLC model inside the protocol process, and a separate tenant-aware management plane.

- **[MVP - Implemented]** A Go edge handles external TCP/UDP/HTTP traffic. Core/HMI are decoy-network only. JSONL records cross to the shipper through a volume. AI and Splunk are distinct SOC-network services.
- **[MVP - Implemented]** Conpot protocol handlers and OilPlantCycle share one Databus image guarded by data_lock; HMI bridge reads/changes this same state.
- **[V1 - Planned]** Sensor services expose explicit versioned contracts to enrollment, configuration, event delivery, health and policy services. Control Plane does not synchronously gate each decoy protocol request.
- **[V1 - Planned]** A logical Control Plane API/UI, tenant and identity service, profile registry, signed lifecycle service, fleet health/audit service and relational store comprise the enterprise management plane.

This style limits blast radius and allows local operation but creates event-ordering and correlation complexity. A single-process custom stack would simplify some local calls but increase protocol implementation and maintenance burden. A centralized cloud-only sensor would risk turning WAN availability into a dependency for deception operation.

## 3. Container diagram — C4 Level 2

All six current containers are included. The Control Plane container is planned and shown separately.

~~~mermaid
flowchart TB
  Tester[Authorized tester]
  subgraph Host["MVP local host"]
    subgraph Exposed["amm-pot-exposed"]
      Edge["amm-edge :502 :102 :2121 :16100/udp :30000-30015 :8080"]
    end
    subgraph Decoy["amm-pot-decoy internal"]
      Core["amm-pot-core :5020 :10201 :2121 :1161/udp :9001"]
      HMI["amm-hmi :8080"]
    end
    subgraph SOC["amm-pot-soc"]
      Shipper["amm-shipper"]
      AI["amm-ai :9200"]
      Splunk["splunk :8088 :8000 :8089"]
    end
    Logs[(Shared event volume)]
    State[(Shipper state volume)]
    SplunkData[(Splunk data volume)]
    Agent["V1 sensor management agent"]
    Edge --> Core
    Edge --> HMI
    Core --> HMI
    Edge --> Logs
    Core --> Logs
    HMI --> Logs
    Logs -->|read-only mount| Shipper
    Shipper --> State
    Shipper --> AI
    Shipper --> Splunk
    Splunk --> SplunkData
  end
  Tester --> Edge
  subgraph Future["V1 management plane"]
    CP["Control Plane API/UI"]
    Identity["Identity and tenant policy"]
    Registry["Profile and signed release registry"]
    Fleet["Fleet health, audit and retention"]
    DB[(PostgreSQL metadata)]
    CP --> Identity
    CP --> Registry
    CP --> Fleet
    Identity --> DB
    Registry --> DB
    Fleet --> DB
  end
  Agent <-->|authenticated config and health| CP
~~~

The MVP topology binds host-published protocols on loopback by default. Splunk host UI and REST are also loopback-published. HEC and AI are internal to the SOC network. The diagram's future management paths do not exist in current Compose.

## 4. Logical layers, modules, and dependency rules

| Layer | Modules | Status and dependency rule |
| --- | --- | --- |
| Interaction/ingress | Edge TCP/UDP forwarding, HTTP proxy, FTP PASV rewrite, limiter, payload tap | [MVP - Implemented] May depend on standard library and backend routes; must not depend on AI/Splunk for response. |
| Persona/protocol | Conpot protocol servers, template TOML, FTP virtual files, SNMP identity | [MVP - Implemented] Core owns protocol behavior and profile-bound state. |
| Process simulation | OilPlantCycle, Modbus register blocks, S7 DB1/M/I/Q maps, private state bridge | [MVP - Implemented] Core process model mutates shared Databus under data_lock. |
| HMI | Go HTTP routes, in-memory session map, HTML, audit JSONL | [MVP - Implemented] HMI is a client of private core bridge; never owns a second process image. |
| Event producers | Edge, Conpot JSON logger, HMI logger, physics event writer | [MVP - Implemented] Producers append local JSONL; events are separate evidence sources. |
| Collection/correlation | Shipper file tail, cursor, source-port join, actor history, redaction, outbox | [MVP - Implemented] Read-only log volume; downstream senders do not call into decoy network. |
| Behavior analysis | Normalizer, feature windows, Modbus/FTP decoders, RF classifier, IsolationForest, rule refinement | [MVP - Implemented] One API process; future model governance is separate. |
| SIEM/analyst | Splunk index/app/dashboard | [MVP - Implemented] Customer SIEM connector boundary planned in CMP-009. |
| Fleet management | Tenant API, identity/policy, profile registry, enrollment, release, health/audit | [V1 - Planned] Must not be a synchronous dependency of decoy protocol transactions. |
| Governance | Case, retention/export/delete, model registry and analyst feedback | [V1 - Planned] Raw evidence is immutable; derived/feedback data has explicit provenance. |

Dependency rules for V1: services communicate through versioned API/event contracts; shared database is not a general cross-service integration layer; tenant identity is verified at every API boundary; sensor receives signed configuration and reports health but does not expose management endpoints to decoy networks; model training never consumes customer data without recorded authorization.

## 5. Runtime views and failure flows

### 5.1 Persistent Modbus write to physics, S7, shipper, AI, Splunk

~~~mermaid
sequenceDiagram
  participant Client as Tester
  participant Edge as CMP-001 edge
  participant Core as CMP-002 core
  participant Model as OilPlantCycle
  participant Logs as JSONL volume
  participant Ship as CMP-004 shipper
  participant AI as CMP-005 AI
  participant SIEM as Splunk HEC

  Client->>Edge: Persistent Modbus TCP session
  Edge->>Core: Proxy request; preserve backend local source port
  Core-->>Logs: NEW_CONNECTION and Modbus event records
  loop Modbus request sequence
    Client->>Edge: FC03 read or FC05/06/15/16 write
    Edge->>Core: Forward on same backend socket
    Core->>Model: Shared holding/coil image updated
    Model->>Model: Next scan updates process outputs
    Model-->>Core: Same Databus values mapped to S7 DB1
    Model-->>Logs: setpoint/alarm/physics event
  end
  Ship->>Logs: Tail JSONL and correlate backend_local_port to src_port
  Ship->>AI: POST source event to /ingest
  AI-->>Ship: Per-IP window analysis and evidence
  Ship->>SIEM: Source events and actionable AI result
  alt Correlation or delivery succeeds
    SIEM-->>Ship: HEC accepted
  else Core event lacks port join
    Ship-->>SIEM: Preserve raw event with unknown source/session
  else AI or SIEM unavailable
    Ship->>Ship: Retain cursor and bounded persistent outbox; exponential retry
  end
~~~

**Current nuance:** a persistent client socket can produce multiple core request records under one Conpot source port; edge event provides backend local source port. Shipper uses a time-bounded join, not a shared cryptographic request ID. Physics events can be attributed by recent actor history for origin protocol/HMI; concurrent actors may be ambiguous.

### 5.2 FTP honey-file retrieval followed by HMI honey-token use

~~~mermaid
sequenceDiagram
  participant Client as Tester
  participant Edge as CMP-001 edge
  participant Core as CMP-002 FTP
  participant HMI as CMP-003 HMI
  participant Logs as Shared JSONL
  participant Ship as CMP-004 shipper
  participant AI as CMP-005 AI
  participant SIEM as Splunk

  Client->>Edge: FTP login and RETR decoy credential file
  Edge->>Core: Proxy FTP control and passive data ports
  Core-->>Logs: FTP USER/PASS/RETR request and response events
  Ship->>Logs: Read FTP JSONL
  Ship->>Ship: Replace PASS argument with [REDACTED]
  Client->>Edge: HTTP HMI login using obtained decoy pair
  Edge->>HMI: Reverse-proxy with session/source headers
  HMI->>HMI: Compare against operator and honey-token pairs
  HMI-->>Logs: login_attempt with honey_token_hit and auth result
  Note over HMI,Logs: Current event also contains password_tried; security blocker
  Ship->>AI: Send source-IP events into sliding window
  AI->>AI: Feature extraction, rule refinement and evidence
  AI-->>Ship: Analysis result
  Ship->>SIEM: HMI, FTP and AI records
  alt All services available
    SIEM-->>Ship: Index events
  else AI/HEC unavailable
    Ship->>Ship: Queue and retry within capacity; overflow pauses file reading
  end
~~~

**MVP caveat:** The same configured HONEY_TOKEN_USER/PASSWORD is used for FTP and HMI honey-token matching. HMI accepts that pair for the same control permissions as operator credentials. HMI log currently stores submitted password, and HMI audit is not redacted by FTP-specific redaction. Do not use this flow with real or reused secrets.

### 5.3 AI and Splunk outage/retry

~~~mermaid
sequenceDiagram
  participant Producer as Event producers
  participant Volume as JSONL files
  participant State as Persistent shipper state
  participant Ship as CMP-004 shipper
  participant AI as CMP-005 AI
  participant HEC as Splunk HEC
  Producer->>Volume: Append event line
  Ship->>Volume: Read from persisted inode/offset cursor
  Ship->>Ship: Assign SHA-256(source,inode,offset); persist pending event
  par HEC path
    Ship->>HEC: POST source event
    HEC--xShip: Timeout or non-2xx
    Ship->>Ship: Exponential retry, maximum 1 minute
  and Analysis path
    Ship->>AI: POST /ingest
    AI--xShip: Timeout or non-2xx
    Ship->>Ship: Independent AI retry, maximum 1 minute
  end
  alt Destinations recover before outbox cap
    Ship->>AI: Retry pending event
    AI-->>Ship: Analysis
    Ship->>HEC: Retry source and actionable analysis
    HEC-->>Ship: Accepted
    Ship->>State: Persist delivery state and release completed item
  else Outbox reaches 50,000 events or 64 MiB
    Ship->>Volume: Pause source offset at unread line
    Note over Ship: Current stack logs capacity but has no product health alert contract
  end
~~~

Current HEC/AI retries are separate; an item remains pending until required paths complete. Delivery can be at-least-once around crashes; event_id is useful for search/dedup but does not establish end-to-end exactly-once behavior. V1 must expose queue bytes, oldest age, retry count, sink health and overflow policy.

## 6. Cross-cutting concerns

- **Authentication:** [MVP - Implemented] HMI credentials from environment and 30-minute process-memory session; Splunk local admin/HEC token; no auth on core bridge or AI ingest. [V1 - Planned] OIDC/SAML user identity, MFA through IdP, mTLS service identity, scoped credentials.
- **Authorization:** MVP has no roles; honey token grants operator control. V1 applies tenant+role+resource policy at every API and persistence query.
- **Secret handling:** core renders FTP credentials into tmpfs runtime profile. FTP PASS is redacted in shipper. HMI stores password_tried, a critical gap. HEC TLS verification is disabled in current config.
- **Logging:** JSONL event files have common timestamp/event semantics but different schemas. Edge/HMI append files; Conpot uses canonical event schema; physics emits process_state. Shipper normalizes and adds event_id.
- **Monitoring:** AI/Splunk Compose health checks; no fleet health metrics or alert API. V1 includes queue lag, sink status, sensor version, profile version and last contact.
- **Error handling:** HMI bridge failures become 502; malformed controls 400; event parser creates source_parse_error; delivery retries with bounded exponential backoff. V1 needs dead-letter policy and operator alert.
- **Caching:** HMI sessions and AI actor windows are in memory; there is no shared cache. V1 may use a distributed cache only for a measured need; authoritative state remains durable.
- **Configuration:** environment values and Compose routes in MVP; profile TOML and generated tmpfs copy for core. V1 uses versioned signed config with schema validation, staged application, last-good rollback and audit.
- **Concurrency:** Conpot Databus RLock protects process image; Go limiter/event writers/session map use mutexes; shipper current main loop serializes state; AI uses lock around actor windows.
- **Time:** UTC RFC3339Nano event timestamps where implemented; time synchronization and skew telemetry need V1 design.
- **Data minimization:** payload tap capped at 256 bytes, but payload can contain sensitive information. V1 needs configurable capture policy, redaction, access control and retention.

## 7. API and communication strategy

Current synchronous interfaces: decoy protocols, HMI HTTP, private bridge, AI ingest, Splunk HEC. Current asynchronous path: JSONL append followed by shipper polling every 500 ms. Future management uses versioned APIs and outbound authenticated sensor channel. Future event transport should support bounded local durability, schema compatibility, replay and sink-specific delivery. Full contracts/examples are in Document 06.

No current API is a supported enterprise public contract. Core bridge/AI are internal and unauthenticated; do not publish them outside the expected network.

## 8. Technology stack and alternatives

| Technology | Observed version/evidence | Use and alternative |
| --- | --- | --- |
| Go | go.mod declares Go 1.23; Docker builder tag golang:1.23-alpine | Edge/HMI/shipper; stdlib services. Exact patch/build needs verification. |
| Alpine | runtime tag 3.21 in Go Dockerfiles | Small Go runtime; pin digest for production. |
| Python AI | python:3.12-slim; FastAPI 0.115.8, Uvicorn 0.34.0, NumPy 2.2.3, scikit-learn 1.6.1, joblib 1.4.2 | Feature processing/model API; alternatives require benchmark and model migration. |
| Python core | python:3.14 and python:3.14-slim; Conpot package version 0.6.0; pyproject requires >=3.14 | Conpot-derived protocol core; exact base patch [Needs Verification]. |
| Conpot dependencies | uv.lock present; some pyproject ranges and direct VCS dependency | Lockfile supports reproducibility; image build installs uv without a pinned version. |
| Splunk | splunk/splunk:latest | Local index/UI/HEC; exact deployed version [Needs Verification]. |
| Docker Compose | docker-compose.yml defines six services | Local lab; production packaging/orchestration remains a V1 decision. |
| V1 Control Plane | No framework or version selected | Prefer supported stack with OIDC, relational integrity, migrations, observability, signed release support; decide after team/customer constraints. |
| V1 event transport | No broker selected | Start with sensor-local durable queue plus authenticated HTTPS batch contract; add broker only if measured throughput/fan-out requires it. |
| V1 database | No DB in MVP | PostgreSQL for relational tenant/config/audit; TimescaleDB only after time-series workload analysis. |

## 9. Deployment architecture and CI/CD

### Current deployment

**[MVP - Implemented]** Local Compose builds edge/HMI/shipper from Go Dockerfiles, AI from Python Dockerfile and Conpot core from its Dockerfile; Splunk image is pulled. Compose sets resource limits, read-only filesystems and networks. README documents manual start/stop and verify_stack. Containers do not auto-start after reboot.

### Target release pipeline

**[V1 - Planned]** PR checks: formatting, unit, static analysis, dependency and secret scans, container build, SBOM, vulnerability policy, schema compatibility, Mermaid/docs/link checks. Release: build immutable digests; sign artifacts/config/models; attach provenance; run isolated integration/red-team profile tests; publish to controlled registry; staged/canary deployment; health gate; automated rollback; record release in audit.

**[MVP - Implemented]** Tests include amm-ai/test_app.py, amm-shipper/main_test.go, tests/red_team_sim.py, tests/verify_stack.sh and core test suite. The top-level repository snapshot has no CI release pipeline evident. Do not imply that integration tests run automatically.

## 10. Architecture Decision Records

### ADR-001 — Three network zones
- **Context:** Exposed decoy services, PLC/HMI internals, and SOC services have different trust needs.
- **Decision:** MVP uses exposed, internal decoy, and SOC Docker networks; edge bridges exposed/decoy. V1 retains equivalent host/network zones.
- **Alternatives:** One flat bridge; host networking; separate VMs per service.
- **Consequences:** Smaller direct reachability; edge is a critical bridge and must be hardened. Docker network membership alone is not proof of customer firewall safety.
- **Status:** MVP implemented; production mapping requires site review.

### ADR-002 — Go edge records backend local port
- **Context:** Conpot sees proxied socket source port rather than original client IP.
- **Decision:** Edge records backend_local_port before forwarding; shipper joins it to Conpot src_port and attaches real_src_ip/session within time window.
- **Alternatives:** Trust forwarded headers in protocols; packet sniffing; change every core protocol logger.
- **Consequences:** Non-invasive and deterministic in local topology, but NAT, port reuse, process restart and time skew need explicit treatment. V1 should add sensor-generated join ID.
- **Status:** MVP implemented.

### ADR-003 — Isolated Conpot core and runtime secret rendering
- **Context:** Existing protocol behavior is based on source declaring GPL-2.0-only; FTP credentials are deployment-specific.
- **Decision:** Keep core as separate process/container and render secret values into a tmpfs profile copy before startup; preserve notices.
- **Alternatives:** Embed protocol code in Go services; hard-code profile secrets; rewrite from scratch.
- **Consequences:** Clear process/deployment boundary and avoids embedding raw config secret in image. It does not settle legal status of the combined product. Counsel review is mandatory.
- **Status:** MVP implemented; commercial legal position [Needs Verification].

### ADR-004 — OilPlantCycle synchronizes shared Modbus/S7 image
- **Context:** Separate telemetry fixtures drift across protocols.
- **Decision:** One process model mutates shared Conpot Databus under data_lock and maps six readings plus three commands into S7 DB1 and Modbus blocks.
- **Alternatives:** Static register values; duplicated HMI state; external simulator service.
- **Consequences:** Coherent local response and easy test; current formulas are approximations and model fidelity is not validated.
- **Status:** MVP implemented; domain-calibrated model planned.

### ADR-005 — Random Forest + IsolationForest + rule refinement
- **Context:** Need a local behavior class and anomaly signal with evidence.
- **Decision:** Train sklearn models from deterministic synthetic feature windows; apply explicit rules for honey-token, repeated failures, setpoint deviation/alarm, rate, service and enumeration; return model and final class plus reasoning.
- **Alternatives:** Rules only; unsupervised only; deep model; external hosted inference.
- **Consequences:** Explainable prototype with low external dependency; synthetic performance does not prove field efficacy; rules/models require validation and version governance.
- **Status:** MVP implemented; validation and model governance planned.

### ADR-006 — Disk-backed shipper state and bounded outbox
- **Context:** SIEM/AI outages must not block decoy protocol handling.
- **Decision:** Shipper tails JSONL, persists file cursors and pending events in state.json, retries HEC/AI with exponential backoff, caps queue at 50,000 events/64 MiB.
- **Alternatives:** Synchronous protocol-to-SIEM writes; in-memory queue; embedded broker.
- **Consequences:** Decouples decoy from downstream; local durability depends on host volume; queue saturation pauses source reading; no exactly-once guarantee.
- **Status:** MVP implemented; encryption/health/dead-letter policy planned.

## 11. Risks and technical debt

1. **Credential exposure:** HMI audit persists password; release blocker. Remove the field, sanitize historical data and add leak tests.
2. **TLS trust:** HEC client skips certificate verification; enable CA validation.
3. **Public/internal APIs:** AI ingest and core bridge lack auth; maintain network restrictions and add service identity before expanding topology.
4. **HMI role design:** honey token and operator are equivalent; separate decoy signal from authorization.
5. **No tenant/fleet boundary:** Control Plane, tenancy, identity and lifecycle are new V1 work, not incremental UI labels.
6. **Floating artifacts:** pin base and Splunk images; produce SBOM/signatures.
7. **Non-durable AI state:** per-IP windows disappear on restart; decide whether V1 requires replayable windows or accepts stateless rebuild.
8. **Bounded but unobservable queue:** outbox cap pauses file reading; surface health and retention.
9. **Unbounded source JSONL:** add rotation/quota/disk-full handling across edge/HMI/physics events.
10. **Model validity:** synthetic train/test does not measure generalization. Require approved real-world-like evaluation and drift process.
11. **Process fidelity:** simple formulas do not establish industrial realism. Define profile assumptions, units, invariants and OT review.
12. **Legal uncertainty:** container boundary is not a legal boundary determination.
13. **Documentation/API drift:** add schema/link/diagram checks to release pipeline and assign document ownership.
