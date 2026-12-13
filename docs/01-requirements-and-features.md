# 01 — Requirements and Features (PRD)

**Product:** AMM-Pot Dynamic OT Deception and Behavioral Threat Intelligence Platform  
**Baseline reviewed:** AMM-Pot repository snapshot on 2026-12-13  
**Audience:** founders, product, engineering, OT/security teams, design partners, investors.

This PRD describes the full product and its implementation path. The intended platform is broader than the current repository. Labels distinguish present behavior from planned capability.

## 1. Executive summary, problem, and objectives

### Executive summary and product vision

**[V1 - Planned]** AMM-Pot is intended to become a commercial platform for deploying and managing realistic, physics-coupled OT deception environments across enterprise sites. Customers select or author a plant persona, provision isolated sensor nodes near approved network segments, observe attacker interactions, review process consequences, enrich events with behavioral analytics, and route evidence into existing security operations systems. A tenant-aware Control Plane manages profiles, sensor lifecycle, policy, identity, fleet health, data retention, and audit. Site sensors remain locally safe and continue logging during WAN or SIEM outages.

**[V1 - Planned]** Initial candidate markets include Oil & Gas, Water, Energy and Manufacturing; the first beachhead is an open product decision.

**[MVP - Implemented]** The repository is a local lab for one simulated Pipeline Booster Station PBS-04. Six containers implement an edge gateway, Conpot-derived PLC core, fake HMI, log shipper, behavioral analysis API, and Splunk dashboard. Modbus and S7 share mutable process state. The process model emits pump readings and alarms. Edge/session data is correlated with protocol logs and forwarded to Splunk and AI.

### Problem and objectives

OT defenders have few controlled places to observe how tools interact with industrial-looking assets. Static protocol decoys can provide a narrow surface without showing believable consequences across PLC memory, HMI, telemetry, and process signals. Enterprises also need safe deployment, identity, data ownership, SIEM integration, fleet health, and evidence they can assess rather than unexplained scores.

Objectives:

1. Deliver isolated plant personas that never control real OT equipment (FEAT-001..006, FEAT-010).
2. Keep protocol, HMI, and simulated process state coherent (FR-003, FR-004).
3. Capture and correlate source/session, protocol, HMI, and physics evidence (FEAT-007; FR-008..011).
4. Provide explainable analysis and measure it on representative approved data (FEAT-008; FR-012, FR-013).
5. Support customer SIEM/case workflows and fleet visibility (FEAT-009, FEAT-012..015).
6. Establish tenant separation, identity, update, backup, audit, and retention controls before commercial deployment (NFR-004..014).
7. Transition from a one-node local lab to a deployable V1 product without representing the MVP as a finished enterprise platform.

### Product principles

- Safety by isolation: no route to real PLC control and no production writes.
- The data plane continues on last approved config if the Control Plane is unavailable.
- Separate observed fact, inference, and ATT&CK reference.
- Customer controls data location, sharing, retention, and training use.
- Every sensor has identity, signed config, version, health state, and recoverable local state.
- Open-source obligations, safety assumptions, and model limitations stay explicit.

## 2. Scope: current MVP, V1, and Later

| Area | MVP | V1 commercial platform | Later |
| --- | --- | --- | --- |
| Personas | [MVP - Implemented] One fictionalized PBS-04 / SIMATIC S7-300-style booster station | [V1 - Planned] Versioned plant profiles, profile validation and per-sensor assignment | [Later - Roadmap] Customer-specific profile studio and validated sector libraries |
| Protocols | [MVP - Implemented] Modbus/TCP, S7comm, FTP, SNMP/UDP, HTTP HMI | [V1 - Planned] Add protocol families selected with design partners | [Later - Roadmap] IEC-104, DNP3 and protocol-specific plugin ecosystem |
| Process model | [MVP - Implemented] Single formula-based pump approximation | [V1 - Planned] Profile-driven, replayable model with versioned parameters | [Later - Roadmap] Domain-calibrated multi-asset process twin |
| Sensor deployment | [MVP - Implemented] Local Docker Compose, one host | [V1 - Planned] VM/on-prem appliance package, enrollment, updates and health | [Later - Roadmap] Multiple regions and deployment types |
| Control Plane | [MVP - Implemented] None | [V1 - Planned] Tenant/site/sensor/policy/profile/user lifecycle | [Later - Roadmap] Partner and managed-service delegation |
| Event/analytics | [MVP - Implemented] Local file tailer, capped JSON outbox, one AI API, Splunk | [V1 - Planned] Versioned contracts, backpressure, health and customer SIEM connectors | [Later - Roadmap] Opt-in privacy-preserving fleet insights |
| Identity | [MVP - Implemented] Local HMI credentials and Splunk admin setup | [V1 - Planned] SSO, RBAC, service identity, tenant scope, secret rotation | [Later - Roadmap] Fine-grained policy/delegated admin |
| Storage | [MVP - Implemented] Process memory, JSONL, shipper state JSON, Splunk index | [V1 - Planned] PostgreSQL control data; TimescaleDB if justified; object storage for artifacts | [Later - Roadmap] Retention tiers and customer key integrations |
| Availability | [MVP - Implemented] One Compose stack, no HA/SLO | [V1 - Planned] Local buffering, backup/restore and operating objectives | [Later - Roadmap] Regional HA service |
| Compliance | [MVP - Implemented] Some network/container hardening; no certification | [V1 - Planned] Threat model and IEC 62443 alignment assessment | [Later - Roadmap] Independent assurance if justified and achieved |

### In scope

- End-to-end product: sensor data plane, fleet administration, analyst integrations, identity, deployment, updates, audit, support, and recovery.
- A practical roadmap from the actual code to V1 and later releases.
- Exact documentation of current behavior alongside target requirements.

### Out of scope

- Real PLC control, active defense, blocking, or automatic response in customer OT.
- Unsupported claims of complete digital-twin fidelity, protocol conformance, IEC 62443 certification, or detection accuracy.
- Treating container separation as a legal determination about GPL obligations.
- Binding price, hosting, retention, SLA, or data-use promises before business/legal/security decisions.

## 3. Stakeholders, personas, roles, permissions

Stakeholders include executive/product owner, OT security architect, SOC analyst, incident responder, OT engineer/site administrator, platform/support administrator, customer privacy/legal/security teams, approved red-team partners, and investors/design partners.

### Target V1 role matrix

**[V1 - Planned]** This is the intended least-privilege model, not current authorization.

| Capability | SOC Analyst | OT Security Engineer | Incident Responder | Site Admin | Tenant Admin | AMM Support |
| --- | --- | --- | --- | --- | --- | --- |
| Search tenant events and evidence | Read | Read | Read | Limited | Read | Just-in-time, approved |
| Create/update incident and notes | Create/update | Create/update | Create/update | Read | Read | No by default |
| Assign sensor/update safe policy | No | Propose | No | Execute approved | Approve | No |
| Author/test plant profile | No | Author/test | No | Approve deploy | Approve | No |
| Provision/revoke users/service identities | No | No | No | Site scope | Tenant scope | Support account only |
| Configure connector/retention | No | Propose | No | Site connector | Tenant-wide | No by default |
| Global fleet health | No | Tenant subset | Tenant subset | Site subset | Tenant-wide | Minimum access, audited |
| Export raw data | Policy-controlled | Policy-controlled | Policy-controlled | Site scope | Tenant scope | No by default |
| Change detection policy/model | No | Propose/test | No | No | Approve | Release-managed |

### Current MVP permission reality

**[MVP - Implemented]** There is no product role engine, tenant boundary, identity provider, or case model. HMI telemetry/register/diagnostics and a backup file are public within the reachable HMI. HMI controls require a 30-minute local cookie session. Operator and honey-token pairs grant identical access. Splunk is a local admin-style installation. Core bridge and AI ingest are unauthenticated and rely on network placement. HMI login events currently store the submitted password in plaintext in password_tried. This must be fixed and verified before a customer pilot.

## 4. Main journeys, alternatives, and failures

### A. Customer onboarding and deployment

Target: tenant admin creates organization/site and chooses data residency; site admin reviews placement and approved traffic scope; admin creates sensor enrollment token; site admin installs a signed VM/appliance package; sensor verifies identity and downloads signed profile; health/version appear in Control Plane; SIEM connector is tested and approval recorded.

Failures: enrollment service unavailable -> offline bootstrap with short-lived signed package and later reconciliation; invalid signature/token -> fail closed; SIEM unreachable -> local buffer and capacity warning; invalid profile -> retain last known-good config; unhealthy update -> rollback to last signed version; customer forbids central forwarding -> local-only mode if policy supports it.

**[MVP - Implemented]** Local .env, Compose startup, loopback binding, and verify_stack script. No enrollment, signed update, central health, or rollback.

### B. Attacker interaction and deception

Target: approved sensor receives traffic; edge records source/session/service and bounded payload; persona answers; shared process model changes and emits consequences; collector enriches with source/session and causal context; analytics annotate behavior; SIEM receives evidence; analyst reviews and records disposition.

Failures: rate cap -> reject and record; service failure -> retain error event; partial logs -> mark join confidence/data gap; Control Plane unavailable -> continue last valid config; AI unavailable -> raw events continue and analysis retries; buffer full -> health alert and explicit backpressure policy; label disputed -> preserve raw facts and feedback provenance.

**[MVP - Implemented]** One lab node/profile, bounded local outbox, local port correlation, AI and Splunk. No central scenarios, cases, analyst feedback, or overflow alert contract.

### C. SOC hunting and triage

Target: analyst authenticates via customer IdP; tenant scope enforced; analyst sees sensor health, raw events, correlation confidence, model/rule version, evidence, and process timeline; pivots across sensors; attaches evidence to case; exports under policy; access is audited.

Failures: IdP down -> controlled read-only/offline mode per policy; tenant mismatch -> deny and audit; missing enrichment -> show unknown; stale model -> show version/freshness; SIEM outage -> indicate delay.

**[MVP - Implemented]** Local Splunk dashboard has eight panels for one lab sensor. No tenant-aware case-management UI.

### D. Honey-token retrieval and response

Target: tester retrieves uniquely attributable token; token maps to sensor/profile; use is linked to source/session; secret never enters logs; analytics raises explainable signal; SIEM/SOAR receives alert; analyst verifies before response; token rotates/expires; access is audited.

Failures: copied token used from another source -> correlate evidence without asserting identity; NAT/missing join -> mark uncertainty; secret appears in event -> sanitize at source and quarantine output; SIEM down -> buffer and notify; false positive -> analyst disposition.

**[MVP - Implemented]** FTP credential artifact and HMI honey-token match exist, but credentials are shared config values, attribution is local, and HMI password audit leakage is a pilot blocker.

## 5. Feature list

| ID | Feature | Description | Primary roles | Priority | Release | Dependencies |
| --- | --- | --- | --- | --- | --- | --- |
| FEAT-001 | Isolated deception sensor | Safe protocol edge and sensor process; no real OT control | OT Engineer, Site Admin | Must | MVP + V1 | CMP-001, CMP-002; FR-001, FR-002 |
| FEAT-002 | Versioned industrial personas | PBS-04 now; profile registry and deployment later | OT Engineer | Must | MVP + V1 | CMP-002, CMP-010; FR-003 |
| FEAT-003 | Physics-coupled process behavior | Shared state and response; calibrated model later | OT Engineer, Analyst | Must | MVP + V1 | CMP-002, CMP-010; FR-003, FR-004 |
| FEAT-004 | Multi-protocol decoys | Modbus/S7/FTP/SNMP now; validated protocol expansion | Red Team, OT Engineer | Must | MVP + V1/Later | CMP-001, CMP-002; FR-001 |
| FEAT-005 | Interactive HMI deception | Current HMI and profile-specific surfaces later | Analyst, Red Team | Must | MVP + V1 | CMP-003; FR-005, FR-006 |
| FEAT-006 | Honey artifacts and tokens | Decoy files, token lifecycle, rotation and evidence | Analyst, Admin | Must | MVP + V1 | CMP-002, CMP-003, CMP-010; FR-007 |
| FEAT-007 | Sensor event pipeline | JSONL/outbox now; governed delivery later | Admin, Analyst | Must | MVP + V1 | CMP-004, CMP-007; FR-008..011 |
| FEAT-008 | Behavioral threat intelligence | Synthetic baseline now; validated analytics/feedback later | Analyst | Must | MVP + V1 | CMP-005, CMP-008; FR-012, FR-013 |
| FEAT-009 | SIEM/SOAR integration | Splunk now; connectors and case integrations later | SOC, Admin | Must | MVP + V1 | CMP-006, CMP-009; FR-014 |
| FEAT-010 | Fleet Control Plane | Tenant/site/sensor/config/profile lifecycle | Tenant Admin, Site Admin | Must | V1 | CMP-010..013; FR-016 |
| FEAT-011 | Enterprise identity/policy | SSO, RBAC, service identity, tenant scope, support access | Admin, all users | Must | V1 | CMP-011; FR-017 |
| FEAT-012 | Signed configuration/lifecycle | Signed releases, staged rollout, rollback | Site Admin, Platform Admin | Must | V1 | CMP-012; FR-018 |
| FEAT-013 | Fleet health and recovery | Sensor health, queue lag, backup and restore | Admin, Support | Must | V1 | CMP-013; FR-019 |
| FEAT-014 | Tenant data governance | Retention, residency, deletion, export, training opt-in | Tenant Admin, Privacy | Must | V1 | CMP-008, CMP-011, CMP-013; FR-020 |
| FEAT-015 | Cases and analyst feedback | Evidence-linked incident and disposition workflow | Analyst, Responder | Should | V1 | CMP-009, CMP-013; FR-021 |
| FEAT-016 | Broader profiles/ecosystem | Additional sectors, protocols and partner tools | Product, OT Engineer | Could | Later | FEAT-002, FEAT-010, FEAT-014 |

## 6. Functional requirements and acceptance criteria

### FR-001 — Safe traffic entry
**Story:** As a site admin, I expose only approved decoy endpoints. **Given** a valid sensor config, **when** traffic reaches an enabled service, **then** only the local deception endpoint handles it and there is no route to a real PLC. **MVP:** loopback-default host mappings. **V1 acceptance:** automated policy test proves no path to customer OT ranges.

### FR-002 — Edge evidence and flood controls
**Story:** As an analyst, I see source/session evidence and bounded admission. **Given** traffic is accepted or rejected, **when** edge processes it, **then** event type, time, source, route, session, bytes, timing, and bounded payload evidence are recorded. **MVP:** max 256-byte first sample; defaults 10 tokens/s, burst 20, 16 active sessions/IP. **V1 acceptance:** signed bounds and flood tests prove bounded resource use.

### FR-003 — Profile and coherent process image
**Story:** As an OT engineer, I define a profile whose protocol/HMI views agree. **Given** a profile is loaded, **when** supported interfaces read state, **then** commands and telemetry agree with the profile and timestamps. **MVP:** one Conpot Databus shared by Modbus/S7/HMI. **V1 acceptance:** profile schema validation and conformance suite.

### FR-004 — Safe control simulation
**Story:** As an authorized tester, I change simulated controls and observe consequences. **Given** a decoy control is accepted, **when** the process model advances, **then** values are clamped, simulated outputs and alarm logic update, and interfaces reflect the same state. **MVP:** bounds in BR-001 and nominal 100 ms cycle. **V1 acceptance:** deterministic replay, versioned parameters, OT review; never forwards commands to equipment.

### FR-005 — HMI interfaces
**Story:** As a user, I inspect the decoy console and change simulated controls only when authorized. **Given** HMI is reachable, **when** the visitor reads public state or submits a control, **then** state is returned or an authenticated, audited operation is enforced. **MVP:** routes in Document 06. **V1 acceptance:** TLS, CSRF defense, roles, localization and accessibility review.

### FR-006 — Credential detection without secret leakage
**Story:** As an analyst, I detect credential use without storing the secret. **Given** a user/token is submitted, **when** evaluated, **then** event includes username/token ID, outcome, sensor, source and match indicator, never a secret or recoverable hash. **MVP gap:** HMI currently writes password_tried; remove and verify before pilot.

### FR-007 — Honey artifact lifecycle
**Story:** As an admin, I create and rotate attributable decoy artifacts. **Given** an artifact is assigned, **when** retrieved/used, **then** event identifies artifact ID/version and source evidence without exposing its secret. **MVP:** FTP files and runtime credentials. **V1 acceptance:** per-sensor/tenant lifecycle and expiry.

### FR-008 — Versioned event contract
**Story:** As an integrator, I receive documented events. **Given** a service observes activity, **when** emitted, **then** schema version, sensor/profile/software identity, timestamps, and source provenance are populated where known. **MVP:** JSONL families in Document 06. **V1 acceptance:** schema compatibility checks and dead-letter handling.

### FR-009 — Correlation confidence
**Story:** As an analyst, I know whether an event was linked to a gateway source. **Given** a join key exists, **when** correlation runs, **then** source/session and method/confidence are attached; otherwise event remains explicitly uncorrelated. **MVP:** backend local port and time window. **V1 acceptance:** explicit sensor-generated correlation key and collision/expiry tests.

### FR-010 — Secret-safe forwarding and event identity
**Story:** As a data owner, I prevent secrets entering outbox/SIEM. **Given** an event is normalized, **when** persisted/forwarded, **then** sensitive fields are removed at source and deterministic event ID supports deduplication. **MVP:** FTP PASS masking only; SHA-256 ID derives from file/inode/offset. **V1 acceptance:** schema-level data classification and leak scans.

### FR-011 — Durable event delivery
**Story:** As a site operator, I survive short downstream outages. **Given** SIEM or analytics is unreachable, **when** events arrive, **then** they enter bounded encrypted local storage and retry with backoff; full/old buffers create visible alert and defined backpressure. **MVP gap:** bounded JSON outbox, no encryption/health contract. **V1 acceptance:** power-loss, capacity, replay and duplicate tests.

### FR-012 — Behavioral feature windows
**Story:** As an analyst, I see per-source behavior over a declared period. **Given** valid events arrive, **when** normalized, **then** event ordering, identity, window, and missing-data rules are explicit. **MVP:** 16 features over 300 seconds/max 500 events per IP. **V1 acceptance:** validated identity semantics, retention and quality.

### FR-013 — Explainable calibrated detection
**Story:** As an analyst, I review why a class/risk was assigned. **Given** a source window is scored, **when** alert generated, **then** evidence, model/rule versions, scores, confidence, and limits are included. **MVP:** seven labels, rule refinement, IsolationForest score and synthetic training. **V1 acceptance:** precision/recall, false-alert rate and calibration measured on approved representative data.

### FR-014 — Customer SIEM integration
**Story:** As a SOC engineer, I route events to the SIEM of choice. **Given** connector is configured, **when** events are sent, **then** delivery is authenticated, TLS-verified, observable and retryable. **MVP:** local Splunk/HEC; certificate verification currently skipped. **V1 acceptance:** Splunk and selected alternatives through a stable connector contract.

### FR-015 — Safe deployment verification
**Story:** As an engineer, I prove expected flows before rollout. **Given** a candidate build exists, **when** lab verification runs, **then** network, APIs, events, recovery, security and performance results attach to that build. **MVP:** tests/verify_stack.sh. **V1 acceptance:** signed pipeline and customer preflight.

### FR-016 — Tenant/site/sensor lifecycle
**Story:** As tenant admin, I manage sensors in my boundary. **Given** tenant/site exist, **when** admin enrolls/configures/revokes sensor, **then** every object is tenant-scoped and audited. **[V1 - Planned]** No current implementation.

### FR-017 — Identity and authorization
**Story:** As enterprise admin, I assign least-privilege roles. **Given** identity authenticates through customer IdP, **when** it uses API/UI, **then** policy checks tenant, role, resource/action server-side and audits privileged operations. **[V1 - Planned]** SSO/RBAC/service identity.

### FR-018 — Signed config and update
**Story:** As operator, I deploy a known configuration and recover safely. **Given** signed profile/image staged, **when** rollout approved, **then** it is versioned, health-checked, staged and rolled back on defined failure. **[V1 - Planned]**

### FR-019 — Fleet health and recovery
**Story:** As operator/support, I detect lag and restore service. **Given** sensor loses connectivity or buffer fills, **when** health changes, **then** last contact, version, queue age/bytes and recovery action are visible. **[V1 - Planned]**

### FR-020 — Data governance
**Story:** As data owner, I control residency and lifecycle. **Given** event belongs to tenant/site, **when** retained/exported/deleted or considered for training, **then** policy and audit apply and no training occurs without documented opt-in. **[V1 - Planned]**

### FR-021 — Incident and analyst feedback
**Story:** As responder, I record disposition. **Given** an alert is reviewed, **when** analyst marks outcome/adds context, **then** original evidence stays immutable and feedback is versioned and excluded from training until approved. **[V1 - Planned]**

## 7. Business and validation rules

- BR-001 Physical limits: [MVP - Implemented] target RPM 0–5000; valve 0–100%; pressure trip 100–15000 cbar. Planned profile declares units, scale, bounds, validation.
- BR-002 Register semantics: [MVP - Implemented] offsets are zero-based; holding offset 0 is 40001. S7 DB1 bytes 0–11 hold six telemetry words; 12–17 hold three command words.
- BR-003 Cycle: [MVP - Implemented] configured 100 ms, constructor minimum 10 ms; jitter/accuracy are unmeasured.
- BR-004 Alarm: [MVP - Implemented] emergency stop, pressure at trip, temperature ≥85 C, vibration ≥6.5 mm/s.
- BR-005 Edge: [MVP - Implemented] defaults 16 active/IP, 10 tokens/s, burst 20; UDP response timeout 3 sec; TCP deadline 10 min.
- BR-006 Correlation: [MVP - Implemented] edge/core join accepts event-time age -5 sec to +10 min; physics attribution uses recent matching actor within 10 min, future-skew fallback up to 5 sec.
- BR-007 AI window: [MVP - Implemented] 300 sec and up to 500 events/IP; selected HMI telemetry polls are skipped before AI.
- BR-008 Honey token: [MVP - Implemented] exact username/password match with constant-time comparisons; same HMI control privileges as operator.
- BR-009 Secret handling: [MVP - Implemented] FTP PASS is masked; HMI password_tried is not. [V1 - Planned] no secret in logs, queues, telemetry, or support traces.
- BR-010 Event ID: [MVP - Implemented] SHA-256 of source file, inode, line offset; local identity, not global exactly-once delivery.
- BR-011 Tenant: [V1 - Planned] all control/event/query objects resolve to one tenant/site; cross-tenant access denied by default.
- BR-012 Safe mode: [V1 - Planned] invalid/unsigned profile or update rejected; last good config remains active; no real-OT route.
- BR-013 Open source: [MVP - Implemented] core declares GPL-2.0-only and has notices. [Needs Verification] distribution obligations require counsel.
- BR-014 Exercise scope: [MVP - Implemented] loopback default; remote bind is explicit. [V1 - Planned] signed expiring scope policy gates remote exercise.

## 8. Non-functional requirements

Targets require measurement on a named build/environment; the repository contains no production SLO or capacity test.

| ID | Attribute | Requirement/target | Baseline |
| --- | --- | --- | --- |
| NFR-001 | Performance | [V1 - Planned] At 100 concurrent sensor sessions on reference VM: gateway added p95 <50 ms; HMI API p95 <500 ms; process cycle p99 <150 ms for 100 ms config. | 100 ms configured only; no benchmark. |
| NFR-002 | Availability | [V1 - Planned] Pilot sensor and Control Plane 99.5% monthly; 99.9% only after HA evidence. | One Compose stack, restart policy no, no HA/SLO. |
| NFR-003 | Scalability | [V1 - Planned] Benchmark 10 sensors and 100 concurrent actors/sensor; support horizontal Control Plane/API workers. | One stack, one shipper, one AI worker, in-memory windows. |
| NFR-004 | Security | [MVP - Implemented] Docker internal decoy zone and tested membership. [V1 - Planned] threat model, signed artifacts, penetration test, tenant isolation and zero real-PLC route. | Topology checks only; no external certification. |
| NFR-005 | Identity | [V1 - Planned] SSO/OIDC or SAML, IdP MFA, server-side RBAC, rotated service credentials, all privileged mutations audited. | Local credentials; bridge/AI APIs unauthenticated. |
| NFR-006 | Privacy | [V1 - Planned] Zero plaintext secrets in files/outbox/SIEM; verified deletion/export. | FTP PASS masked; HMI password field not masked. |
| NFR-007 | Usability | [V1 - Planned] 4/5 trained site admins install/preflight in <30 min; analyst finds source/evidence/time in <10 min. | No study. |
| NFR-008 | Accessibility | [V1 - Planned] Critical flows meet WCAG 2.2 AA with keyboard/screen-reader review. | No audit. |
| NFR-009 | Localization | [V1 - Planned] English and Arabic, locale dates/units and RTL acceptance test. | English-only strings, no framework. |
| NFR-010 | Maintainability | [V1 - Planned] Immutable image digests, locked dependencies, SBOM, scans, provenance and rollback each release. | AI requirements pinned; core uv.lock exists; some image tags float; no top-level CI observed. |
| NFR-011 | Durability | [MVP - Implemented] 50,000-event/64 MiB outbox; atomic temp write/fsync/rename. [V1 - Planned] power-loss and duplicate tests, explicit RPO. | No encrypted queue, redundancy, exactly-once guarantee. |
| NFR-012 | Recovery | [V1 - Planned] pilot RPO ≤15 min for config/identity, RTO ≤4 h; restore drill twice/year. | Named local volumes; no automated backup/restore. |
| NFR-013 | Data governance | [V1 - Planned] tenant/site ID and retention class on events; no model training without opt-in. | No tenant/retention service. |
| NFR-014 | Operability | [V1 - Planned] health, queue age/bytes, last SIEM delivery, model/profile version visible within 60 sec. | AI/Splunk health checks only; no fleet health. |

## 9. Assumptions, constraints, dependencies, risks

### Assumptions and constraints

Product is a deception/evidence platform, not a firewall, PLC-management tool, or response automation. Initial sector, deployment model and buyer are unselected. Data residency and allowed egress must be decided with design partners. Customer owns data; reuse for training requires explicit purpose and consent. Sensors should continue the last approved profile during Control Plane outages. Current repository is a local Docker project. Legal analysis is required for Conpot-derived source, dependencies, branding, and commercial distribution.

### Dependencies

Current: Docker/Compose, Go 1.23 tag, Python 3.12 AI and Python 3.14 core tags, Splunk, named volumes, image registries. V1: identity provider, relational database, object store, event transport, KMS/secrets, certificate issuance, observability, signed updates, SIEM connectors and support operation. Later: OT domain experts, representative test evidence, protocol expertise and partners.

### Risk register

| Risk | Severity | Action/owner |
| --- | --- | --- |
| HMI audit stores attempted password | Critical | Remove at source; sanitize historical records; leak scan JSONL/outbox/Splunk before pilot. Engineering/Security. |
| Honey token grants control | High | Separate token signal from operator identity; least privilege and login throttling. Product/Security. |
| HEC TLS verification disabled | High | Trusted CA and verification; test certificate rotation. Platform. |
| Floating base/Splunk images | High | Pin digests, SBOM, signature, provenance, update policy. Platform. |
| GPL distribution boundary unresolved | High | Preserve notices; counsel review before distribution. Legal. |
| Synthetic model mistaken for validated detection | High | No efficacy claims; representative approved evaluation and metrics. ML/SOC. |
| Formula presented as faithful plant model | High | Label simulation; obtain OT review and validation evidence before fidelity claims. Product. |
| Sensor exposed outside test scope | High | Loopback, firewall, explicit authorization and egress review. Operator. |
| Future tenant data leakage | Critical | Threat model and automated tenant-isolation tests before customer data. Engineering. |
| Outbox full or JSONL/Splunk growth | High | Queue-age/disk alerts, retention, quotas, backpressure and restore tests. Platform. |
| NAT/port reuse/time skew weakens attribution | Medium | Explicit correlation IDs; show confidence/unknown. Engineering. |
| Protocol compatibility overclaimed | Medium | Test against selected target/firmware and document limits. OT. |
| Customer expects compliance certification | High | IEC 62443 gap assessment; do not claim certification. Security/Product. |
| Startup scope exceeds funding | High | Choose beachhead, V1 must-haves, delivery cost and operating model. Founders. |

## 10. Success metrics and open questions

### Success metrics

| Measure | Baseline | Target |
| --- | --- | --- |
| Cross-protocol consistency | Existing tests compare Modbus/S7 after writes | [V1 - Planned] All profile conformance scenarios pass on supported releases |
| Edge attribution | Script asserts backend-local-port/core-source-port join | [V1 - Planned] ≥99% in controlled non-NAT test; publish unknown/collision rate in pilot |
| Event recovery | Bounded retry queue exists | [V1 - Planned] No silent loss within declared buffer envelope; measure duplicates and overflow |
| Secret leakage | HMI leak present | Zero secret values in logs, outbox, telemetry or SIEM before pilot |
| Analytics utility | Synthetic score only | [V1 - Planned] Approved precision/recall, false-alert rate and calibration targets |
| Sensor operations | Manual single-host stack | [V1 - Planned] Deploy, health-check, stage update, rollback and restore without source edits |
| Fleet readiness | No Control Plane | [V1 - Planned] 10-sensor pilot, tenant isolation, support and restore drills |
| Analyst utility | Eight-panel local dashboard | [V1 - Planned] Representative analysts complete agreed hunt/triage scenarios |
| Safety | Isolated Docker topology | [V1 - Planned] Independent review proves no route to defined real-OT ranges |
| Commercial validation | No customer evidence in repo | Design partners validate buyer, deployment, data policy, procurement and willingness-to-pay |

### Open questions

1. Which beachhead/buyer defines V1: oil and gas, water, power, manufacturing, or MSSP?
2. Is Control Plane customer-hosted, AMM-hosted SaaS, or hybrid?
3. How many sites, sensors, concurrent interactions, retention, and uptime does a paid pilot require?
4. Which data may leave the site and what must remain local?
5. What sensor trust bootstrap is required: TPM, customer certificates, short-lived enrollment token?
6. Who authors/approves profiles and what evidence proves credible physical fidelity?
7. Which SIEM/SOAR/case tools are launch blockers beyond Splunk?
8. How is analyst feedback kept separate from customer data and training permission?
9. Which additional protocol delivers the highest validated value?
10. What legal advice governs GPL-2.0 obligations, distribution, trademarks and commercial packaging?
11. What security assurance can the first buyer require and the startup fund?
12. What pricing metric matches value and operating cost: sensor, site, data volume, profile or service?
13. What support, upgrade, incident response and end-of-life commitments are sustainable?
14. What happens when the local buffer fills: drop by class, halt intake, rotate, or customer policy?
