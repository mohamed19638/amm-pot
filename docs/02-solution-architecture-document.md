# 02 — Solution Architecture Document

**Scope:** full AMM-Pot commercial platform, with current repository shown as its sensor/lab foundation.  
**Status date:** 2026-12-13. **Traceability:** Document 01 requirements; Document 04 component catalog.

## 1. Business context, drivers, and principles

### Context and drivers

AMM-Pot targets enterprises that need controlled OT deception across operational sites. The intended product has three parts: isolated site sensor data planes; a tenant-aware fleet Control Plane; customer SOC workflows through SIEM/SOAR/case integrations. The product observes interaction with decoy services and simulated process behavior. It must not provide a path into live control networks.

**[MVP - Implemented]** One Docker Compose lab combines one sensor persona and local Splunk.  
**[V1 - Planned]** Centrally governed multi-site platform with customer-managed/on-prem sensors and independently deployable Control Plane.  
**[Later - Roadmap]** More deployment models, plant profiles, regions, and partner ecosystem.

Drivers: safe placement; coherent process behavior; attributable evidence with visible uncertainty; coexistence with customer SOC/data residency; strong sensor lifecycle and recovery; staged delivery around validated customer demand.

### Architecture principles

1. Sensor data plane operates safely on last approved config when Control Plane is unavailable.
2. No sensor command is forwarded to a real PLC.
3. Exposed edge is the only ingress; local labs bind to loopback by default.
4. Decoy and SOC planes communicate through an explicit bounded event handoff.
5. Tenant and role are enforced at every Control Plane API and data access.
6. Raw events remain distinct from derived labels; labels retain model/rule version and evidence.
7. Secrets never become event fields; V1 uses managed secrets and TLS verification.
8. Profiles, models, images and policies are versioned/signed before production rollout.
9. Prefer stable event/connector contracts over hidden dependence on one SIEM.
10. Safety, privacy, legal, performance and detection claims require evidence.

## 2. System context — C4 Level 1

Target platform context. Planned systems are marked. The current repository supplies only a local one-node slice.

~~~mermaid
flowchart LR
  Actor[Authorized tester or observed external actor]
  Analyst[SOC analyst and incident responder]
  SiteAdmin[OT engineer and site administrator]
  TenantAdmin[Tenant administrator]
  Support[AMM support operator]
  subgraph Product["AMM-Pot product boundary"]
    Sensor[Isolated OT deception sensor nodes]
    CP[Central Control Plane]
    Analytics[Behavior analytics and evidence]
  end
  IdP[Customer identity provider]
  SIEM[Customer SIEM such as Splunk]
  SOAR[Customer SOAR and case tooling]
  CMDB[Customer asset inventory and ticketing]
  Registry[Signed image and profile registry]
  Monitor[Customer-approved monitoring]
  Actor -->|protocol and HMI interaction| Sensor
  Sensor -->|versioned events and health| Analytics
  Sensor <-->|signed configuration and health| CP
  TenantAdmin --> CP
  SiteAdmin -->|install and approve placement| Sensor
  Analyst --> SIEM
  Analyst --> SOAR
  Analyst --> CP
  Support -->|approved audited support| CP
  CP <-->|OIDC or SAML| IdP
  CP --> Registry
  CP <-->|site metadata| CMDB
  CP --> Monitor
  Analytics -->|detections and evidence| SIEM
  SIEM --> SOAR
~~~

**[MVP - Implemented]** Local tester, sensor, AI and Splunk portions. **[V1 - Planned]** Control Plane, IdP, SOAR, CMDB, registry, monitoring integrations, multiple sensors and customer tenancy. Connector selection remains open.

## 3. Solution options

Ratings are relative architecture trade-offs, not vendor quotes.

| Option | Summary | Cost | Complexity | Delivery time | Scalability | Risk |
| --- | --- | --- | --- | --- | --- | --- |
| A — Stock Conpot + scripted simulator | Upstream decoy with scripts driving telemetry/logs | Low initial cost | Low | Short | Low-to-medium | Static persona, loose process coherence, limited differentiation |
| B — Isolated hybrid core + product services | Conpot-derived protocol core isolated; Go edge/HMI/shipper, process model, AI and SIEM; fleet platform added in V1 | Medium and staged | Medium-to-high | MVP lab exists; V1 incremental | High potential after tenancy, lifecycle, event contracts and operations mature | Legal boundary and operational hardening need review |
| C — Clean-room protocol stack | Implement all protocols/personas from scratch | Highest | Very high | Long | Potentially high after major sustained effort | Correctness, fidelity, maintenance, delivery delay |

**Recommendation: Option B, subject to legal and customer validation.** It retains the local prototype and gives a path to product-specific fleet, identity, profile and connector services. This is not a legal conclusion: counsel must review Conpot-derived code, modifications, dependencies, packaging and distribution. Revisit clean-room implementation if counsel or design partners establish a requirement that Option B cannot satisfy.

## 4. High-level solution and block responsibility

~~~mermaid
flowchart TB
  subgraph Site["Customer OT site — V1 sensor deployment"]
    Approved[Approved decoy-facing network]
    subgraph Sensor["Sensor host and isolated zones"]
      Edge["CMP-001 amm-edge"]
      Mgmt["V1 sensor management agent"]
      subgraph Decoy["Decoy zone — no internet or SOC route"]
        Core["CMP-002 persona and process core"]
        HMI["CMP-003 decoy HMI"]
      end
      subgraph SOC["Sensor SOC/management zone"]
        Shipper["CMP-004 collector and shipper"]
        AI["CMP-005 local analysis"]
        Connector["CMP-009 SIEM connector"]
      end
      Events["CMP-007 event pipeline"]
      Edge --> Core
      Edge --> HMI
      Core --> HMI
      Edge --> Events
      Core --> Events
      HMI --> Events
      Events --> Shipper
      Shipper --> AI
      Shipper --> Connector
    end
  end
  subgraph Platform["AMM-Pot Control Plane — V1"]
    CP["CMP-010 Control Plane API and UI"]
    Identity["CMP-011 identity, tenancy, policy and profiles"]
    Lifecycle["CMP-012 enrollment and signed lifecycle"]
    Fleet["CMP-013 health, audit and retention"]
    DB[(PostgreSQL control store)]
    CP --> Identity
    CP --> Lifecycle
    CP --> Fleet
    Identity --> DB
    Lifecycle --> DB
    Fleet --> DB
  end
  Edge --> Approved
  Connector --> SIEM[Customer SIEM or SOAR]
  Mgmt <-->|authenticated management| CP
~~~

The target diagram generalizes current Compose networking. It is not proof of host firewall or customer placement. In the MVP, edge spans exposed and decoy networks; core/HMI are decoy-only; shipper/AI/Splunk are SOC-only. The shared event volume is writable by producers and read-only in shipper as an explicit handoff.

| Block | Responsibility | Status |
| --- | --- | --- |
| CMP-001 Edge | Session forwarding, limits, source evidence, routing, FTP passive rewrite | [MVP - Implemented], production hardening planned |
| CMP-002 Persona/process core | Protocol behavior and shared simulated PLC image | [MVP - Implemented], PBS-04 only |
| CMP-003 HMI | HMI deception, public state, authenticated simulated controls, audit | [MVP - Implemented], security changes needed |
| CMP-004 Shipper | Read-only tailing, correlation, redaction, bounded outbox, delivery | [MVP - Implemented], encrypted queue/health planned |
| CMP-005 Analysis | Feature windows, classification, anomaly score and evidence | [MVP - Implemented], validation/governance planned |
| CMP-006 Splunk app | Local ammpot index configuration and eight-panel dashboard | [MVP - Implemented], not required target SIEM |
| CMP-007 Event pipeline | Schema, buffer and sensor/platform transport | MVP file handoff; [V1 - Planned] versioned transport |
| CMP-008 Analytics governance | Model registry, evaluation, feedback gating and evidence policy | [V1 - Planned] |
| CMP-009 SIEM/case connector | Auth/TLS, retry, mappings and case/alert integration | Local HEC partly implemented; broad connectors [V1 - Planned] |
| CMP-010 Control Plane | Tenant/site/sensor/profile/connector/admin UI and API | [V1 - Planned] |
| CMP-011 Identity, tenant, policy, profiles | Customer IdP, RBAC, isolation and approved personas | [V1 - Planned] |
| CMP-012 Enrollment and lifecycle | Sensor identity, signed config/artifacts, staged update and rollback | [V1 - Planned] |
| CMP-013 Fleet health and governance | Inventory, audit, retention, backup/restore and export | [V1 - Planned] |

## 5. Integration design

| Boundary | Protocol/data | Authentication | Error behavior | Status |
| --- | --- | --- | --- | --- |
| Tester to edge | Modbus TCP/502, S7 TCP/102, FTP/2121 plus passive 30000–30015, SNMP UDP/16100, HTTP/8080 | No protocol auth except decoy FTP/HMI | Edge rate/concurrency limits; backend errors logged; HTTP 429 on limit | [MVP - Implemented] |
| Edge to core/HMI | Internal TCP/UDP proxy; HTTP reverse proxy | Network boundary only | UDP backend response timeout 3 sec; TCP deadline 10 min; HTTP status logged | [MVP - Implemented] |
| HMI to core bridge | HTTP GET /state and POST /control on internal port 9001 | No auth; decoy network only | HMI returns 502 on unavailable bridge; core returns 400/404/413 as documented | [MVP - Implemented] |
| Services to event volume to shipper | JSONL, read-only shipper mount | Docker volume boundary | Cursor persists; malformed lines become parse-error event; outbox is capped | [MVP - Implemented] |
| Shipper to AI | HTTP JSON POST /ingest, port 9200 on SOC network | No service token in current code | 5-second client timeout; retry/backoff; selected polls skipped | [MVP - Implemented] |
| Shipper to Splunk | HTTPS HEC port 8088 | HEC token; certificate verification currently skipped | Non-2xx retried; bounded queue | [MVP - Implemented] |
| Sensor to Control Plane | [V1 - Planned] outbound authenticated channel for enrollment, config, health, ack | mTLS/cert or hardware-backed identity to decide | Offline on last-known-good config; bounded queue; revocation rules | [V1 - Planned] |
| Control Plane to IdP | OIDC or SAML, group/role claims | Customer IdP and MFA | Admin mutations fail closed; read-only outage mode defined | [V1 - Planned] |
| Sensor to customer SIEM/SOAR | HTTPS/syslog/vendor API | Per-connector identity, TLS validation and rotation | Retry, idempotency key, dead letter/alert and sink health | [V1 - Planned] |

Customer owns site-generated event data, tokens, local secrets and retention. AMM-Pot owns software/model release metadata. Contract must define data controller/processor roles, residency, delete/export obligations and support access. In V1, tenant/site/sensor/profile/software identity accompanies events.

## 6. Data flow and ownership

1. Ingress reaches edge; edge records source metadata and a bounded payload sample.
2. Core/HMI append protocol and HMI events to JSONL; physics model emits process events.
3. Shipper tails four files, joins edge/backend source ports, attributes physics events to recent actor history, redacts FTP PASS arguments, hashes line identity and persists pending delivery.
4. Source events go to HEC and selected non-poll events go to AI; actionable AI results go to HEC as ammpot:ai.
5. Splunk indexes five sourcetypes; operators search and review evidence.
6. **[V1 - Planned]** Sensor adds tenant/site/sensor/profile/software IDs and signed config revision; event service validates schema and routes by tenant policy.
7. **[V1 - Planned]** Analyst disposition is separate from immutable raw event; feedback does not retrain models automatically.

Customer controls customer activity data. Control Plane stores metadata needed for service and policy. Data residency, retention, model-training permissions and support access require contractual/legal decisions.

## 7. Deployment and infrastructure

### Local Lab

**[MVP - Implemented]** One host runs six Compose containers; loopback edge bind by default; three Docker networks; named volumes amm-pot-logs, amm-pot-shipper-state, amm-pot-splunk-data. Restart policy is no. Splunk UI/REST are host-published on 8000/8089 at loopback. Host ports are 502, 102, 2121, 16100/udp, 30000–30015 and HMI default 8080. HEC/AI stay inside SOC network.

### VM/on-prem sensor

**[V1 - Planned]** Package one sensor per site or approved segment as immutable VM/appliance. Customer firewall controls interfaces. No interface routes to production controller networks; deployment uses approved decoy-facing/mirror segment. Local config, event buffer and certificates are encrypted. Outbound management/SIEM is explicitly allowlisted. Site admin approves updates and rollback.

### Enterprise multi-site

**[V1 - Planned]** Control Plane in customer-owned or AMM-hosted environment; tenant-aware API/UI, PostgreSQL metadata/config/audit pointers, object storage for signed artifacts, optional TimescaleDB only if workload justifies it. Sensors connect outbound using authenticated channels. Customer events may remain on site or be forwarded by policy. Multi-region/HA depends on buyer needs.

| Hosting option | Advantages | Constraints |
| --- | --- | --- |
| Customer-hosted Control Plane | Data/control remain with customer | Customer runs updates, backup, identity and capacity |
| AMM-hosted SaaS plus on-prem sensors | Central fleet operations | Residency, egress, support access, availability and procurement |
| Hybrid customer-hosted Control Plane plus AMM release service | Customer retains operational control | More deployment variants and support complexity |

**V1 decision pending:** choose with design partners and quantify cost. Sensor data plane remains operable without hosted dependency.

## 8. Security, compliance and identity

### Current controls

- [MVP - Implemented] decoy_net is Docker internal; core/HMI are decoy-only.
- [MVP - Implemented] Only edge publishes decoy ports; edge spans exposed and decoy; shipper/AI/Splunk are SOC-only.
- [MVP - Implemented] Five app containers run non-root, read-only, capabilities dropped; tmpfs for temporary files.
- [MVP - Implemented] Core renders FTP secrets into a tmpfs copy; .env is ignored and example values are placeholders.
- [MVP - Implemented] HMI control requires cookie; cookie is HttpOnly and SameSite Strict.
- [MVP - Implemented] Shipper masks FTP PASS before forwarding.
- [MVP - Implemented] verify_stack checks network membership and core cannot reach SOC or Internet.
- Known gaps: HMI logs submitted password; cookie Secure flag absent on HTTP; no CSRF token; public state APIs; honey token grants operator access; core bridge and AI API unauthenticated; HEC TLS verification skipped; Splunk tag floats; no external assessment.

### Target security model

**[V1 - Planned]** Define IEC 62443 zones/conduits for each customer deployment and verify real routes/host firewall. Decoy side cannot route to live controllers or Control Plane. Management is outbound-initiated and policy-limited. Control Plane enforces tenant/role at API and storage layers. Secrets use KMS/customer-issued credentials, rotation and revocation. Signed images/config/models, SBOM and vulnerability policy accompany releases. Logs contain no secrets, include tenant/sensor/time provenance and follow retention. Admin access uses IdP MFA; support is time-limited and audited. SIEM connections verify TLS and use narrow tokens. Hardware-backed identity is an option requiring feasibility review.

**Compliance:** [MVP - Implemented] no compliance certification. [V1 - Planned] design toward applicable IEC 62443 requirements and assess customer-specific scope. [Needs Verification] Do not claim certified/compliant absent independent scope, evidence and assessment.

## 9. Availability, backup, disaster recovery

| Area | MVP | V1 proposed objective |
| --- | --- | --- |
| Sensor availability | Single Compose stack; restart policy no; manual start/stop; no SLA | 99.5% monthly pilot, endpoint-measured, maintenance policy documented |
| Control Plane | Not present | 99.5% pilot objective after redundancy and monitoring |
| Event RPO | Local event volume and capped outbox; depends on Docker volume/host disk | ≤15 min for control/config metadata; event buffer to declared capacity |
| Recovery time | Manual Compose start; no restore runbook | ≤4 h Control Plane metadata restore in pilot; sensor redeploy from signed image |
| Backup | Named volumes persist through down; no automatic backup; down -v deletes them | Encrypted scheduled DB/object/config backup and twice-yearly restore drill |
| Failure mode | AI/Splunk outage retried; queue cap pauses source reads; no central alert | Local decoy continues; health shows lag/full buffer; per-sink retry/dead-letter |
| HA | None | DB/API redundancy based on customer need; no claim before failover tests |

RPO/RTO are proposed, not current behavior or contract. Configure and verify Splunk/shipper/event retention before customer data. Test restore and secret erasure.

## 10. Build/buy, cost drivers, roadmap and migration

### Build vs buy

| Capability | Direction and rationale |
| --- | --- |
| Protocol core | Reuse/extend only after legal review; replacing behavior is expensive and risks fidelity |
| Edge, correlation, HMI, shipper | Build product-specific services; harden and version contracts |
| SIEM | Integrate rather than own; local Splunk is not a SaaS requirement |
| Identity | Integrate customer IdP; enforce local tenant authorization |
| Fleet metadata | Managed PostgreSQL where deployment allows; support customer-hosted option |
| Time-series metrics | Defer TimescaleDB until workload justifies operational cost |
| Signing/registry | Use established OCI/signing tools; do not invent cryptography |
| ML | sklearn is appropriate for MVP experiments; evaluate registry/monitoring for V1 |

### Cost drivers

No monetary estimate is asserted without region, topology, retention and support scope. Model: sensors/sites; VM/appliance sizing; Control Plane/HA; EPS and retention; SIEM licensing; egress; DB/object storage/backups; KMS/certificates; signing/scanning; support coverage; compliance/legal review; OT validation; protocol engineering; customer deployment/procurement.

### Roadmap and migration

- Stage 0: fix HMI password leak; enable TLS verification; pin images; license/threat review; benchmark; test disk/outbox full and restore.
- Stage 1: signed profile/event contracts, sensor identity, TLS management, health, secure install/update/rollback and customer SIEM connector. Sensor remains local when CP unavailable.
- Stage 2: multi-tenant identity/RBAC, site/sensor/profile inventory, audit, retention/export/delete, PostgreSQL metadata.
- Stage 3: funded 3–10 node pilot, case/feedback path, SIEM integration, restore and tenant-isolation test in one chosen sector.
- Later: broader protocols/sectors, calibrated model, partner marketplace, optional privacy-preserving analytics with explicit opt-in.

Existing Compose remains developer/demo profile, not production package. Extract config into versioned profile; add tenant/site/sensor event provenance; replace implicit volume assumptions with event transport; replace shared credentials with secret references; stage sensor beside existing lab; compare behavior; cut over only after rollback/network tests.

## 11. Traceability matrix and architecture risk register

### Requirement to solution

| Requirement | Blocks |
| --- | --- |
| FR-001, FR-002 | CMP-001, CMP-002, CMP-012 |
| FR-003, FR-004 | CMP-002, CMP-010 |
| FR-005, FR-006 | CMP-003, CMP-011 |
| FR-007 | CMP-002, CMP-010, CMP-011 |
| FR-008..011 | CMP-004, CMP-007, CMP-013 |
| FR-012, FR-013 | CMP-005, CMP-008 |
| FR-014 | CMP-006, CMP-009 |
| FR-015 | CMP-001..013 |
| FR-016, FR-017 | CMP-010, CMP-011 |
| FR-018 | CMP-012 |
| FR-019, FR-020 | CMP-013, CMP-007, CMP-011 |
| FR-021 | CMP-009, CMP-013 |
| NFR-001..003 | CMP-001..010 |
| NFR-004..006 | CMP-001..013 |
| NFR-007..010 | CMP-010..013 |
| NFR-011..014 | CMP-004, CMP-007, CMP-010, CMP-012, CMP-013 |

### Architecture risks

| Risk | Response | Residual |
| --- | --- | --- |
| GPL obligations unclear | Counsel, notices, dependency inventory and distribution decision | [Needs Verification] |
| Sensor becomes pivot path | Zones, no OT route, least privilege, signed artifacts, external assessment | Deployment-specific validation required |
| Control Plane compromise crosses tenants | Server-side tenant auth, DB constraints, separate secrets, isolation tests | Threat model/penetration test required |
| Outbox pressure loses data | Capacity telemetry, alerting, backpressure/dead-letter and outage tests | MVP has cap, no alert contract |
| AI false attribution/classification | Raw events, evidence, confidence, unknown state and analyst review | Validation data absent |
| Model overclaims physical fidelity | Versioned assumptions and OT review | Current formulas approximate |
| Customer blocks egress/update | Outbound-only path, offline signed bundle, last-good config | Operational complexity |
| Floating dependencies | Digests, SBOM, signatures, vulnerability and rollback policy | Current tags not pinned |
| SIEM/data residency costs expand | Prioritize launch connectors/modes with design partners | Product decision pending |
| Cost exceeds runway | Stage gates, customer validation and sensor-level cost model | Funding/sales cycle unknown |
