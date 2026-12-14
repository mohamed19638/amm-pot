# AMM-Pot — AI Project Context and Handoff

**Purpose:** Read this file first when reviewing AMM-Pot. It explains the product goal, what exists in the repository, how the current services connect, what is planned, and the important limits. The five adjacent PDFs provide the detailed requirements, architecture diagrams, data model, feature inventory, and technical contracts.

**Repository:** [mohamed19638/amm-pot](https://github.com/mohamed19638/amm-pot)  
**Code and documentation baseline:** `e0cabea` (repository snapshot 2026-12-13)  
**PDF package commit:** `012cada` (published on `main`, 2026-12-14)

## 1. Project in one minute

AMM-Pot is being developed as a commercial **OT deception and behavioral threat intelligence platform**. The long-term product should let industrial organizations deploy believable, isolated decoy environments near approved network segments, observe interactions, correlate protocol and process evidence, analyze behavior, and send useful findings to their SOC tools. A future Control Plane is intended to manage tenants, sites, sensors, personas, policy, identity, health, updates, audit, and retention.

The current repository is a **single-host Docker Compose lab and product foundation**, not that complete enterprise platform. It presents one fictionalized PBS-04 booster-station persona using a Conpot-derived PLC core, a rule-based changing pump/process simulation, an HMI, an edge gateway, a log shipper, an AI analysis API, and local Splunk. Modbus and S7 views share process state. Events can be correlated, scored, and shown in Splunk.

“Dynamic” currently means that the simulated process values and alarms respond to simulated controls. It does **not** mean there is already a general persona studio, profile orchestration service, validated digital twin, multi-site fleet manager, or production OT integration.

**Founder context:** the team is exploring a company, incubation/funding, and work with large OT organizations. These are goals, not verified customer traction, investment, contracts, or market validation. The initial sector/beachhead remains an open product decision in the repository.

## 2. Read the status labels literally

- **[MVP - Implemented]** — code or configuration was observed in the repository. This does not mean it passed tests or is production-ready.
- **[V1 - Planned]** — a target commercial capability; it is not implemented just because it appears in an architecture or schema.
- **[Later - Roadmap]** — a possible future capability, subject to customer validation and priorities.
- **[Needs Verification]** — available evidence is insufficient for a firm version, security, compatibility, legal, or performance claim.

When explaining the project, distinguish observed behavior from design intent. Do not describe a planned component as present, claim that the process simulation is a digital twin, or treat a model score or ATT&CK technique tag as proof of an attacker's identity or intent.

## 3. Current architecture and event flow

```mermaid
flowchart LR
  subgraph UserSide[Authorized lab clients]
    Client[Tester or browser]
  end

  subgraph EdgeZone[Host published edge — loopback by default]
    Edge[amm-edge\nTCP / UDP / HTTP gateway]
  end

  subgraph DecoyZone[Internal decoy network]
    Core[amm-pot-core\nConpot-derived PLC + PBS-04 process]
    HMI[amm-hmi\nDecoy operator UI and API]
    Logs[(Shared event volume)]
    Edge --> Core
    Edge --> HMI
    HMI -->|private state/control bridge| Core
    Core --> Logs
    HMI --> Logs
    Edge --> Logs
  end

  subgraph SOCZone[Internal SOC network]
    Shipper[amm-shipper\nRead-only log tailer + correlation]
    AI[amm-ai\nBehavior analysis API]
    Splunk[Splunk\nHEC + AMM-Pot dashboard]
  end

  Client --> Edge
  Logs --> Shipper
  Shipper -->|event analysis| AI
  Shipper -->|events and selected AI findings| Splunk

  subgraph Future[Future V1 only]
    CP[Control Plane\nidentity, fleet, profiles, policy]
  end
  CP -. "planned outbound authenticated management" .-> Edge
```

The live Compose stack has three Docker networks: `amm-pot-exposed`, `amm-pot-decoy` (internal), and `amm-pot-soc`. The edge joins exposed and decoy networks; the core and HMI are on the decoy network; shipper, AI, and Splunk are on the SOC network. Logs cross the boundary to the shipper through a shared volume mounted read-only by the shipper. **There is no intended route to a real PLC or production OT network.** The V1 Control Plane shown above does not exist in the current stack.

### Current host ports and internal interfaces

| Interface | Current purpose and exposure |
| --- | --- |
| TCP `502` | Modbus/TCP via the edge to the core's internal listener |
| TCP `102` | S7comm via the edge to the core's internal listener |
| TCP `2121`, `30000–30015` | Decoy FTP control and passive data ports |
| UDP `16100` | Host-side SNMP decoy route to the core's internal SNMP listener |
| TCP `8080` | HMI web page and HMI HTTP API, through the edge |
| TCP `8000` | Local Splunk web UI |
| TCP `8089` | Local Splunk REST API |
| TCP `9001` | Core process-state/control bridge; decoy network only |
| TCP `9200` | AMM-AI `/health` and `/ingest`; SOC network only |
| TCP `8088` | Splunk HEC; SOC network only |

Host-published edge ports default to `127.0.0.1`. Splunk's web and REST ports also bind to loopback. The AI API and HEC are not host-published in the current Compose file. Remote exercises require deliberate network changes and an explicitly approved isolated scope; do not infer that the default loopback setup is already remotely reachable.

## 4. Components in the current repository

| Component | What it does now | Important boundary or limitation |
| --- | --- | --- |
| `amm-edge/` — Go | Publishes configured honeypot listeners, proxies TCP/UDP/HTTP to internal services, records source/session data and bounded payload samples, and applies per-source connection/rate limits. | It is the host-facing gateway. Default bind is loopback; this is not a general-purpose firewall or a customer network deployment package. |
| `amm-pot-core/` — Python, vendored Conpot | Runs the configured PBS-04 oil/booster-station persona and protocol listeners. Modbus and S7 share a mutable register/process image. FTP decoy files and SNMP identity are configured in the persona. | The repo contains Conpot source, but the active AMM-Pot persona does not expose every protocol that upstream Conpot supports. Its pump model is a formula-based approximation, not validated industrial physics. |
| `amm-hmi/` — Go | Serves a fictional operator HMI, reads process state through the private bridge, accepts simulated controls, and writes HMI events. | Public reads and several authentication/audit gaps remain; see security findings below. |
| `amm-shipper/` — Go | Tails JSONL files from a read-only shared event volume, correlates source/session evidence, persists cursors and a bounded retry outbox, sends events to Splunk HEC and AI, then sends selected actionable AI results to HEC. | Correlation is heuristic and is not identity proof. Delivery can duplicate; the outbox is not encrypted or replicated, and full-queue health signaling is incomplete. |
| `amm-ai/` — Python / FastAPI | Normalizes event evidence, tracks bounded per-source windows, combines a Random Forest classifier, Isolation Forest anomaly score, and rule-based evidence, and returns an explainable analysis object. | Training examples are deterministic synthetic data. Detection quality on real OT traffic has not been established. API authentication/rate limiting are absent; network placement is the current boundary. |
| `splunk/` | Configures the `ammpot` index/app and a local AMM-Pot SOC dashboard with eight panels. | This is a local lab integration, not a multi-tenant SIEM service. Image tag is floating (`splunk/splunk:latest`); HEC TLS verification is disabled in the current shipper configuration. |

The current configured deception surface is Modbus/TCP, S7comm, FTP, SNMP/UDP, and HTTP HMI. The HMI's internal state bridge is not an external product API. The AI API is separate and internal to the SOC network.

## 5. What happens to an interaction

1. A lab client connects to a host-published edge port. The edge records connection/session context and forwards traffic to the selected internal decoy listener.
2. The Conpot-derived core responds as the fictional PLC. Simulated writes can change the shared state; a 100 ms configured process cycle updates values such as RPM, pressure, flow, temperature, vibration, power, tank level, and alarm state.
3. The HMI reads the same process state through the internal bridge. An authorized HMI session can submit simulated control changes; it never writes to a real PLC.
4. Edge, core, HMI, and process events are written as JSONL. The shipper joins evidence using local source/session and timing data, then sends events to HEC and AI. Successful HMI state polls are excluded from AI inference to reduce routine noise.
5. AI results that meet the current actionability rule are sent to HEC as `ammpot:ai`; analysts can search the `ammpot` index and use the local dashboard.

The source event files, shipper cursor/outbox, and Splunk data use named Docker volumes. The AI uses a bounded 300-second window and at most 500 retained events per source. The correlation keys and event IDs are local implementation details; they do not promise global exactly-once delivery or identify a human attacker.

## 6. Current state versus intended product

**Present foundation:** one local Compose deployment, one PBS-04 persona, one sensor-like stack, local HMI authentication, JSONL event collection, bounded shipper retry, one AI service, and Splunk.

**Not implemented in this repo:** Control Plane, customer/tenant accounts, multi-tenant authorization, site/sensor registry, customer IdP/SSO, central enrollment, signed profile/config distribution, signed updates and rollback, profile studio, sensor fleet health UI, product database/migrations, case-management integration, general SIEM/SOAR connector framework, production HA/SLO, or a validated multi-asset process twin.

The future product direction is to preserve an isolated local sensor data plane while adding a tenant-aware Control Plane and governed fleet lifecycle. PostgreSQL-backed tenant/site/sensor/profile/incident/audit records are a planned direction; the logical schema in the database document is not a deployed database. TimescaleDB/object storage and further hosting choices remain conditional or undecided. The product is intended for safe observation and analysis, not real-OT control, blocking, or automatic response.

## 7. Security and product risks that must stay visible

These are material findings in the repository documentation and code review. They mean the lab should remain within an authorized, isolated test scope until addressed and verified:

1. **HMI secret logging:** login audit events currently include `password_tried`. Do not use reused, personal, or customer credentials. Remove/sanitize the field and add a verified regression check before any external pilot.
2. **HMI access gaps:** state, registers, diagnostics, and backup data are readable without login. Operator and honey-token credentials grant equivalent control. The session is local/in-memory; TLS, CSRF protection, and rate limiting are absent.
3. **Internal service trust:** the core state bridge and AI ingest have no application authentication. They rely on Docker network placement. Keep them unexposed and test network isolation.
4. **SIEM transport:** HEC uses HTTPS but certificate verification is disabled in current configuration. Configure trusted certificate verification before treating the path as secure.
5. **AI limitations:** synthetic-only training and thresholds are not validated on representative benign/hostile OT activity. Scores and ATT&CK tags are analyst evidence, not confirmed attack labels or attribution.
6. **Operations and supply chain:** Splunk uses a floating `latest` tag; production performance, HA, backup/restore, and capacity have not been established. The vendored Conpot core declares GPL-2.0-only; distribution obligations and component boundaries require legal review.

Keep secrets out of Git, reports, screenshots, prompts, and event samples. The local `.env` is private and ignored; an AI receiving this handoff does not need its contents.

## 8. Tests, evidence, and what has actually been verified

Test assets exist in the repository:

- `amm-ai/test_app.py` — AI parsing, feature and synthetic-model cases.
- `amm-shipper/main_test.go` — correlation and shipper behavior.
- `tests/red_team_sim.py` — controlled Modbus, S7/UMAS, FTP, SNMP, HMI, and simulated-process interactions.
- `tests/verify_stack.sh` — Compose/network/stack integration checks, including AI tests, simulator flow, event ingestion, and dashboard assumptions.
- Vendored Conpot includes its own upstream test suite.

**For the documentation/PDF audit, application tests were not run.** Test files being present is not evidence that they passed. The PDFs themselves were checked for page/text output and visually rendered diagram/table pages. The feature-progress PDF is a code-evidence estimate: 28 stories / 177 points; 84 points across 15 stories have implementation evidence but still need test results, 29 points across 5 are partial, and 64 points across 8 were not observed as implemented. It credits partial stories at 50% for a rough 56% planning coverage estimate; **zero points were certified as test-passing by that audit**. This is not a release-readiness score.

## 9. How an AI should help with AMM-Pot

- Treat the repository code and Compose configuration as the evidence for what runs; use the status labels and the five PDFs for the complete product and design context.
- If a question concerns whether a feature actually exists, inspect its implementation and tests. Do not infer implementation from the planned architecture, database ERD, or feature request.
- If a question concerns whether tests pass, run only the requested, relevant checks in the isolated lab and report the exact command/result. Do not say “tested” based only on test files or the prior documentation audit.
- For changes, preserve the isolation boundary: no route from decoy services to real OT, no real PLC credentials, no production writes, and no public exposure by default. Use an authorized lab target only.
- Keep observations, correlation, inference, and attribution separate. Surface uncertainty and data gaps.
- Prioritize secret redaction, internal API trust, HEC TLS verification, and repeatable isolated deployment before a customer-facing pilot.
- Avoid claiming certification, validated digital-twin behavior, enterprise multi-tenancy, field detection accuracy, or production readiness without new evidence.

## 10. Companion files

Send this context file together with all five PDFs. The detailed source Markdown is under `docs/` in the repository. Identifiers (`FEAT`, `FR`, `NFR`, `CMP`, `TBL`) are traceability keys shared across that source documentation and the PDFs.

1. [01 — Solution Architecture](01-solution-architecture.pdf)
2. [02 — Software Architecture](02-software-architecture.pdf) — combines the software and component architecture documents.
3. [03 — Database Specification](03-database-specification.pdf)
4. [04 — Feature List and Progress](04-feature-list-and-progress.pdf)
5. [05 — Technical Specification](05-technical-specification.pdf)

The five PDF copies in `output/pdf/` and `Desktop/documentation/PDF/` were verified identical by SHA-256 before this context file was added. They were published in commit `012cada`. The code and Markdown source baseline represented by those PDFs is `e0cabea`. This context file summarizes that same baseline and does not describe new code changes.
