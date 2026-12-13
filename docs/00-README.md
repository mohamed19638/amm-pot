# AMM-Pot Documentation Suite

This suite describes AMM-Pot as a complete commercial Dynamic OT Deception and Behavioral Threat Intelligence platform, including the intended enterprise product and the smaller implementation that exists today in this repository. The target architecture is the destination; status labels distinguish it from the current code.

## Reading order

1. [Requirements and Features](01-requirements-and-features.md) — product vision, personas, requirements, releases, and success measures.
2. [Solution Architecture](02-solution-architecture-document.md) — target system, zones, integrations, lifecycle, and security.
3. [Software Architecture](03-software-architecture-document.md) — target services, runtime flows, decisions, and transition.
4. [Component Architecture](04-component-architecture.md) — component contracts, ownership, dependencies, tests.
5. [Database Specifications](05-database-specifications.md) — current memory/files/Splunk and planned fleet database.
6. [Technical Specifications](06-technical-specifications.md) — versions, APIs, algorithms, events, operations, implementation plan.

## Status legend

- **[MVP - Implemented]** — directly present in the inspected repository. This describes code/configuration, not production readiness.
- **[V1 - Planned]** — required commercial platform capability with no current implementation in the repository.
- **[Later - Roadmap]** — longer-horizon capability dependent on customer validation and business priorities.
- **[Needs Verification]** — repository evidence is insufficient for a precise version, compatibility, legal, performance, or operating claim.

The label applies to the specific capability described. A feature may have an MVP foundation and a planned enterprise expansion.

## Product in one view

**Target product:** enterprise managed fleet of isolated OT deception sensors; configurable plant personas; central Control Plane for tenant/site/sensor/profile lifecycle; correlation and behavioral analytics; SIEM/SOAR and case integrations; identity, policy, audit, retention, updates, health, backup, and support.

**Current foundation:** six local containers—amm-edge, amm-pot-core, amm-hmi, amm-shipper, amm-ai, and Splunk—present one PBS-04 simulated booster station over Modbus/TCP, S7comm, FTP, SNMP/UDP, and HTTP HMI. Modbus and S7 share mutable process state. The AI model is trained on deterministic synthetic examples. There is no Control Plane, fleet DB, multi-tenancy, customer identity integration, or HA platform.

## Traceability

Document 01 defines FEAT-xxx, FR-xxx, and NFR-xxx IDs. Document 04 defines CMP-xxx component IDs and TBL-xxx logical store IDs. Later documents use the same identifiers. Logical stores do not imply that the MVP has SQL tables: current storage is process memory, JSONL files, shipper state/outbox JSON, model artifacts, and the Splunk index.

## Grounding and limits

Inspected source: this repository, including README.md, UPSTREAM.md, docker-compose.yml, .env.example, all six service directories, PBS-04 profile/process code, Splunk app/dashboard, and tests. Current profile does not expose OPC UA, IEC-104, or DNP3. The process model is a rule-based approximation, not a validated digital twin or connection to live equipment. ATT&CK IDs are technique references, not attribution. HMI telemetry is unauthenticated, the two configured HMI credential pairs grant equivalent control, and HMI audit currently stores the submitted password. Conpot core declares GPL-2.0-only; container separation alone is not a legal conclusion. Splunk image is splunk/splunk:latest. Default edge binding is loopback; never expose the lab beyond an approved isolated scope.

This suite is a product/engineering design artifact, not a compliance certificate or a guarantee that planned capabilities exist.
