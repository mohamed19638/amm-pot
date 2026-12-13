# 05 — Database Specifications

This document separates current MVP stores from a proposed V1 fleet/control database. The MVP contains no PostgreSQL or TimescaleDB service. TBL-IDs are logical stores defined in Document 04; MVP IDs describe files, in-memory structures, models and the Splunk index, not SQL tables.

## 1. Technology choice

### MVP

- **[MVP - Implemented] TBL-001:** JSONL event files shared by producers; shipper mounts the volume read-only.
- **[MVP - Implemented] TBL-002:** disk-backed JSON cursors, correlation history and bounded outbox in one state file.
- **[MVP - Implemented] TBL-003:** in-memory Conpot Databus holding shared Modbus/S7 process image.
- **[MVP - Implemented] TBL-004:** in-memory per-IP AI event windows.
- **[MVP - Implemented] TBL-005:** model files and metadata generated at AI image build.
- **[MVP - Implemented] TBL-006:** Splunk index ammpot with five JSON sourcetypes.
- No relational transaction manager or separate time-series database exists. JSONL and state-file approach is simple for a local single-node lab; Splunk provides event search; the Databus avoids duplicate live state across Modbus/S7/HMI. This is not a fleet data architecture.

### V1

**[V1 - Planned]** PostgreSQL is proposed for tenants, sites, sensors, profiles, token metadata, incidents and audit records due to relational constraints, transactions and mature backups. Object storage is proposed for signed profiles, images, model artifacts and export bundles. TimescaleDB is optional, not assumed: use it only if fleet metrics query patterns and retention tests justify it. High-volume customer events may remain in customer SIEM or a separately selected event store; do not put all raw events into a transactional control DB.

## 2. Conceptual and logical model

The ER diagram includes conceptual current stores and proposed relational V1 entities. MVP stores have no SQL foreign keys.

~~~mermaid
erDiagram
  TBL_001_EVENT_FILES {
    string event_id
    string event_type
    string source
  }
  TBL_002_SHIPPER_STATE {
    string source_file
    int64 offset
    string pending_id
  }
  TBL_003_DATABUS {
    string memory_key
    bytes value
  }
  TBL_004_AI_WINDOWS {
    string source_key
    datetime event_time
  }
  TBL_005_MODEL_ARTIFACTS {
    string model_version
    string artifact_name
  }
  TBL_006_SPLUNK_EVENTS {
    string index_name
    string sourcetype
    datetime event_time
  }
  TBL_007_TENANTS {
    uuid tenant_id
    string name
  }
  TBL_008_SITES {
    uuid site_id
    uuid tenant_id
    string name
  }
  TBL_009_DECOY_NODES {
    uuid node_id
    uuid site_id
    uuid profile_id
  }
  TBL_010_PLANT_PROFILES {
    uuid profile_id
    string version
    string signature
  }
  TBL_011_HONEY_TOKENS {
    uuid token_id
    uuid node_id
    string secret_ref
  }
  TBL_012_THREAT_ACTORS {
    uuid actor_id
    uuid tenant_id
    string pseudonymous_key
  }
  TBL_013_INCIDENTS {
    uuid incident_id
    uuid tenant_id
    uuid actor_id
  }
  TBL_014_AUDIT_LOGS {
    uuid audit_id
    uuid tenant_id
    uuid actor_user_id
  }
  TBL_007_TENANTS ||--o{ TBL_008_SITES : owns
  TBL_007_TENANTS ||--o{ TBL_010_PLANT_PROFILES : scopes
  TBL_008_SITES ||--o{ TBL_009_DECOY_NODES : contains
  TBL_010_PLANT_PROFILES ||--o{ TBL_009_DECOY_NODES : configures
  TBL_009_DECOY_NODES ||--o{ TBL_011_HONEY_TOKENS : receives
  TBL_007_TENANTS ||--o{ TBL_012_THREAT_ACTORS : scopes
  TBL_007_TENANTS ||--o{ TBL_013_INCIDENTS : owns
  TBL_012_THREAT_ACTORS o|--o{ TBL_013_INCIDENTS : referenced_by
  TBL_007_TENANTS ||--o{ TBL_014_AUDIT_LOGS : scopes
~~~

MVP TBL-001..006 have no relational links. V1 relationships are proposed and tenant-scoped; schema design must decide whether site profiles may inherit from a global signed baseline. Events do not become identity evidence merely because their source IP repeats.

## 3. Data dictionary

### 3.1 MVP logical stores

#### TBL-001 — JSONL event files [MVP - Implemented]

One newline-delimited JSON object per event. Event families are edge_events.jsonl, conpot_events.jsonl, hmi_events.jsonl, physics_events.jsonl. Optional fields are omitted by producers. Shipper adds event_id and may add correlation fields before forwarding.

| Field | Type | Null/default | Constraint | Description | Sensitivity |
| --- | --- | --- | --- | --- | --- |
| timestamp | RFC3339 string | Edge/HMI/physics write UTC time; absent in some core events which use event_time/session_time | Parseable time where present | Producer timestamp | Operational |
| schema_version | integer | Conpot = 1; absent in other families | Positive when present | Conpot event contract version | Low |
| sensorid | string | Core config AMM-POT-PBS04; physics PBS04-PLC-01; edge/HMI often absent | Nonempty for identifiable sensor | Sensor/persona label | Low |
| event_type | string | Family-specific | Present for normal events | Edge/HMI/physics type; Conpot normalizes type to event_type | Low |
| protocol | string | Conpot only; edge route can be inferred from listen port | Allow known/unknown | Protocol family | Low |
| session_id | string/UUID | Conpot | Unique per Conpot session | Core-local protocol session identifier | Pseudonymous |
| edge_session_id | string | Added by shipper on successful join; HTTP header forwarded to HMI | Optional | Edge session join | Pseudonymous |
| real_src_ip | IP string | Edge source; later copied to joined events; HMI derives X-Real-IP or socket | Optional/unknown | Observed network source, not verified person | Personal/operational |
| real_src_port | integer | Edge | 0..65535 when present | Client source port | Operational |
| src_ip / src_port | string/integer | Conpot event | Nullable by schema | Backend-visible peer | Operational |
| dst_ip / dst_port | string/integer | Conpot event | Nullable by schema | Core destination | Operational |
| backend_local_port | integer | Edge TCP/UDP session | >0 for joinable connection | Edge local socket port used as join key | Operational |
| listen_port | integer | Edge | Valid TCP/UDP port | External decoy port | Low |
| event_time / session_time | RFC3339 string | Conpot | UTC recommended | Event and session start times | Low |
| public_ip | IP string | Conpot optional | Nullable | Upstream/public address field if configured | Operational |
| request / response | string or bytes repr | Conpot protocol-specific; sparse | Optional | Request/response; FTP PASS may be redacted after collection | May contain secret or payload |
| error / reason | string | Sparse | Optional, bound length in V1 | Parser/backend/delivery reason | Operational |
| data | JSON object | Conpot protocol payload; physics payload | Object | Protocol details, register/control/event data | May contain sensitive payload |
| bytes_in / bytes_out / duration_ms | integer | Edge, omitted if zero | Nonnegative | Network accounting | Operational |
| first_payload_hex | hex string | Edge; first 256 bytes max | Hex; bounded | Initial request bytes | May contain credentials or personal data |
| http_method / http_path / http_status / user_agent | string/integer | Edge HTTP | Sparse | Request metadata | User-agent may be identifying |
| method / path / status / username | string/integer | HMI | Sparse | HTTP and login metadata | Username is identifying |
| password_tried | string | HMI login attempt | Currently unmasked; must be removed | Submitted password accidentally persisted | Secret — critical |
| honey_token_hit / auth_success | boolean | HMI | Boolean | Detection and authentication outcomes | Security-sensitive |
| controls / process_state | JSON object | HMI | Sparse | Requested controls and simulated state | Operational |
| real_src_ip / actor_protocol / actor_seen_at | string/time | Shipper enrichment | Optional | Correlation provenance | Pseudonymous/operational |
| event_id | 64-char hex string | Shipper | SHA-256 of file/inode/offset | Local deterministic line identifier | Low |
| source / sourcetype / index / host | string | HEC envelope | source filename, mapped sourcetype, index ammpot | Splunk routing metadata | Low |

#### TBL-002 — shipper_state.json [MVP - Implemented]

Persisted at /var/lib/amm-shipper/state.json; saved via temporary file, fsync, rename. Timestamps are RFC3339-compatible JSON strings. Queue limits are 50,000 items and 64 MiB.

| Field | Type | Null/default | Constraint | Description | Sensitivity |
| --- | --- | --- | --- | --- | --- |
| cursors | object by filename | Empty map | Unique filename key | Source file inode/offset | Operational |
| cursors[].inode | uint64 | 0 | OS file inode | Detect rotation/replacement | Operational |
| cursors[].offset | int64 | 0 | ≥0 | Last consumed byte position | Operational |
| correlations | object by backend local port | Empty map | Port string key | Edge-to-core join cache | Pseudonymous |
| correlations[].real_src_ip | string | Empty | IP when known | Client address | Personal/operational |
| correlations[].edge_session_id | string | Empty | Optional | Edge session | Pseudonymous |
| correlations[].opened_at | datetime | zero | UTC expected | Join window start | Operational |
| last_actors | object by origin | Empty map | Protocol/origin key | Most recent actor mapping | Pseudonymous |
| actor_history | object to actor array | Empty map | Max 32 actors/origin | Causal physics attribution | Pseudonymous |
| actor[].protocol / real_src_ip / edge_session_id / seen_at | mixed | Empty/zero | Optional; source origin key | Actor association and time | Pseudonymous |
| pending | array | Empty | ≤50,000 and ≤64 MiB | Pending source and AI delivery items | Can contain event payload |
| pending[].id/source/sourcetype | string | Required | ID is SHA-256 derived from line position | Queue identity and routing | Low |
| pending[].event | JSON object | Required | Parsed event or parse-error object | Forwarding payload | May be sensitive |
| pending[].hec_done / ai_ingested / ai_output_sent | boolean | false | State flags | Delivery progress per sink | Low |
| pending[].ai_output | JSON object | Optional | AI result | Derived score/evidence | Security-sensitive |

#### TBL-003 — Conpot Databus / process image [MVP - Implemented]

Volatile memory protected by Databus RLock. Key/value mappings are initialized from template.toml; protocol handlers access shared list/bytearray objects. No disk persistence.

| Key/field | Type/scale | Initial/default | Constraint/meaning | Sensitivity |
| --- | --- | --- | --- | --- |
| memoryModbusSlave1BlockA | list[int], coils | [1,0,0,0,0,0,0,0] | Coil 0 run, 1 emergency stop, 2 bypass | Operational |
| memoryModbusSlave1BlockB | list[int], discrete inputs | 16 zeros | Input 0 running, 1 alarm, 2 stop, 3 low flow, 4 bypass | Operational |
| memoryModbusSlave1BlockC | list[int], analog | 8 zeros | Process values plus alarm | Operational |
| memoryModbusSlave1BlockD[0..2] | uint16 | 2800 RPM, 85%, 8500 cbar | Controls; clamps in model | Operational |
| memoryModbusSlave1BlockD[3..9] | uint16 scaled | 0 startup | RPM, cbar, deci-m3/h, deci-C, centi-mm/s, deci-kW, level x100 | Operational |
| s7_db1 bytes 0..11 | big-endian six uint16 | zero until first cycle | RPM, pressure, flow, temp, vibration, power | Operational |
| s7_db1 bytes 12..17 | big-endian three uint16 | command values copied from Modbus | RPM, valve %, pressure trip | Operational |
| s7_merkers / s7_inputs / s7_outputs | bytearray | sizes 128/32/32 | S7 memory area | Operational |
| plc_cpu_running / plc_cpu_origin | list/string | [1] / unknown | S7/UMAS CPU run state and origin | Operational |
| FacilityName, SystemName, SystemDescription, vendor and copyright | string | PBS-04 / Siemens profile values | Template-defined persona identity | Operational |
| s7_id, s7_module_type, sysObjectID, sysContact, sysName, sysLocation, sysServices, Uptime | string/function | PBS04-PLC-0315, CPU 315-2 PN/DP, enterprise OID and profile values | SNMP/S7 identity metadata | Operational |
| oil_plant | object | initialized by 100 ms cycle | Internal model object; not persisted | Operational |

#### TBL-004 — AI actor windows [MVP - Implemented]

Python process-local dictionary keyed by observed source IP or unknown. Actor deque has maxlen 500; entries older than 300 seconds are filtered on ingestion. Actor map cleanup is opportunistic when key count exceeds 10,000. Lost on process restart.

| Field | Type | Null/default | Constraint | Description | Sensitivity |
| --- | --- | --- | --- | --- | --- |
| key | string IP or unknown | unknown fallback | Not a person identity | Per-source bucket key | Personal/pseudonymous |
| event.event | JSON object | Required | Copy of source event | Raw normalized event | May be sensitive |
| event._time | float epoch | Parsed timestamp or current time | UTC epoch | Window ordering | Operational |
| event._protocol | string | Inferred or unknown | Protocol label | Protocol family | Low |
| event._codes | set[int] | Empty | Modbus function codes detected | Feature input | Low |
| event._write | bool | Derived | Write/control heuristic | Feature input | Security |
| event._text | string | Derived lowercased text | Bounded by source event in current code | Search/classification input | May be sensitive |
| event._modbus | JSON object/null | Optional | Parsed common Modbus PDU | Human-readable command | Operational |
| actor_last_seen | float | Runtime | Used to prune stale actor map | Last receipt time | Operational |

#### TBL-005 — AI model artifacts [MVP - Implemented]

Generated during Docker image build under /opt/models; read-only at runtime.

| Field/file | Type | Null/default | Constraint | Description | Sensitivity |
| --- | --- | --- | --- | --- | --- |
| attack_classifier.joblib | binary model | Required | RandomForestClassifier; synthetic training | Seven-class classifier | Model IP |
| normal_isolation_forest.joblib | binary model | Required | IsolationForest fit on normal synthetic rows | Anomaly score | Model IP |
| model_version | string | amm-ai-synthetic-v1 | Metadata identifier | Model revision | Low |
| training_source | string | deterministic synthetic feature windows | Provenance | Training provenance | Low |
| seed / samples_per_class | integer | 20261213 / 600 | Reproducible generation | Synthetic dataset settings | Low |
| features / classes | string arrays | Fixed in train.py | Ordered schema must match app.py | Input/output schema | Low |
| held_out_accuracy | float | Build-generated | Synthetic split only | Diagnostic metric, not field efficacy | Low |
| normal_score_p01 / normal_score_p99 / normal_score_median | float | Build-generated | Calibration values from synthetic normal samples | IsolationForest normalization parameters | Low |

#### TBL-006 — Splunk index ammpot [MVP - Implemented]

Logical event index; Splunk manages its physical buckets/TSIDX. Current app sets home/cold/thawed paths and repFactor=0. No explicit retention limit, custom field index, or distributed replication is configured in the app.

| Field | Type | Null/default | Constraint | Description | Sensitivity |
| --- | --- | --- | --- | --- | --- |
| _time | epoch/time | From HEC event timestamp | Splunk event time | Event time | Operational |
| _raw | JSON text | HEC event | One event | Original/enriched record | May contain secrets |
| index | string | ammpot | HEC envelope | Logical index | Low |
| sourcetype | string | One of five | KV_MODE=json | Event family | Low |
| source | string | Source file or amm-ai | HEC envelope | Producer/source | Low |
| host | string | PBS04-PLC-01 by env | HEC envelope | Sensor host label | Low |
| extracted fields | dynamic | Sparse | JSON key/value | Searchable event attributes | Inherits raw sensitivity |

Five sourcetypes: ammpot:edge, ammpot:ics, ammpot:hmi, ammpot:physics, ammpot:ai.

### 3.2 V1 relational stores — proposed data dictionary

All rows below are **[V1 - Planned]**. Required means NOT NULL; defaults and constraints are proposed. No secret value belongs in these tables.

#### TBL-007 — tenants [V1 - Planned]

| Field | Type | Null/default | Constraints | Description | Sensitivity |
| --- | --- | --- | --- | --- | --- |
| tenant_id | UUID | Required | Primary key | Tenant identity | Internal |
| slug | text | Required | Unique, normalized lower-case | URL/login identifier | Internal |
| display_name | text | Required | Nonempty | Customer display name | Confidential |
| status | text | active | active/suspended/deleted | Tenant lifecycle | Confidential |
| data_region | text | Required | Approved region code | Residency policy | Confidential |
| created_at | timestamptz | now() | Immutable after insert | Creation time | Internal |
| deleted_at | timestamptz | null | Null until deletion | Soft-delete timestamp | Confidential |

#### TBL-008 — sites [V1 - Planned]

| Field | Type | Null/default | Constraints | Description | Sensitivity |
| --- | --- | --- | --- | --- | --- |
| site_id | UUID | Required | Primary key; tenant composite unique | Site identity | Confidential |
| tenant_id | UUID | Required | FK to tenants | Owner scope | Confidential |
| site_key | text | Required | Unique per tenant | Stable customer site code | Confidential |
| name | text | Required | Nonempty | Site label | Confidential |
| region | text | Required | Approved region label | Residency/region | Confidential |
| timezone | text | Required | Valid IANA name | Display and operations timezone | Internal |
| status | text | active | active/inactive/deleted | Site lifecycle | Confidential |
| created_at | timestamptz | now() | Immutable | Creation time | Internal |
| deleted_at | timestamptz | null | Null until deletion | Soft-delete timestamp | Confidential |

#### TBL-009 — decoy_nodes [V1 - Planned]

| Field | Type | Null/default | Constraints | Description | Sensitivity |
| --- | --- | --- | --- | --- | --- |
| node_id | UUID | Required | Primary key; tenant composite unique | Sensor identity | Confidential |
| tenant_id | UUID | Required | FK to tenants and composite relations | Authorization scope | Confidential |
| site_id | UUID | Required | Composite FK to sites | Placement | Confidential |
| profile_id | UUID | Required | Composite FK to profiles | Active persona | Confidential |
| node_key | text | Required | Unique per tenant | Human/device enrollment key | Confidential |
| status | text | provisioning | provisioning/active/offline/revoked/retired | Lifecycle | Confidential |
| software_version | text | null | Release identifier | Running artifact version | Internal |
| config_revision | text | null | Signed revision ID | Active desired config | Internal |
| last_seen_at | timestamptz | null | UTC | Latest health check-in | Operational |
| created_at | timestamptz | now() | Immutable | Enrollment time | Internal |

#### TBL-010 — plant_profiles [V1 - Planned]

| Field | Type | Null/default | Constraints | Description | Sensitivity |
| --- | --- | --- | --- | --- | --- |
| profile_id | UUID | Required | Primary key; tenant composite unique | Profile identity | Internal |
| tenant_id | UUID | Required; global catalog uses a reserved system tenant | FK and composite tenant scope | Tenant scope | Confidential |
| name | text | Required | Unique per tenant and version | Profile name | Internal |
| version | text | Required | Immutable semantic/version label | Profile revision | Internal |
| sector | text | Required | Controlled vocabulary | Intended industry | Confidential |
| schema_version | integer | Required | >0 | Profile contract | Internal |
| content_digest | text | Required | Digest of immutable artifact | Integrity | Internal |
| signature_ref | text | Required | Reference to signature/key metadata | Signature lookup, not private key | Internal |
| object_uri | text | Required | Approved object store location | Profile artifact | Confidential |
| status | text | Required | draft/approved/revoked | Release state | Confidential |
| created_at / created_by | timestamptz / text | now() / required | Audit reference | Provenance | Confidential |

#### TBL-011 — honey_tokens [V1 - Planned]

| Field | Type | Null/default | Constraints | Description | Sensitivity |
| --- | --- | --- | --- | --- | --- |
| token_id | UUID | Required | Primary key; tenant composite unique | Token record | Confidential |
| tenant_id | UUID | Required | FK to tenant and node | Authorization scope | Confidential |
| node_id | UUID | Required | Composite FK to node | Assigned sensor | Confidential |
| token_ref | text | Required | Unique per tenant; non-secret | Event correlation handle | Confidential |
| secret_ref | text | Required | KMS/secret manager reference only | Location of secret, never secret bytes | Secret metadata |
| username_label | text | null | Do not store password | Decoy identity label | Confidential |
| purpose | text | Required | Controlled label | Intended decoy use | Confidential |
| status | text | active | active/expired/revoked | Token lifecycle | Confidential |
| created_at / expires_at / revoked_at | timestamptz | now() / optional / optional | Lifecycle timestamps; validate expiry ordering | Expiry/revocation timestamps | Confidential |

#### TBL-012 — threat_actors [V1 - Planned]

| Field | Type | Null/default | Constraints | Description | Sensitivity |
| --- | --- | --- | --- | --- | --- |
| actor_id | UUID | Required | Primary key; tenant composite unique | Pseudonymous behavior cluster ID | Confidential |
| tenant_id | UUID | Required | FK to tenant | Scope | Confidential |
| pseudonymous_key | text | Required | Unique per tenant; keyed hash preferred | Cluster key, not human identity | Sensitive |
| first_seen_at / last_seen_at | timestamptz | Required | first ≤ last | Observation interval | Operational |
| confidence | numeric(4,3) | 0 | 0..1 | Cluster confidence, not attribution certainty | Sensitive |
| labels | jsonb | [] | Schema-validated | Behavior labels with provenance | Sensitive |
| created_at | timestamptz | now() | Immutable | Row creation | Internal |

#### TBL-013 — incidents [V1 - Planned]

| Field | Type | Null/default | Constraints | Description | Sensitivity |
| --- | --- | --- | --- | --- | --- |
| incident_id | UUID | Required | Primary key | Case identity | Confidential |
| tenant_id | UUID | Required | FK to tenant; all referenced rows same tenant | Scope | Confidential |
| site_id / node_id / actor_id | UUID | null | Composite FK when present | Context pointers | Sensitive |
| title | text | Required | Length bounded | Analyst summary | Confidential |
| status | text | open | open/investigating/resolved/closed | Workflow state | Confidential |
| severity | text | Required | low/medium/high/critical | Analyst assessment | Confidential |
| owner_user_id | text | null | IdP subject ID, not password | Assignee | Personal |
| event_refs | jsonb | [] | IDs only; validate tenant ownership | Linked evidence references | Sensitive |
| created_at / updated_at | timestamptz | now() / now() | updated_at changes on update | Workflow timestamps | Confidential |

#### TBL-014 — audit_logs [V1 - Planned]

| Field | Type | Null/default | Constraints | Description | Sensitivity |
| --- | --- | --- | --- | --- | --- |
| audit_id | UUID | Required | Primary key | Audit event identity | Internal |
| tenant_id | UUID | Required | FK to tenant; system event policy explicit | Scope | Confidential |
| actor_user_id | text | null | IdP subject or service identity | Initiator | Personal |
| action | text | Required | Controlled action name | Operation | Confidential |
| resource_type / resource_id | text | Required / null | No secret payload | Target | Confidential |
| outcome | text | Required | allowed/denied/failed | Result | Confidential |
| request_id | text | Required | Unique trace ID | Correlation | Internal |
| source_ip | inet | null | Valid address | Request source | Personal/operational |
| details | jsonb | {} | Allowlist fields; never credentials | Safe audit context | Sensitive |
| occurred_at | timestamptz | now() | Append-only | Event time | Confidential |

## 4. Keys, relationships, deletion behavior

- MVP TBL-001 event ID is local-line-derived, not globally unique across replicated filesystems. Conpot session_id is distinct from edge_session_id.
- MVP TBL-002 cursors are keyed by filename; correlations by local source port; actor history by protocol origin. There are no relational foreign keys. Rotation can reset inode/offset.
- MVP TBL-003 Databus keys are template keys; no persistence/transaction boundary across process restart.
- MVP TBL-004 key is source IP; this is not a stable attacker identity and can merge NAT users or split roaming sources.
- MVP TBL-005 model metadata and binary artifact version must stay paired; runtime writes are not expected.
- MVP TBL-006 Splunk events are searchable documents; deletion follows Splunk retention/bucket policy, currently not set in this app.
- V1: UUID primary keys; tenant_id is included in all customer-owned rows and composite uniqueness/foreign keys prevent cross-tenant references. Soft deletion for tenant/site/sensor/profile metadata should preserve audit references; secret values are revoked/deleted immediately and stored outside relational DB. Event raw deletion follows customer retention/legal hold. Incidents retain selected event IDs, not duplicate secret payloads. Audit records are append-only with retention policy.
- Threat actors in TBL-012 represent pseudonymous behavioral clusters, not verified human identities. Avoid hard foreign-key semantics that imply attribution.

## 5. Indexes and query patterns

### MVP

- TBL-001 JSONL has no DB index; shipper scans from per-file byte offsets.
- TBL-002 maps are keyed by filename, backend source-port string and actor origin; pending delivery is sequential.
- TBL-003 Databus uses a Python key/value map and configured arrays/bytearrays.
- TBL-004 AI windows are keyed by source IP and filtered by event time.
- TBL-005 artifacts are loaded by fixed path; no registry.
- TBL-006 Splunk uses native time/index structures and JSON KV extraction. App defines an index and sourcetypes but no field-specific index or TSIDX settings. Typical query filters index/sourcetype/time, then pivots on real_src_ip, edge_session_id, protocol, event_type and risk_score. Bucket/TSIDX behavior is managed by Splunk; exact indexing/retention [Needs Verification] on a pinned release.

### V1 SQL indexes

| Index | Query served |
| --- | --- |
| Tenants unique lower(slug) | Resolve tenant at login/admin request |
| Sites unique (tenant_id,site_key), (tenant_id,status) | List tenant sites and active state |
| Nodes unique (tenant_id,node_key), (tenant_id,site_id,status), last_seen_at | Inventory by site, health and stale sensor alert |
| Profiles unique (tenant_id,name,version), (tenant_id,status) | Select approved profile and list versions |
| Tokens unique token_ref per tenant, (tenant_id,node_id,status), expires_at | Resolve nonsecret reference, list active/expired tokens |
| Actors unique pseudonymous key per tenant, (tenant_id,last_seen_at) | Recent behavior clusters |
| Incidents (tenant_id,status,updated_at DESC), (tenant_id,site_id,created_at DESC) | Analyst queue and site timeline |
| Audit (tenant_id,occurred_at DESC), (tenant_id,actor_user_id,occurred_at DESC), (tenant_id,resource_type,resource_id) | Audit search by tenant, user and resource |

Do not index secrets or full raw payloads. Evaluate query plans and cardinality before partitioning.

## 6. Normalization and denormalization

- MVP JSONL and Splunk keep producer-shaped records with thin routing envelope; this favors ingestion/search.
- Databus is one shared process image so protocol/HMI views do not drift.
- AI windows retain event copies and recalculate features; acceptable for a small bounded process only.
- V1 normalizes tenant/site/node/profile/token/actor/incident/audit metadata.
- Raw events remain in customer SIEM/event storage, not copied wholesale into control DB. Incidents link event IDs and summary evidence.
- Tenant/site/sensor/profile/software version may be repeated into events deliberately for historical interpretation.
- High-volume metrics can be denormalized in an event store after measured query/retention analysis.

## 7. Transactions, consistency and concurrency

### MVP

TBL-001 writes one JSONL line at a time; edge/HMI writers use mutexes and physics writes from Python. TBL-002 is one shipper writer and is saved through temp file, fsync and rename. Delivery may duplicate around crash boundaries; event_id is a dedup key, not exactly-once. TBL-003 uses Conpot RLock for image consistency; state is volatile. TBL-004 AI locks updates and snapshots but model state is process-local. HEC indexing is asynchronous. Disk-full, abrupt host loss, file rotation and queue exhaustion do not have complete recovery guarantees.

### V1

Use PostgreSQL transactions for metadata/profile/token/incident/audit changes. Profile activation records intent and revision; sensor acknowledgement is an asynchronous state transition, not a distributed DB transaction. Use optimistic version columns. Event ingestion is idempotent by tenant+sensor+event ID. Delivery status is per destination. Do not claim exactly-once across database, object store, and external SIEM. Use retry-safe outbox semantics and explicit dead-letter/backpressure.

## 8. Encryption, access, masking and audit

- **MVP at rest:** Docker volumes are not encrypted by Compose; host protection is external. AI artifacts are in image. HMI sessions are memory-only.
- **MVP in transit:** HMI/core bridge use HTTP; FTP is cleartext; HEC uses HTTPS but verification is disabled by current setting; AI HTTP is internal to SOC network.
- **MVP access:** host/Docker admin can read env and volumes; Splunk uses local admin/HEC token; no tenancy.
- **MVP masking:** shipper masks FTP PASS in request and malformed-line fallback. HMI password_tried is plaintext. HTTP first payload may capture arbitrary credentials. Treat payload as sensitive.
- **V1:** TLS/mTLS, encrypted queue/database/backups, KMS references, no secret bytes in events, tenant RBAC, immutable audit, access controls for payload/export/support.
- **Historical remediation:** if real/reused credentials were submitted, treat logs and index as secret copies; rotate credentials and delete affected records under incident/legal process.

## 9. Retention, archive, backup and recovery

Repository does not set retention for event JSONL or Splunk buckets. Conpot main log is configured to rotate at 10,485,760 bytes with three backups; that does not prove JSONL rotation. Compose volumes persist through down; down -v deletes volumes. Shipper state is in its named volume; Splunk data under /opt/splunk/var. No backup/restore script or evidence exists.

**[V1 - Planned]** Contract defines retention by source and class, searchable period, archive, delete SLA and legal hold. Encrypt and schedule DB/object/config backups; pilot target RPO ≤15 min/RTO ≤4 h for control metadata; test twice yearly. Signed profiles/images retain rollback versions. Sensor buffer has declared size and age. Customer SIEM may be authoritative for high-volume events. Token revocation is immediate; external SIEM deletion follows sink-specific policy. Deletion preserves minimal audit proof without payload.

## 10. Volume and growth estimates

No event-rate or disk measurement is present. Planning arithmetic only:

- Raw bytes/day ≈ events/s × 86,400 × mean serialized bytes/event.
- 10 events/s × 700 bytes ≈ 605 MB/day decimal before filesystem/Splunk overhead.
- 100 events/s × 700 bytes ≈ 6.05 GB/day raw per site.
- Ten sites at that rate ≈60.5 GB/day raw before index overhead, compression, retention and backup.
- Payload length, event burst, Splunk indexing overhead, compression and retention need measurement; these are not cloud cost quotes.
- Shipper pauses source reading at 50,000 events or 64 MiB pending.
- AI keeps at most 500 recent events/source and evicts stale entries if actor map exceeds 10,000; memory envelope unmeasured.
- JSONL files grow on shared volume; Splunk retention and licensing need pinned-release review.

V1 should partition high-volume time/event stores by time and tenant/sensor. PostgreSQL metadata is expected to stay lower volume. Add partitions only after measured thresholds. TimescaleDB remains optional based on workload evidence.

## 11. Migration, seed strategy, JSON/Splunk examples and SQL DDL

### Migration and seed

1. Keep MVP stores for local demo/development.
2. Define versioned event envelopes with tenant/site/sensor/profile/software provenance before central ingestion.
3. Add PostgreSQL migrations for TBL-007..014 with tenant-scoped constraints.
4. Bootstrap tenants through audited admin flow; never seed customer credentials.
5. Import PBS-04 only after profile schema validation and signature verification.
6. Put token secret in KMS; DB stores secret_ref only.
7. Backfill actor/incident data only with customer approval; IP does not establish identity.
8. Stage migration, backup, checksum, rollback rehearsal and restore test before production.
9. Keep history in customer SIEM by default unless contract specifies migration.

### Proposed PostgreSQL DDL

Illustrative **[V1 - Planned]** baseline. UUID generation, RLS, migration tool, key handling and deletion policy need implementation review.

~~~sql
CREATE TABLE tenants (
  tenant_id uuid PRIMARY KEY,
  slug text NOT NULL UNIQUE,
  display_name text NOT NULL,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','deleted')),
  data_region text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  deleted_at timestamptz
);

CREATE TABLE sites (
  site_id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(tenant_id),
  site_key text NOT NULL,
  name text NOT NULL,
  region text NOT NULL,
  timezone text NOT NULL,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','inactive','deleted')),
  created_at timestamptz NOT NULL DEFAULT now(),
  deleted_at timestamptz,
  UNIQUE (tenant_id, site_id),
  UNIQUE (tenant_id, site_key)
);

CREATE TABLE plant_profiles (
  profile_id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(tenant_id),
  name text NOT NULL,
  version text NOT NULL,
  sector text NOT NULL,
  schema_version integer NOT NULL CHECK (schema_version > 0),
  content_digest text NOT NULL,
  signature_ref text NOT NULL,
  object_uri text NOT NULL,
  status text NOT NULL CHECK (status IN ('draft','approved','revoked')),
  created_at timestamptz NOT NULL DEFAULT now(),
  created_by text NOT NULL,
  UNIQUE (tenant_id, profile_id),
  UNIQUE (tenant_id, name, version)
);

CREATE TABLE decoy_nodes (
  node_id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(tenant_id),
  site_id uuid NOT NULL,
  profile_id uuid NOT NULL,
  node_key text NOT NULL,
  status text NOT NULL DEFAULT 'provisioning'
    CHECK (status IN ('provisioning','active','offline','revoked','retired')),
  software_version text,
  config_revision text,
  last_seen_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, node_id),
  UNIQUE (tenant_id, node_key),
  FOREIGN KEY (tenant_id, site_id) REFERENCES sites(tenant_id, site_id),
  FOREIGN KEY (tenant_id, profile_id) REFERENCES plant_profiles(tenant_id, profile_id)
);

CREATE TABLE honey_tokens (
  token_id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(tenant_id),
  node_id uuid NOT NULL,
  token_ref text NOT NULL,
  secret_ref text NOT NULL,
  username_label text,
  purpose text NOT NULL,
  status text NOT NULL DEFAULT 'active'
    CHECK (status IN ('active','expired','revoked')),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz,
  revoked_at timestamptz,
  UNIQUE (tenant_id, token_id),
  UNIQUE (tenant_id, token_ref),
  FOREIGN KEY (tenant_id, node_id) REFERENCES decoy_nodes(tenant_id, node_id)
);

CREATE TABLE threat_actors (
  actor_id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(tenant_id),
  pseudonymous_key text NOT NULL,
  first_seen_at timestamptz NOT NULL,
  last_seen_at timestamptz NOT NULL,
  confidence numeric(4,3) NOT NULL DEFAULT 0 CHECK (confidence BETWEEN 0 AND 1),
  labels jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, actor_id),
  UNIQUE (tenant_id, pseudonymous_key)
);

CREATE TABLE incidents (
  incident_id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(tenant_id),
  site_id uuid,
  node_id uuid,
  actor_id uuid,
  title text NOT NULL,
  status text NOT NULL DEFAULT 'open'
    CHECK (status IN ('open','investigating','resolved','closed')),
  severity text NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  owner_user_id text,
  event_refs jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, site_id) REFERENCES sites(tenant_id, site_id),
  FOREIGN KEY (tenant_id, node_id) REFERENCES decoy_nodes(tenant_id, node_id),
  FOREIGN KEY (tenant_id, actor_id) REFERENCES threat_actors(tenant_id, actor_id)
);

CREATE TABLE audit_logs (
  audit_id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(tenant_id),
  actor_user_id text,
  action text NOT NULL,
  resource_type text NOT NULL,
  resource_id text,
  outcome text NOT NULL CHECK (outcome IN ('allowed','denied','failed')),
  request_id text NOT NULL,
  source_ip inet,
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  occurred_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX sites_tenant_status_idx ON sites(tenant_id, status);
CREATE INDEX nodes_tenant_site_status_idx ON decoy_nodes(tenant_id, site_id, status);
CREATE INDEX nodes_last_seen_idx ON decoy_nodes(last_seen_at);
CREATE INDEX profiles_tenant_status_idx ON plant_profiles(tenant_id, status);
CREATE INDEX tokens_tenant_node_status_idx ON honey_tokens(tenant_id, node_id, status);
CREATE INDEX tokens_expiry_idx ON honey_tokens(expires_at);
CREATE INDEX actors_tenant_last_seen_idx ON threat_actors(tenant_id, last_seen_at DESC);
CREATE INDEX incidents_tenant_queue_idx ON incidents(tenant_id, status, updated_at DESC);
CREATE INDEX incidents_tenant_site_idx ON incidents(tenant_id, site_id, created_at DESC);
CREATE INDEX audit_tenant_time_idx ON audit_logs(tenant_id, occurred_at DESC);
CREATE INDEX audit_tenant_actor_time_idx ON audit_logs(tenant_id, actor_user_id, occurred_at DESC);
CREATE INDEX audit_tenant_resource_idx ON audit_logs(tenant_id, resource_type, resource_id);
~~~

### MVP JSON event example

~~~json
{
  "schema_version": 1,
  "sensorid": "AMM-POT-PBS04",
  "session_id": "core-session-id",
  "protocol": "modbus",
  "event_time": "2026-12-13T12:00:00Z",
  "session_time": "2026-12-13T11:59:58Z",
  "src_ip": "172.20.0.5",
  "src_port": 43122,
  "dst_port": 5020,
  "event_type": "WRITE_VAR",
  "data": {"function_code": 6, "address": 0},
  "real_src_ip": "192.0.2.10",
  "edge_session_id": "edge-session-id",
  "event_id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
~~~

### MVP Splunk indexes.conf shape

~~~ini
[ammpot]
homePath = $SPLUNK_DB/ammpot/db
coldPath = $SPLUNK_DB/ammpot/colddb
thawedPath = $SPLUNK_DB/ammpot/thaweddb
repFactor = 0
~~~

### MVP props.conf shape

~~~ini
[ammpot:edge]
KV_MODE = json
[ammpot:ics]
KV_MODE = json
[ammpot:hmi]
KV_MODE = json
[ammpot:physics]
KV_MODE = json
[ammpot:ai]
KV_MODE = json
~~~

These match current app configuration. Splunk retention, TSIDX tuning, replication, volume quotas and pinned-version compatibility must be configured and verified before production use.
