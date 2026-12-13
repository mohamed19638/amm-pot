# 06 — Technical Specifications

This document records current implementation contracts and target technical requirements. Current APIs are lab interfaces, not supported enterprise public APIs.

## 1. Scope and traceability

- Current endpoints, fields, algorithms, dependencies, tests and Compose limits describe the AMM-Pot repository.
- Main requirement mappings: FR-001/002→CMP-001/002; FR-003/004→CMP-002; FR-005/006→CMP-003; FR-007→CMP-002/003; FR-008..011→CMP-004/007; FR-012/013→CMP-005/008; FR-014→CMP-006/009; FR-016..021→CMP-010..013.
- Store references: TBL-001..006 current; TBL-007..014 proposed V1.
- Technical details for fleet identity, profile signing, tenant API and event transport are target contracts, not existing endpoints.

## 2. Technology versions and development environment

| Area | Observed evidence | Status |
| --- | --- | --- |
| Edge/HMI/shipper Go | go.mod declares Go 1.23; Docker builder tag golang:1.23-alpine; no external Go modules | [MVP - Implemented]; exact toolchain patch [Needs Verification] |
| Go runtime | alpine:3.21 in three runtime stages | Tag observed; immutable digest/patch [Needs Verification] |
| AI Python | python:3.12-slim | Tag observed; patch/digest [Needs Verification] |
| AI libraries | FastAPI 0.115.8, Uvicorn 0.34.0, NumPy 2.2.3, scikit-learn 1.6.1, joblib 1.4.2 pinned | [MVP - Implemented] |
| Core Python | python:3.14 and python:3.14-slim; pyproject requires >=3.14 | Tag observed; patch/digest [Needs Verification] |
| Conpot | version 0.6.0; source copy from mushorg/conpot commit dbf83d5; GPL-2.0-only | [MVP - Implemented]; commercial legal position [Needs Verification] |
| Core dependencies | uv.lock exists; pyproject mixes exact pins/ranges and one VCS dependency; Docker installs uv unpinned | Lock observed; image reproducibility needs verification |
| Core exact dependency pins | pymodbus 3.11.4; bacpypes3 0.0.108; pyasn1 0.6.5; cm-ethernetip 0.1.0; cryptography 50.0.0; aiohttp 3.14.4; dnp3py 0.4.0; asyncua 2.0.1 | Direct pyproject declarations observed; other dependencies are ranges/unpinned and uv.lock resolves a specific environment |
| Splunk | splunk/splunk:latest; app version 1.0.0 | Image version [Needs Verification] |
| Compose | Six services in docker-compose.yml; local binary in work/bin/docker-compose | Host engine/Compose version [Needs Verification] |
| V1 platform | No framework, database, event broker or target hosting selected | [V1 - Planned] |

Local setup: Docker Engine and compatible Compose; copy .env.example to ignored .env and replace placeholders with unique lab secrets. Do not copy local secrets into source or docs. Default edge binding is 127.0.0.1. README documents build/start/status/verify/stop/down. Avoid down -v unless intentionally deleting named volumes. Workstation Compose binary is a local workaround, not a product dependency.

## 3. Detailed module design and algorithms

### 3.1 OilPlantCycle approximation

**[MVP - Implemented]** Template starts OilPlantCycle at 100 ms. Elapsed dt clamps to 0.01–1 second. Shared Conpot Databus RLock protects Modbus/S7/HMI state. This is a fictionalized formula-based pump model, not validated fluid dynamics.

Inputs: target_rpm, valve_open_pct, pressure_trip_cbar; coils 0 run, 1 emergency stop, 2 valve bypass; CPU run state from S7/UMAS. Initial controls are 2800 RPM, 85% valve, 8500 cbar trip; initial coils are run=1, stop=0, bypass=0.

Per-step:
1. commanded_rpm is zero if stop, not-running, or CPU stopped; otherwise it is target_rpm.
2. RPM time constant is 2.5 sec accelerating and 1.5 sec decelerating. alpha=1-exp(-dt/tau); actual += (command-actual)*alpha.
3. speed_ratio=actual_rpm/2800. effective_valve=min(1, valve_pct/100 + 0.2 if bypass).
4. If stopped, pressure/flow/power targets are zero. Otherwise pressure_bar=35*speed_ratio² + 70*(1-effective_valve); flow_m3h=100*speed_ratio*effective_valve; power_kw=4+20*speed_ratio³*(0.65+0.35*effective_valve).
5. Pressure/flow are smoothed with 1.0/1.2 sec constants and Gaussian noise σ=0.12 bar/0.35 m3/h.
6. Temperature target=38+0.16*pressure target; add 12 if running flow<10; add 20*overspeed above ratio 1. Temperature smooths over 35 sec, noise σ=0.08 C.
7. Vibration target=1.1+2.2*overspeed above ratio 1; add 2.6 if running flow<10. Smooth 1.5 sec, noise σ=0.025 mm/s.
8. Tank integrates (inflow-flow) over 120 m3; inflow 90 m3/h while commanded on, otherwise 45; clamp 0–100%.
9. Alarm if emergency stop, pressure ≥ trip, temperature ≥85 C or vibration ≥6.5 mm/s.

Outputs update Modbus holding offsets 3–9, analog/discrete blocks, S7 I/Q, and DB1. Offsets 0–2 stay writable controls. Setpoints clamp target 0–5000 RPM, valve 0–100%, trip 100–15000 cbar. Modbus offsets are zero-based: holding offset 0 is reference 40001. DB1 bytes 0–11 are six big-endian telemetry words; bytes 12–17 are three command words.

### 3.2 Edge limiter, session tracking and payload tap

**[MVP - Implemented]** Defaults: MAX_CONNECTIONS_PER_IP=16, RATE_LIMIT_PER_SEC=10, RATE_LIMIT_BURST=20. Per-IP token bucket refills elapsed seconds × rate up to burst; active session cap checked before one token is consumed; end decrements active. Idle entries prune after 10 minutes; map cap 10,000 IPs.

TCP backend dial timeout is 3 sec and session deadline 10 min. UDP uses one backend socket per datagram and 3 sec response timeout. HTTP read-header timeout 5 sec, idle timeout 60 sec, max header bytes 32 KiB. HTTP limiter denial returns 429; TCP denial logs and closes, UDP denial logs and drops.

payloadTap stores at most 256 initial bytes, emits a first-payload record once, then freezes. HTTP wrapper captures request body sample and method/path/status/user-agent/byte counts. Payload may contain credentials or proprietary text; treat as sensitive.

### 3.3 Shipper correlation and queue

Event ID is lowercase hex SHA-256 over source filename + colon + inode + colon + line start byte offset. Cursor stores inode and offset; replacement/truncation resets it. Only complete newline-terminated events are read. Before consuming a line, shipper stops if pending count is 50,000 or bytes would exceed 64 MiB.

correlateConpot: use core src_port to find edge map recorded at tcp_session_open/udp_session_open; accept event time from 5 sec before through 10 min after edge open; attach real_src_ip and edge_session_id. For Modbus/S7 writes, remember actor by origin; UMAS origin is umas. Prune edge mappings older than 10 min.

correlatePhysics: read data.origin; choose latest matching actor at or before physics event and no more than 10 min old. If absent, permit closest future actor within 5 sec, then last-actor fallback. Attach real_src_ip/session/protocol/seen time. Multiple sources on one origin can be ambiguous; this is not identity proof.

FTP PASS arguments are masked in parsed request and malformed-line fallback. HMI password_tried is not masked. Source read loop ticks every 500 ms. HTTP client timeout is 5 sec. HEC and AI retries start at 1 sec, exponential maximum 1 minute. Successful HMI telemetry_poll is marked AI-complete without inference but can still go to HEC. AI output goes to HEC only if risk≥20 or class is not Normal_Plant_Baseline. State saves through temp file, fsync and rename. Crash boundary can yield duplicate delivery; no exactly-once guarantee.

### 3.4 AI parsing, feature window and classify

_decode_logged_bytes accepts bytes, Python repr bytes, ASCII-hex or raw hex. FTP parser extracts command and argument. Modbus parser handles MBAP-framed edge payload and common Conpot PDU/hex for functions 1,2,3,4,5,6,15,16; it maps starting addresses to common reference numbers.

AI window key is real_src_ip, fallback src_ip, fallback unknown; window is 300 sec and maximum 500 events/source. Ordered 16 features:
1. req_rate_per_sec
2. inter_arrival_std
3. read_write_ratio
4. unique_func_codes
5. address_sequentiality_score
6. max_setpoint_deviation
7. hmi_failed_logins
8. honey_token_triggered
9. protocol_switch_count
10. physics_alarm_triggered
11. unique_services
12. event_count
13. ftp_failed_logins
14. ftp_honey_token_logins
15. ftp_file_retrievals
16. ftp_credential_retrievals

Seven classifier classes: Normal_Plant_Baseline, Port_Scan_Recon, Modbus_Enumeration, Unauthorized_Control_Write, HMI_Credential_Attack, ICS_Flood_DoS, FTP_Credential_Harvesting.

Classification:
- Normalize source/protocol/time, decode bytes, identify writes and extract Modbus/process evidence.
- RandomForestClassifier produces probabilities/class. IsolationForest score_samples maps to clip((NORMAL_P50 - raw_score) / max(NORMAL_P50 - NORMAL_P01, 1e-6), 0, 1), using synthetic normal percentiles.
- Rule priority: honey token or accepted FTP token → HMI_Credential_Attack; repeated failures → same; deviation>0.35 or alarm → Unauthorized_Control_Write; rate≥18/sec → ICS_Flood_DoS; at least two services and rate≥1.2/sec → Port_Scan_Recon; ≥3 function codes and sequentiality≥0.5 → Modbus_Enumeration; credential-file retrieval → FTP_Credential_Harvesting.
- Risk = class base + anomaly×24 + model confidence×10 + bounded failed-login increment; add 25 honey token, 20 alarm, 10 deviation>0.35; clip 0..100.
- Evidence comes from concrete HMI/FTP/Modbus/S7/physics fields; up to 12. Skill and ATT&CK tags are heuristic.
- Synthetic held-out accuracy only measures generated train/test split; it is not field detection accuracy or validated attribution.

## 4. API specification

Current APIs are lab/internal interfaces except edge-published HMI and decoy protocols. Core bridge and AI have no application auth; network placement is primary boundary.

### 4.1 Core state bridge, internal port 9001

| Method/path | Authentication | Request | Success | Errors/limits |
| --- | --- | --- | --- | --- |
| GET /state | None; decoy network only | None | 200 process state JSON, Cache-Control no-store | 404 unknown path |
| POST /control | None; decoy network only | JSON object, Content-Length 1..4096; optional integer target_rpm, valve_open_pct, pressure_trip_cbar; optional boolean run_cmd, emergency_stop, valve_bypass | 202 accepted=true and state; setpoints clamp to limits | 400 invalid JSON/type; 404 path; 413 empty/oversized body; no rate limiter |

Unknown fields are ignored by core. Boolean values are rejected for integer controls. HMI bridge client timeout is 3 sec.

~~~json
{
  "target_rpm": 3100,
  "valve_open_pct": 75,
  "run_cmd": true,
  "emergency_stop": false
}
~~~

Example GET state:

~~~json
{
  "device_id": "PBS-04-PLC-01",
  "timestamp": "2026-12-13T12:00:00Z",
  "run_cmd": true,
  "cpu_running": true,
  "emergency_stop": false,
  "valve_bypass": false,
  "target_rpm": 2800,
  "valve_open_pct": 85,
  "pressure_trip_cbar": 8500,
  "actual_rpm": 2740,
  "pressure_bar": 34.8,
  "flow_m3h": 82.5,
  "temp_c": 43.6,
  "vibration_mms": 1.1,
  "power_kw": 22.1,
  "tank_level_pct": 72.1,
  "alarm_active": false
}
~~~

### 4.2 HMI, edge HTTP port 8080

| Method/path | Authentication | Request | Success | Errors/limits |
| --- | --- | --- | --- | --- |
| GET / | None | Browser | 200 HTML dashboard | 404 otherwise |
| POST /login | None | Form username/password; max body 8192 | 200 JSON and JSESSIONID cookie, 30 min | 400 malformed form, 401 mismatch, 500 token failure |
| POST /logout | None required | Optional cookie | 200 authenticated=false; clears cookie | No CSRF token |
| GET /api/state | None | None | Core state JSON | 502 bridge unavailable |
| GET /api/registers | None | None | Device ID, register map 40001..40010 and state | 502 bridge/error/invalid state |
| GET /diagnostics | None | None | Bridge/device/time/alarm/source summary | 502 bridge unavailable |
| POST /api/control | JSESSIONID required | JSON max 4096; known integer/bool fields only; unknown fields rejected | Core result, normally 202 | 400 invalid/empty, 401 no session, 502 bridge error |
| GET /backup/PBS04_Register_Map.csv | None | None | CSV download | No auth |
| Other path/method | None | N/A | N/A | 404 |

Cookie is HttpOnly and SameSite Strict; Secure is not set because current interface is HTTP. Login compares operator and honey-token pairs using constant-time string compare. Either grants identical session permissions. HMI session map is process memory. There is no TLS, CSRF token, rate limiter, or session sharing across replicas. Critical: login audit JSON includes password_tried. Do not send reused/real credentials; remove field before any customer pilot.

Example HMI control request after login:

~~~json
{
  "target_rpm": 3100,
  "valve_open_pct": 75
}
~~~

Example HMI register response:

~~~json
{
  "device_id": "PBS-04-PLC-01",
  "registers": {"40001": 2800, "40002": 85, "40003": 8500, "40004": 2740},
  "state": {"alarm_active": false, "actual_rpm": 2740, "pressure_bar": 34.8}
}
~~~

Example diagnostics response:

~~~json
{
  "device_id": "PBS-04-PLC-01",
  "bridge": "connected",
  "timestamp": "2026-12-13T12:00:00Z",
  "alarm_active": false,
  "real_src_ip": "192.0.2.10"
}
~~~

Register map:
- 40001 target_rpm, read/write, rpm.
- 40002 valve_open_pct, read/write, percent.
- 40003 pressure_trip_cbar, read/write, centibar.
- 40004 actual_rpm, read-only.
- 40005 pressure_bar; 40006 flow_m3h; 40007 temp_c; 40008 vibration_mms; 40009 power_kw; 40010 tank_level_pct, read-only.

### 4.3 AI service, port 9200

| Method/path | Auth | Request | Response | Errors/limits |
| --- | --- | --- | --- | --- |
| GET /health | None | None | status, model_version, classes | No app rate limit |
| POST /ingest | None; SOC network only | JSON object event | analysis object | FastAPI validation; no app rate limit |

Source key is real_src_ip, fallback src_ip, fallback unknown. Response includes risk/anomaly scores, predicted and model class, evidence, feature vector, session/event IDs, model/training provenance.

~~~json
{
  "analysis": {
    "timestamp": "2026-12-13T12:00:01Z",
    "real_src_ip": "192.0.2.10",
    "risk_score": 76,
    "anomaly_score": 0.8,
    "predicted_attack_type": "Unauthorized_Control_Write",
    "model_predicted_attack_type": "Modbus_Enumeration",
    "rule_override_applied": true,
    "rule_override_reason": "control deviation or process alarm observed",
    "kill_chain_stage": "Impair Process Control",
    "mitre_ics_ttps": ["T0836"],
    "reasoning": "Modbus Write Single Register holding register 40001=3100",
    "feature_vector": {"event_count": 8},
    "edge_session_id": "edge-session-id",
    "model_version": "amm-ai-synthetic-v1",
    "training_source": "deterministic synthetic feature windows"
  }
}
~~~

Illustrative subset only; full response includes remaining features, evidence and confidence values.

### 4.4 Splunk HEC

**[MVP - Implemented]** POST HTTPS /services/collector/event on internal port 8088. Header Authorization: Splunk plus configured HEC token. Envelope includes time, host, source, sourcetype, index=ammpot and event. Token required; certificate verification currently disabled. No product rate limit. Non-2xx/transport failures retry through shipper.

~~~json
{
  "time": 1797163200,
  "host": "PBS04-PLC-01",
  "source": "conpot_events.jsonl",
  "sourcetype": "ammpot:ics",
  "index": "ammpot",
  "event": {
    "event_id": "sha256-of-source-inode-offset",
    "event_type": "WRITE_VAR",
    "real_src_ip": "192.0.2.10"
  }
}
~~~

### 4.5 V1 Control Plane API direction

**[V1 - Planned]** Versioned /v1 endpoints for tenant/site/node/profile/token/incident/audit, enrollment, signed config fetch, health and config acknowledgement, connector status, export/delete requests. Require IdP user token or mutual sensor identity. Resolve tenant from server-verified claims, never client-supplied tenant_id. Mutations have request ID/idempotency key and expected revision. Typed errors, pagination and exact paths need API design review.

## 5. Events, queues and background jobs

| Source | Sourcetype | Event content |
| --- | --- | --- |
| edge_events.jsonl | ammpot:edge | timestamp, event_type, edge session, real source, backend/local port, listen port, bytes/duration, payload sample, HTTP details/reason |
| conpot_events.jsonl | ammpot:ics | schema_version=1, sensorid, session, protocol, session/event time, source/destination, type, data, optional request/response/error |
| hmi_events.jsonl | ammpot:hmi | time, type, edge session, source, method/path/status, username, password_tried, honey/auth flags, controls/state/error |
| physics_events.jsonl | ammpot:physics | time, sensorid PBS04-PLC-01, event type, data, process state snapshot |
| AI result | ammpot:ai | scores/classes/evidence/features/ATT&CK refs/source/session/model/training version |

Current schemas are sparse and differ by producer. V1 common envelope should have schema_version, event_id, event_time, observed_time, tenant_id, site_id, sensor_id, profile revision, software version, source component, event type, protocol, source/session provenance, payload and sensitivity class. Never include passwords, token values or secrets.

Shipper polls every 500 ms; source order is edge, Conpot, HMI, physics. Cursor is filename→inode/offset. Incomplete lines wait. Event ID hashes source filename/inode/line offset. Pending state tracks HEC, AI and analysis delivery. Backoff is 1 sec to 1 min; HTTP client timeout 5 sec; queue is capped at 50,000 events/64 MiB. Successful HMI telemetry_poll is skipped by AI but remains eligible for HEC. Queue is not encrypted or replicated. Full queue pauses file reading and logs; no health event is defined. Delivery can duplicate; V1 per-sink idempotency must include tenant and sensor.

## 6. UI behavior and states

### HMI

**[MVP - Implemented]** One English WinCC WebUX-style decoy page polls /api/state immediately and every 2 sec. It shows actual RPM, pressure, flow, temperature, vibration, tank, alarm, target and valve. Includes login, apply setpoints, start/stop, connection-unavailable feedback and timestamp. Reads are public; controls require login. Browser has local authenticated flag but server checks cookie. HMI restart drops sessions. No localization/accessibility audit.

**[V1 - Planned]** Explicit stale telemetry, role-specific controls, pending/rejected/expired session, sensor offline and profile revision states; English/Arabic RTL and accessibility.

### Splunk dashboard

**[MVP - Implemented]** XML dashboard has eight panels:
1. Active threat actors and risk scores.
2. Attacker kill-chain and ATT&CK for ICS timeline.
3. Live edge scans and raw probe payloads.
4. ICS protocol actions and decoy FTP activity.
5. Fake HMI logins and setpoint tampering.
6. Simulated plant physical impact timechart for RPM, pressure, temperature.
7. FTP credential and honey-file retrieval.
8. Attacker session correlation by source IP.

Time-range token drives searches. Panel 6 extracts physics process_state fields. Techniques are references, not attribution. Exact Splunk image/field behavior needs verification after pinning.

## 7. Security controls and mitigations

| Threat | Current control | Gap / V1 action |
| --- | --- | --- |
| Exposed service pivots into real OT | Internal decoy network; only edge publishes host ports | Verify host/customer routes; independent network review |
| Decoy pivots to SOC/Internet | Core/HMI decoy-only; verify_stack probes reachability | Keep egress tests for all profiles/releases |
| Credential theft | FTP file is decoy; FTP PASS redaction | HMI password_tried leak; remove; rotate token |
| HMI control abuse | Session required; HttpOnly/SameSite cookie | Honey token equivalent to operator; no TLS/Secure/CSRF/rate limit |
| Event tampering/loss | Shipper read-only mount, persistent cursor/outbox | Host admin can alter files; add health and evidence integrity if needed |
| HEC MITM | HTTPS transport | Certificate verification disabled; configure CA and verify |
| Denial of service | Token bucket, concurrency cap, resource limits | Per-process/IP limits; distributed sources bypass; benchmark |
| Tenant leakage | No tenancy in MVP | V1 tenant claims, DB constraints, isolation tests |
| Malicious profile/update | Local repo/env config | Sign artifacts, schema validation, staged activation/rollback |
| Sensitive payload capture | Sample capped at 256 bytes | May include secrets; configurable capture/redaction/retention policy |

## 8. Performance, caching and capacity

Current Compose resource limits:

| Service | Memory | CPU | PIDs |
| --- | --- | --- | --- |
| amm-edge | 128 MiB | 0.5 | 128 |
| amm-hmi | 128 MiB | 0.5 | 128 |
| amm-pot-core | 512 MiB | 1.0 | 256 |
| amm-shipper | 256 MiB | 0.5 | 64 |
| amm-ai | 768 MiB | 1.0 | 96 |
| Splunk | 5 GiB | 2.5 | 2048 |

These Compose limits are lab settings, not performance evidence. Current intervals: HMI polls 2 sec, shipper polls 500 ms, process cycle configured 100 ms; HMI/core bridge timeout 3 sec. No benchmark exists.

**[V1 - Planned]** Validate NFR-001/NFR-003 on named CPU, RAM, disk and network with active sessions, EPS, payload sizes and search load. Record p50/p95/p99, drops/queue age, AI latency, CPU/RAM/disk/day and recovery. Cache only measured read-mostly profiles/metadata; never cache authorization past policy TTL.

## 9. Logging, metrics and alerts

### MVP logs and health

- Edge: /var/log/ammpot/edge_events.jsonl.
- Core: /var/log/ammpot/conpot_events.jsonl and physics_events.jsonl; conpot.log configured 10 MiB and three backups.
- HMI: /var/log/ammpot/hmi_events.jsonl.
- Shipper: /var/lib/amm-shipper/state.json.
- Splunk: ammpot index and five sourcetypes.
- AI writes stdout/stderr; no metrics exporter or alert endpoint.
- Compose healthchecks exist for AI /health and Splunk HEC health. Edge/core/HMI/shipper have no Compose healthcheck.

### V1 observability

Add metrics for connection rate/denials, active sessions, backend errors, process cycle lag, alarm count, write failures, unmapped joins, queue count/bytes/oldest age, sink retries, AI latency/model version, disk use, heartbeat, profile/config revision and update result. Avoid secrets/raw payloads as metric labels.

Alerts: sensor offline, queue threshold, low disk, parse errors, HEC/AI failure, invalid signature, stale profile/image, clock skew, unexpected egress, model failures and tenant policy denial spike. Thresholds are **[V1 - Planned]** and require pilot tuning. No Prometheus/Grafana service exists in the inspected Compose.

## 10. Testing plan

This documents existing coverage and gaps; it does not claim tests were run during documentation.

- Unit: amm-shipper/main_test.go checks write detection, skewed join, causal actor mapping, poll suppression, FTP masking. amm-ai/test_app.py checks bytes/Modbus, FTP features, honey-token behavior, synthetic prototype separation.
- Core/integration: tests/red_team_sim.py tests Modbus, S7, UMAS STOP/START, FTP, SNMP, HMI and simulated process consequences.
- Stack: tests/verify_stack.sh checks Compose config, six services, network membership and reachability, AI unit tests, red-team simulator, five sourcetypes, source joins and dashboard query assumptions.
- V1: API schema/tenant auth, profile signing, event compatibility, secret scans, TLS verification, idempotency, migration/audit.
- Failure: AI/SIEM outage, queue/disk full, restart, power loss, file rotation/truncation, bad signature, Control Plane/IdP outage, restore and rollback.
- Security: fuzz APIs/parsers, flood, proxy trust, CSRF/session fixation, secret leak, SBOM/vulnerability, egress and tenant isolation.
- Load: NFR-001/003 on production-like size/rate/session/search/retention.
- Acceptance runs against exact image digests/config and attaches evidence to release. Synthetic held-out score is not acceptance for field detection.

## 11. Deployment, rollback and feature flags

### MVP

Manual Compose build/up/ps/verify/stop/down per README. Edge defaults to loopback; local .env secrets. Restart policy is no. Named volumes persist through down; down -v deletes them. No orchestrator, update channel, rollback command or feature-flag service.

### V1

- Signed immutable sensor image/profile and version in fleet inventory.
- Preflight checks routes, ports, disk, time, certificates, profile bounds and approved scope.
- Stage canary; verify health/profile/event delivery; expand rollout; retain last known-good image/config.
- Failed signature or health gate triggers rollback without opening network access or requiring Control Plane for decoy traffic.
- Feature policy is signed, tenant/site/node-scoped; each flag has default, owner, expiry, audit and rollback behavior.
- Migrations are compatible across rollout window; backup before destructive change and rehearse rollback.
- Define customer notice, support and rollback for security hotfixes.

## 12. Implementation tasks and Definition of Done

| Work package | Scope | Dependencies | Traceability |
| --- | --- | --- | --- |
| WP-0 Security blockers | Remove HMI password field; secret policy; HEC TLS verification; session/CSRF/rate-limit design | Security/data review | FR-006/010; CMP-003/004/009 |
| WP-1 Reproducibility | Pin images/toolchains; SBOM/provenance; license review; operational docs | WP-0 and legal review | NFR-010; CMP-001..006 |
| WP-2 Profiles/events | Profile schema; event envelope; correlation method/confidence | Source schema review | FR-003/008..010; CMP-002/004/007/010 |
| WP-3 Sensor lifecycle | Enrollment, signing, update/rollback, health/queue metrics | WP-2 and release design | FR-018/019; CMP-012/013 |
| WP-4 Control Plane | Tenancy, SSO/RBAC, site/node/profile registry, audit, migrations | Customer deployment/IdP choice | FR-016/017; CMP-010/011 |
| WP-5 Governance | Retention, export/delete, KMS, backup/restore, training opt-in | WP-4 and legal/privacy | FR-020; CMP-011/013; TBL-007..014 |
| WP-6 Analytics validation | Approved representative data, model registry, alert quality and feedback | Data agreement and WP-2 | FR-012/013/021; CMP-005/008/009 |
| WP-7 Integrations/pilot | Splunk + selected SIEM/case tool; funded multi-node pilot and runbooks | WP-0..6 and beachhead customer | FR-014/015/019/021; CMP-009/013 |

Definition of Done:
1. Requirement/component IDs and implementation labels match code.
2. Threat model and privacy impact reviewed.
3. API/event/profile schemas versioned and compatibility documented.
4. Automated tests cover success, malformed input, authorization, outage and rollback.
5. No secret appears in logs, queues, samples, SIEM or support artifacts; leak scan passes.
6. Network proof shows no real-OT route and explicit egress allowlist.
7. Immutable image digest, SBOM, signature and provenance attached.
8. Performance/capacity measured or left explicitly unverified.
9. Backup, recovery and rollback rehearsed for affected state.
10. Customer docs, runbook, retention and support ownership reviewed.
11. License notices preserved and legal review recorded for distributed artifacts.
12. Release evidence and known limits available to approvers/design partners.
