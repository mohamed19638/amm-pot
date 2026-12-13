#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -n "${AMM_DOCKER_COMPOSE:-}" ]]; then
  COMPOSE=("$AMM_DOCKER_COMPOSE")
elif docker compose version >/dev/null 2>&1; then
  COMPOSE=(docker compose)
elif command -v docker-compose >/dev/null 2>&1 && docker-compose version >/dev/null 2>&1; then
  COMPOSE=(docker-compose)
else
  echo "Docker Compose is unavailable; set AMM_DOCKER_COMPOSE to its executable." >&2
  exit 1
fi

"${COMPOSE[@]}" config --quiet
for service in amm-edge amm-pot-core amm-hmi amm-shipper amm-ai splunk; do
  status="$("${COMPOSE[@]}" ps --status running --services "$service")"
  [[ "$status" == "$service" ]] || { echo "FAIL service not running: $service" >&2; exit 1; }
done
echo "PASS all six AMM-Pot services are running"

for service in amm-edge amm-pot-core amm-hmi amm-shipper amm-ai splunk; do
  variable="CONTAINER_ID_${service//-/_}"
  variable="${variable^^}"
  printf -v "$variable" '%s' "$("${COMPOSE[@]}" ps -q "$service")"
  [[ -n "${!variable}" ]] || { echo "FAIL missing container id for $service" >&2; exit 1; }
  export "$variable"
done

python3 - <<'PY'
import json, subprocess
checks = {
    "amm_edge": ({"amm-pot-exposed", "amm-pot-decoy"}, "AMM_EDGE"),
    "amm_pot_core": ({"amm-pot-decoy"}, "AMM_POT_CORE"),
    "amm_hmi": ({"amm-pot-decoy"}, "AMM_HMI"),
    "amm_shipper": ({"amm-pot-soc"}, "AMM_SHIPPER"),
    "amm_ai": ({"amm-pot-soc"}, "AMM_AI"),
    "splunk": ({"amm-pot-soc"}, "SPLUNK"),
}
import os
for service, (expected, key) in checks.items():
    container_id = os.environ["CONTAINER_ID_" + key]
    data = json.loads(subprocess.check_output(["docker", "inspect", container_id], text=True))[0]
    actual = set(data["NetworkSettings"]["Networks"])
    if actual != expected:
        raise SystemExit(f"FAIL network isolation for {service}: expected {expected}, got {actual}")
print("PASS edge is exposed/decoy-only; core/HMI are decoy-only; shipper/AI/Splunk are SOC-only")
PY

"${COMPOSE[@]}" exec -T amm-pot-core python - <<'PY'
import socket
for host, port in (("splunk", 8088), ("amm-ai", 9200)):
    try:
        socket.create_connection((host, port), timeout=1)
    except OSError:
        continue
    raise SystemExit(f"core unexpectedly reached {host}:{port}")
try:
    socket.create_connection(("1.1.1.1", 443), timeout=1)
except OSError:
    pass
else:
    raise SystemExit("core unexpectedly reached external internet")
print("PASS core cannot reach SOC services or the internet")
PY

for service in amm-hmi amm-edge; do
  for destination in "amm-ai 9200" "splunk 8088"; do
    read -r host port <<<"$destination"
    if "${COMPOSE[@]}" exec -T "$service" nc -z -w 1 "$host" "$port" >/dev/null 2>&1; then
      echo "FAIL $service unexpectedly reached $host:$port" >&2
      exit 1
    fi
  done
done
echo "PASS edge and HMI cannot reach amm-ai:9200 or Splunk HEC :8088"

"${COMPOSE[@]}" exec -T amm-ai python -m unittest -v test_app

python3 tests/red_team_sim.py

"${COMPOSE[@]}" exec -T splunk python3 - <<'PY'
import base64, json, os, ssl, time, urllib.error, urllib.parse, urllib.request
auth = base64.b64encode(('admin:' + os.environ['SPLUNK_PASSWORD']).encode()).decode()
context = ssl._create_unverified_context()
base = 'https://127.0.0.1:8089'
headers = {'Authorization': 'Basic ' + auth}
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
def request(path, data=None):
    req = urllib.request.Request(base + path, data=data, headers=headers, method='POST' if data else 'GET')
    with opener.open(req, timeout=30) as response:
        return response.read()
def json_rows(raw):
    rows = []
    for line in raw.decode(errors='replace').splitlines():
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            rows.append(value)
    return rows
query = 'search index=ammpot | stats count by sourcetype'
body = urllib.parse.urlencode({'search': query, 'exec_mode': 'oneshot', 'output_mode': 'json', 'earliest_time': '-24h'}).encode()
deadline = time.time() + 300
present = set()
while time.time() < deadline:
    try:
        result = json_rows(request('/services/search/jobs/export', body))
        present = {row.get('result', {}).get('sourcetype') for row in result if row.get('result')}
        if {'ammpot:edge', 'ammpot:ics', 'ammpot:hmi', 'ammpot:physics', 'ammpot:ai'} <= present:
            break
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        pass
    time.sleep(5)
required = {'ammpot:edge', 'ammpot:ics', 'ammpot:hmi', 'ammpot:physics', 'ammpot:ai'}
if not required <= present:
    raise SystemExit(f'FAIL expected Splunk sourcetypes {sorted(required)}, observed {sorted(present)}')
print('PASS Splunk contains all five sourcetypes:', ', '.join(sorted(present)))

attack_query = 'search index=ammpot sourcetype="ammpot:ai" | sort - _time | head 500'
body = urllib.parse.urlencode({'search': attack_query, 'exec_mode': 'oneshot', 'output_mode': 'json', 'earliest_time': '-15m'}).encode()
rows = json_rows(request('/services/search/jobs/export', body))
analyses = []
for row in rows:
    try:
        analyses.append(json.loads(row.get('result', {}).get('_raw', '{}')))
    except json.JSONDecodeError:
        pass
if not any(item.get('mitre_ics_ttps') and item.get('reasoning') for item in analyses):
    raise SystemExit('FAIL Splunk has no AI output with MITRE mapping/reasoning')
print('PASS Splunk AI event includes MITRE classification and reasoning')
reasonings = [str(item.get('reasoning', '')) for item in analyses]
if not any('Modbus Write Multiple Registers' in reason and '40001' in reason for reason in reasonings):
    raise SystemExit('FAIL AI reasoning does not identify a Modbus write command and register')
print('PASS AI reasoning identifies the Modbus write command and register')
if not any('S7 WRITE_VAR DB1 byte offset 12' in reason for reason in reasonings):
    raise SystemExit('FAIL AI reasoning does not identify the S7 DB1 write offset')
print('PASS AI reasoning identifies the S7 DB1 write offset')
if not any('username svc_scada_maint accepted; honey-token matched' in reason for reason in reasonings):
    # Username is deployment-configurable; validate the honey-token match itself.
    if not any('honey-token matched' in reason for reason in reasonings):
        raise SystemExit('FAIL AI reasoning does not identify the HMI honey-token match')
print('PASS AI reasoning identifies the HMI honey-token match')
if not any('simulated process response:' in reason and 'pressure_bar=' in reason and 'flow_m3h=' in reason for reason in reasonings):
    raise SystemExit('FAIL AI reasoning does not include simulated pressure and flow impact')
print('PASS AI reasoning includes the simulated process pressure and flow response')

for query, label in (
    ('search index=ammpot sourcetype="ammpot:hmi" | spath | search event_type="login_attempt" auth_success=false | head 1', 'rejected HMI login'),
    ('search index=ammpot sourcetype="ammpot:hmi" | spath | search event_type="login_attempt" auth_success=true honey_token_hit=true | head 1', 'honey-token HMI login'),
):
    body = urllib.parse.urlencode({'search': query, 'exec_mode': 'oneshot', 'output_mode': 'json', 'earliest_time': '-15m'}).encode()
    rows = json_rows(request('/services/search/jobs/export', body))
    if not any(row.get('result') for row in rows):
        raise SystemExit(f'FAIL Splunk has no {label} audit event')
    print(f'PASS Splunk contains {label} audit event')

correlation_query = (
    'search index=ammpot (sourcetype="ammpot:edge" OR sourcetype="ammpot:ics" '
    'OR sourcetype="ammpot:hmi" OR sourcetype="ammpot:ai") | spath '
    '| stats values(real_src_ip) as real_src_ip by sourcetype'
)
body = urllib.parse.urlencode({'search': correlation_query, 'exec_mode': 'oneshot', 'output_mode': 'json', 'earliest_time': '-15m'}).encode()
rows = json_rows(request('/services/search/jobs/export', body))
ips_by_type = {}
for row in rows:
    result = row.get('result', {})
    ips = result.get('real_src_ip', [])
    if isinstance(ips, str):
        ips = [ips]
    ips_by_type[result.get('sourcetype')] = {ip for ip in ips if ip and ip != 'unknown'}
required_ip_types = {'ammpot:edge', 'ammpot:ics', 'ammpot:hmi', 'ammpot:ai'}
if not required_ip_types <= ips_by_type.keys():
    raise SystemExit(f'FAIL missing source IP fields for {sorted(required_ip_types - ips_by_type.keys())}')
shared_ips = set.intersection(*(ips_by_type[sourcetype] for sourcetype in required_ip_types))
if not shared_ips:
    raise SystemExit(f'FAIL no client IP shared across edge/ICS/HMI/AI: {ips_by_type}')
print('PASS a client IP is correlated across edge, ICS, HMI, and AI:', ', '.join(sorted(shared_ips)))

def query_rows(query, earliest='-15m'):
    payload = urllib.parse.urlencode({'search': query, 'exec_mode': 'oneshot', 'output_mode': 'json', 'earliest_time': earliest}).encode()
    return json_rows(request('/services/search/jobs/export', payload))

for origin, label in (
    ('modbus', 'Modbus register/coil writes'),
    ('s7comm', 'S7 WRITE_VAR'),
    ('hmi', 'HMI control changes'),
    ('umas', 'UMAS PLC stop/start'),
):
    physics_query = (
        'search index=ammpot sourcetype="ammpot:physics" | spath '
        '| spath path=data.origin output=actor_origin '
        f'| search actor_origin="{origin}" | where isnotnull(real_src_ip) '
        'AND isnotnull(actor_seen_at) | head 1'
    )
    if not any(row.get('result', {}).get('real_src_ip') for row in query_rows(physics_query)):
        raise SystemExit(f'FAIL physics event did not retain actor attribution for {label}')
    print(f'PASS physics event retains real_src_ip and actor timestamp for {label}')

port_join_query = (
    'search index=ammpot (sourcetype="ammpot:edge" OR sourcetype="ammpot:ics") '
    '| spath | stats values(sourcetype) as types values(real_src_ip) as ips '
    'values(backend_local_port) as backend_ports values(src_port) as conpot_ports by edge_session_id'
)
body = urllib.parse.urlencode({'search': port_join_query, 'exec_mode': 'oneshot', 'output_mode': 'json', 'earliest_time': '-15m'}).encode()
rows = json_rows(request('/services/search/jobs/export', body))
joined = 0
for row in rows:
    result = row.get('result', {})
    types = result.get('types', [])
    types = {types} if isinstance(types, str) else set(types)
    if not {'ammpot:edge', 'ammpot:ics'} <= types:
        continue
    backend_ports = result.get('backend_ports', [])
    backend_ports = [backend_ports] if isinstance(backend_ports, str) else (backend_ports or [])
    conpot_ports = result.get('conpot_ports', [])
    conpot_ports = [conpot_ports] if isinstance(conpot_ports, str) else (conpot_ports or [])
    ips = result.get('ips', [])
    ips = {ips} if isinstance(ips, str) else set(ips or [])
    if set(map(str, backend_ports)) & set(map(str, conpot_ports)) and ips & shared_ips:
        joined += 1
if joined == 0:
    raise SystemExit('FAIL no edge backend_local_port matched a Conpot src_port with the same client IP/session')
print(f'PASS deterministic edge backend-port to Conpot src_port joins: {joined} session(s)')

persistent_query = (
    'search index=ammpot sourcetype="ammpot:ics" protocol="modbus" | spath '
    '| spath path=data.function_code output=fc '
    '| stats count as requests dc(fc) as functions values(real_src_ip) as ips '
    'values(edge_session_id) as sessions by src_port | where requests>=8 AND functions>=4'
)
persistent_rows = [row.get('result', {}) for row in query_rows(persistent_query)]
persistent_rows = [row for row in persistent_rows if row.get('ips') and row.get('sessions')]
if not persistent_rows:
    raise SystemExit('FAIL Splunk did not correlate at least eight Modbus requests and four function codes on one edge session')
print('PASS Splunk correlated persistent-socket Modbus requests with real_src_ip and edge_session_id')

control_ai_query = (
    'search index=ammpot sourcetype="ammpot:ai" | spath '
    '| search predicted_attack_type="Modbus_Enumeration" OR predicted_attack_type="Unauthorized_Control_Write" '
    '| where isnotnull(real_src_ip) | head 1'
)
if not any(row.get('result', {}).get('real_src_ip') for row in query_rows(control_ai_query)):
    raise SystemExit('FAIL AI did not classify the persistent Modbus enumeration/control sequence with real_src_ip')
print('PASS AI classified persistent Modbus activity and retained real_src_ip')

scan_edge_query = (
    'search index=ammpot sourcetype="ammpot:edge" | spath '
    '| search event_type="tcp_session_open" listen_port IN (102,502,2121,8080) | head 1'
)
if not any(row.get('result') for row in query_rows(scan_edge_query)):
    raise SystemExit('FAIL edge did not record an nmap probe session')
scan_ai_query = (
    'search index=ammpot sourcetype="ammpot:ai" | spath '
    '| search predicted_attack_type="Port_Scan_Recon" | where isnotnull(real_src_ip) | head 1'
)
if not any(row.get('result', {}).get('real_src_ip') for row in query_rows(scan_ai_query)):
    raise SystemExit('FAIL AI did not record the nmap reconnaissance scan')
print('PASS Splunk contains the edge nmap probes and AI reconnaissance classification')

ftp_query = (
    'search index=ammpot sourcetype="ammpot:ics" protocol="ftp" | spath '
    '| where match(request, "(?i)RETR.*scada_service_creds.env") '
    '| where isnotnull(real_src_ip) AND isnotnull(edge_session_id) | head 1'
)
if not any(row.get('result') for row in query_rows(ftp_query)):
    raise SystemExit('FAIL Splunk did not correlate the FTP honey-file retrieval')
ftp_ai_query = (
    'search index=ammpot sourcetype="ammpot:ai" | spath '
    '| where match(reasoning, "(?i)FTP honey-file retrieved: scada_service_creds.env") '
    '| eval ttps=mvjoin(\'mitre_ics_ttps{}\', " ") '
    '| where like(ttps, "%T0802%") AND like(ttps, "%T0882%") | head 1'
)
if not any(row.get('result') for row in query_rows(ftp_ai_query)):
    raise SystemExit('FAIL AI did not map FTP credential-file retrieval to ICS collection techniques')
chain_ai_query = (
    'search index=ammpot sourcetype="ammpot:ai" | spath '
    '| spath path=feature_vector.honey_token_triggered output=honey_token_triggered '
    '| search predicted_attack_type="HMI_Credential_Attack" honey_token_triggered=1 '
    '| stats max(risk_score) as max_risk values(real_src_ip) as ips'
)
chain_results = [row.get('result', {}) for row in query_rows(chain_ai_query)]
if not any(float(result.get('max_risk', 0) or 0) >= 60 and result.get('ips') for result in chain_results):
    raise SystemExit('FAIL AI did not elevate risk after the retrieved HMI honey token was used')
print('PASS Splunk correlates FTP credential-file theft with the HMI honey-token risk escalation')

panel_path = '/opt/splunk/etc/apps/amm_pot/local/data/ui/views/ammpot_soc.xml'
import xml.etree.ElementTree as ET
root = ET.parse(panel_path).getroot()
panel = next(item for item in root.findall('.//panel') if item.findtext('title') == 'Simulated plant physical impact')
panel_query = panel.findtext('./chart/search/query')
if not panel_query or any(path not in panel_query for path in (
    'process_state.actual_rpm', 'process_state.pressure_bar', 'process_state.temp_c'
)):
    raise SystemExit('FAIL Panel 6 query does not extract its process_state fields')
panel_rows = query_rows(panel_query)
numeric_fields = ('actual_rpm', 'pressure_bar', 'temp_c')
numeric = {key: False for key in numeric_fields}
for row in panel_rows:
    values = row.get('result', {})
    for key in numeric_fields:
        try:
            numeric[key] = numeric[key] or float(values.get(key, '')) >= 0
        except (TypeError, ValueError):
            pass
if not all(numeric.values()):
    raise SystemExit(f'FAIL Panel 6 returned null/non-numeric process fields: {numeric}')
print('PASS actual Panel 6 SPL returned numeric RPM, pressure, and temperature values')

poll_rows = query_rows('search index=ammpot sourcetype="ammpot:hmi" event_type="telemetry_poll" | spath | fields event_id', '-10m')
def field_values(value):
    if isinstance(value, list):
        return {str(item) for item in value if item is not None}
    if value is None:
        return set()
    return {str(value)}

poll_ids = set()
for row in poll_rows:
    poll_ids.update(field_values(row.get('result', {}).get('event_id')))
ai_ids = set()
for row in query_rows('search index=ammpot sourcetype="ammpot:ai" | spath | fields event_id', '-10m'):
    ai_ids.update(field_values(row.get('result', {}).get('event_id')))
leaked_polls = {event_id + ':ai' for event_id in poll_ids} & ai_ids
if leaked_polls:
    raise SystemExit(f'FAIL routine HMI telemetry polls created {len(leaked_polls)} AI events')
if not poll_ids:
    raise SystemExit('FAIL no HMI telemetry polls were recorded to validate noise suppression')
print(f'PASS {len(poll_ids)} routine HMI telemetry polls created no Splunk AI events')

limit_query = (
    'search index=ammpot sourcetype="ammpot:edge" | spath '
    '| search event_type="rate_limited" reason="per_ip_concurrency_cap" | head 1'
)
body = urllib.parse.urlencode({'search': limit_query, 'exec_mode': 'oneshot', 'output_mode': 'json', 'earliest_time': '-24h'}).encode()
deadline = time.time() + 60
limited = False
while time.time() < deadline:
    try:
        rows = json_rows(request('/services/search/jobs/export', body))
        if any(row.get('result') for row in rows):
            limited = True
            break
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        pass
    time.sleep(3)
if not limited:
    raise SystemExit('FAIL Splunk has no edge per-client concurrency-limit event')
print('PASS Splunk ingested the edge concurrency-limit event')
PY

echo "PASS AMM-Pot end-to-end verification completed"
