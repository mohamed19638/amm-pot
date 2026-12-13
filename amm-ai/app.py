from __future__ import annotations

import ast
import json
import logging
import os
import re
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from fastapi import FastAPI, HTTPException

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
LOG = logging.getLogger("amm-ai")
MODEL_DIR = Path(os.getenv("AMM_AI_MODEL_DIR", "/opt/models"))
metadata = json.loads((MODEL_DIR / "model_metadata.json").read_text())
classifier = joblib.load(MODEL_DIR / "attack_classifier.joblib")
anomaly_model = joblib.load(MODEL_DIR / "normal_isolation_forest.joblib")
FEATURES = metadata["features"]
CLASSES = metadata["classes"]
NORMAL_P01 = float(metadata["normal_score_p01"])
NORMAL_P99 = float(metadata["normal_score_p99"])
NORMAL_P50 = float(metadata.get("normal_score_median", NORMAL_P99))

app = FastAPI(title="AMM-Pot Behavioral Threat Engine", version="1.0.0")
actors: dict[str, deque[dict[str, Any]]] = defaultdict(lambda: deque(maxlen=500))
actor_last_seen: dict[str, float] = {}
lock = threading.Lock()
WINDOW_SECONDS = int(os.getenv("AMM_AI_WINDOW_SECONDS", "300"))

PORT_PROTOCOL = {502: "modbus", 102: "s7comm", 8080: "hmi", 2121: "ftp"}
RISK_BASE = {
    "Normal_Plant_Baseline": 4,
    "Port_Scan_Recon": 28,
    "Modbus_Enumeration": 34,
    "Unauthorized_Control_Write": 55,
    "HMI_Credential_Attack": 46,
    "ICS_Flood_DoS": 65,
    "FTP_Credential_Harvesting": 42,
}
TACTIC = {
    "Normal_Plant_Baseline": "Monitoring",
    "Port_Scan_Recon": "Reconnaissance",
    "Modbus_Enumeration": "Collection",
    "Unauthorized_Control_Write": "Impair Process Control",
    "HMI_Credential_Attack": "Credential Access",
    "ICS_Flood_DoS": "Impact",
    "FTP_Credential_Harvesting": "Collection",
}
TTP = {
    "Normal_Plant_Baseline": [],
    "Port_Scan_Recon": ["T0846"],
    "Modbus_Enumeration": ["T0802"],
    "Unauthorized_Control_Write": ["T0836", "T1692.001"],
    "HMI_Credential_Attack": ["T1694.001"],
    "ICS_Flood_DoS": ["T0814"],
    "FTP_Credential_Harvesting": ["T0802", "T0882"],
}

FTP_HONEY_FILES = {
    "scada_service_creds.env",
    "pbs04_register_map.csv",
    "plc_backup_notes.txt",
}


def _decode_logged_bytes(value: Any) -> bytes | None:
    """Decode JSON's repr(bytes), Conpot's bytes-as-ASCII-hex, or raw hex."""
    candidate: bytes | None = None
    if isinstance(value, bytes):
        candidate = value
    elif isinstance(value, str):
        stripped = value.strip()
        try:
            parsed = ast.literal_eval(stripped) if stripped.startswith(("b'", 'b"')) else None
            if isinstance(parsed, bytes):
                candidate = parsed
        except (ValueError, SyntaxError):
            pass
        if candidate is None:
            candidate = stripped.encode("latin-1", errors="ignore")
    if candidate is None:
        return None
    if candidate and len(candidate) % 2 == 0 and re.fullmatch(rb"[0-9a-fA-F]+", candidate):
        try:
            return bytes.fromhex(candidate.decode("ascii"))
        except (UnicodeDecodeError, ValueError):
            return candidate
    return candidate


def ftp_command(event: dict[str, Any]) -> tuple[str, str]:
    request = _decode_logged_bytes(event.get("request"))
    if request is None:
        return "", ""
    line = request.decode("utf-8", errors="replace").strip("\r\n\x00 ")
    command, _, argument = line.partition(" ")
    return command.upper(), argument.strip()


def _normal_anomaly_score(raw_score: float) -> float:
    """Map IsolationForest's higher-is-more-normal score to a 0..1 anomaly."""
    span = max(NORMAL_P50 - NORMAL_P01, 1e-6)
    return float(np.clip((NORMAL_P50 - raw_score) / span, 0.0, 1.0))


def parse_timestamp(event: dict[str, Any]) -> datetime:
    for key in ("timestamp", "event_time", "session_time"):
        raw = event.get(key)
        if isinstance(raw, str):
            try:
                parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
                return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
            except ValueError:
                pass
    return datetime.now(timezone.utc)


def as_number(value: Any) -> float | None:
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, (int, float)):
        return float(value)
    return None


def text_from_event(event: dict[str, Any]) -> str:
    parts = []
    for key in ("request", "response", "raw", "http_path", "path", "method", "event_type", "protocol"):
        value = event.get(key)
        if value is not None:
            parts.append(str(value))
    data = event.get("data")
    if data is not None:
        parts.append(json.dumps(data, sort_keys=True, default=str))
    return " ".join(parts).lower()


def source_protocol(event: dict[str, Any]) -> str:
    protocol = str(event.get("protocol", "")).lower()
    if protocol:
        return protocol
    port = as_number(event.get("listen_port")) or as_number(event.get("dst_port"))
    return PORT_PROTOCOL.get(int(port or 0), "unknown")


def function_codes(event: dict[str, Any]) -> set[int]:
    found: set[int] = set()
    def walk(value: Any, key: str = "") -> None:
        if isinstance(value, dict):
            for child_key, child in value.items():
                if child_key.lower() in {"function_code", "function", "fc"}:
                    number = as_number(child)
                    if number is not None:
                        found.add(int(number))
                walk(child, child_key)
        elif isinstance(value, list):
            for child in value:
                walk(child, key)
    walk(event)
    payload = event.get("first_payload_hex")
    if isinstance(payload, str) and len(payload) >= 10:
        try:
            raw = bytes.fromhex(payload)
            found.update(_modbus_function_codes(raw))
        except ValueError:
            pass
    request = event.get("request")
    if request is not None:
        match = re.search(r"function(?:_code)?\D{0,8}(\d{1,3})", str(request), re.I)
        if match:
            found.add(int(match.group(1)))
        raw = _decode_logged_bytes(request)
        if raw:
            found.update(_modbus_function_codes(raw))
    return found


def _modbus_function_codes(raw: bytes) -> set[int]:
    codes: set[int] = set()
    # Edge payloads are MBAP framed; Conpot request fields are individual PDUs.
    offset = 0
    while len(raw) - offset >= 8 and raw[offset + 2:offset + 4] == b"\x00\x00":
        length = int.from_bytes(raw[offset + 4:offset + 6], "big")
        end = offset + 6 + length
        if length < 2 or end > len(raw):
            break
        function = raw[offset + 7]
        if function in {1, 2, 3, 4, 5, 6, 15, 16, 90}:
            codes.add(function)
        offset = end
        if offset == len(raw):
            return codes
    if offset == 0 and raw and raw[0] in {1, 2, 3, 4, 5, 6, 15, 16, 90}:
        codes.add(raw[0])
    return codes


def _mbap_pdu(raw: bytes) -> bytes | None:
    if len(raw) < 8 or raw[2:4] != b"\x00\x00":
        return None
    length = int.from_bytes(raw[4:6], "big")
    if length < 2 or length > len(raw) - 6:
        return None
    return raw[7:6 + length]


def parse_modbus_request(event: dict[str, Any]) -> dict[str, Any] | None:
    """Decode common Modbus TCP read/write headers into analyst-readable fields."""
    raw = _decode_logged_bytes(event.get("request"))
    if raw is None and isinstance(event.get("first_payload_hex"), str):
        try:
            raw = bytes.fromhex(event["first_payload_hex"])
        except ValueError:
            pass
    if not raw:
        return None

    mbap_pdu = _mbap_pdu(raw)
    if mbap_pdu is not None:
        pdu = mbap_pdu
    elif raw[0] in {1, 2, 3, 4, 5, 6, 15, 16}:
        pdu = raw
    else:
        return None
    if len(pdu) < 5:
        return None
    function = pdu[0]
    start = int.from_bytes(pdu[1:3], "big")
    count_or_value = int.from_bytes(pdu[3:5], "big")
    names = {
        1: "Read Coils", 2: "Read Discrete Inputs", 3: "Read Holding Registers",
        4: "Read Input Registers", 5: "Write Single Coil", 6: "Write Single Register",
        15: "Write Multiple Coils", 16: "Write Multiple Registers",
    }
    object_names = {
        1: "coils", 2: "discrete inputs", 3: "holding registers", 4: "input registers",
        5: "coil", 6: "holding register", 15: "coils", 16: "holding registers",
    }
    reference_offsets = {1: 1, 2: 10001, 3: 40001, 4: 30001, 5: 1, 6: 40001, 15: 1, 16: 40001}
    detail: dict[str, Any] = {
        "function_code": function,
        "command": names.get(function, f"Function {function}"),
        "object_name": object_names.get(function, "objects"),
        "start_address": start,
        "reference_start": start + reference_offsets.get(function, 1),
    }
    if function in {1, 2, 3, 4}:
        count = min(max(count_or_value, 1), 125)
        detail["count"] = count
        detail["reference_end"] = detail["reference_start"] + count - 1
    elif function in {5, 6}:
        detail["value"] = count_or_value
        if function == 5:
            detail["coil_state"] = "ON" if count_or_value == 0xFF00 else "OFF"
    elif function in {15, 16}:
        detail["count"] = min(max(count_or_value, 1), 123)
        if len(pdu) >= 6:
            byte_count = min(pdu[5], max(len(pdu) - 6, 0))
            payload = pdu[6:6 + byte_count]
            if function == 16:
                detail["values"] = [int.from_bytes(payload[i:i + 2], "big") for i in range(0, len(payload) - 1, 2)]
            else:
                detail["values"] = [bool(payload[i // 8] & (1 << (i % 8))) for i in range(min(detail["count"], len(payload) * 8))]
        detail["reference_end"] = detail["reference_start"] + detail["count"] - 1
    return detail


def numeric_values(value: Any, key: str = "") -> list[tuple[str, float]]:
    values: list[tuple[str, float]] = []
    if isinstance(value, dict):
        for child_key, child in value.items():
            values.extend(numeric_values(child, child_key.lower()))
    elif isinstance(value, list):
        for child in value:
            values.extend(numeric_values(child, key))
    else:
        number = as_number(value)
        if number is not None:
            values.append((key, number))
    return values


def is_write(event: dict[str, Any], codes: set[int]) -> bool:
    signal = text_from_event(event)
    return bool(codes.intersection({5, 6, 15, 16})) or any(word in signal for word in ("write", "setpoint_changed", "control_change"))


def normalize_event(event: dict[str, Any], ip: str) -> dict[str, Any]:
    codes = function_codes(event)
    protocol = source_protocol(event)
    return {
        "event": dict(event),
        "_ip": ip,
        "_time": parse_timestamp(event).timestamp(),
        "_protocol": protocol,
        "_codes": codes,
        "_write": is_write(event, codes),
        "_text": text_from_event(event),
        "_modbus": parse_modbus_request(event) if protocol == "modbus" else None,
    }


def feature_vector(events: list[dict[str, Any]]) -> dict[str, float]:
    if not events:
        return {name: 0.0 for name in FEATURES}
    times = sorted(float(item["_time"]) for item in events)
    intervals = np.diff(times) if len(times) > 1 else np.asarray([], dtype=float)
    duration = max((times[-1] - times[0]) if len(times) > 1 else 1.0, 1.0)
    writes = sum(bool(item["_write"]) for item in events)
    read_count = max(len(events) - writes, 0)
    protocols = [item["_protocol"] for item in sorted(events, key=lambda x: x["_time"])]
    switches = sum(1 for left, right in zip(protocols, protocols[1:]) if left != right and left != "unknown" and right != "unknown")
    funcs = set().union(*(item["_codes"] for item in events))
    addresses: list[float] = []
    max_deviation = 0.0
    alarm = 0
    failed_logins = 0
    honey_hit = 0
    ftp_failed_logins = 0
    ftp_honey_logins = 0
    ftp_retrievals = 0
    ftp_credential_retrievals = 0
    ftp_user = ""
    ftp_pass_pending = False
    for item in events:
        event = item["event"]
        modbus = item.get("_modbus")
        if modbus:
            start = int(modbus["start_address"])
            count = int(modbus.get("count", 1))
            addresses.extend(float(address) for address in range(start, min(start + count, start + 125)))
            values = modbus.get("values", [modbus["value"]] if "value" in modbus else [])
            for index, value in enumerate(values):
                register = start + index
                safe, scale = ({0: (2800.0, 2800.0), 1: (85.0, 100.0), 2: (8500.0, 8500.0)}).get(register, (float(value), 1.0))
                max_deviation = max(max_deviation, min(abs(float(value) - safe) / scale, 2.0))
        for key, number in numeric_values(event.get("data", {})):
            if any(term in key for term in ("address", "register", "offset")):
                addresses.append(number)
            if any(term in key for term in ("target_rpm", "valve_open_pct", "pressure_trip")):
                safe = 2800.0 if "rpm" in key else 85.0 if "valve" in key else 8500.0
                scale = 2800.0 if "rpm" in key else 100.0 if "valve" in key else 8500.0
                max_deviation = max(max_deviation, min(abs(number - safe) / scale, 2.0))
        # The HMI emits the exact accepted controls in its audit record.
        if isinstance(event.get("controls"), dict):
            for key, number in numeric_values(event["controls"]):
                if "target_rpm" in key:
                    max_deviation = max(max_deviation, min(abs(number - 2800.0) / 2800.0, 2.0))
                elif "valve_open_pct" in key:
                    max_deviation = max(max_deviation, min(abs(number - 85.0) / 100.0, 2.0))
        process_state = event.get("process_state")
        if isinstance(process_state, dict):
            for key, number in numeric_values(process_state):
                if key == "target_rpm":
                    max_deviation = max(max_deviation, min(abs(number - 2800.0) / 2800.0, 2.0))
                elif key == "valve_open_pct":
                    max_deviation = max(max_deviation, min(abs(number - 85.0) / 100.0, 2.0))
        signal = item["_text"]
        login = str(event.get("event_type", "")).lower() == "login_attempt"
        if login and not bool(event.get("auth_success")):
            failed_logins += 1
        if bool(event.get("honey_token_hit")) or bool(event.get("honey_token_triggered")):
            honey_hit = 1
        if item["_protocol"] == "ftp":
            command, argument = ftp_command(event)
            response = _decode_logged_bytes(event.get("response"))
            response_text = response.decode("utf-8", errors="replace").strip() if response else ""
            response_code = response_text[:3] if len(response_text) >= 3 and response_text[:3].isdigit() else ""
            if command == "USER":
                ftp_user = argument[:128]
                ftp_pass_pending = False
            elif command == "PASS":
                ftp_pass_pending = True
            if ftp_pass_pending and response_code in {"230", "530", "430"}:
                ftp_failed_logins += int(response_code != "230")
                expected_user = os.getenv("AMM_HONEY_TOKEN_USER", "")
                ftp_honey_logins += int(response_code == "230" and expected_user and ftp_user == expected_user)
                ftp_pass_pending = False
            if command == "RETR":
                ftp_retrievals += 1
                filename = argument.replace("\\", "/").rsplit("/", 1)[-1].lower()
                ftp_credential_retrievals += int(filename in FTP_HONEY_FILES)
        if any(word in signal for word in ("alarm_activated", "alarm_active\": true", "emergency_stop", "high_pressure_trip")):
            alarm = 1
        data = event.get("data", {})
        if isinstance(data, dict) and bool(data.get("alarm_active") or data.get("alarm_triggered")):
            alarm = 1
        if isinstance(process_state, dict) and bool(process_state.get("alarm_active")):
            alarm = 1
    sequential = 0.0
    if len(addresses) >= 2:
        diffs = np.diff(sorted(addresses))
        sequential = float(np.mean(np.isclose(diffs, 1.0))) if len(diffs) else 0.0
    services = {int(as_number(item["event"].get("listen_port")) or as_number(item["event"].get("dst_port")) or 0) for item in events}
    services.discard(0)
    return {
        "req_rate_per_sec": min(len(events) / duration, 500.0),
        "inter_arrival_std": float(np.std(intervals)) if len(intervals) else 0.0,
        "read_write_ratio": min(read_count / max(writes, 1), 50.0),
        "unique_func_codes": float(len(funcs)),
        "address_sequentiality_score": sequential,
        "max_setpoint_deviation": max_deviation,
        "hmi_failed_logins": float(failed_logins),
        "honey_token_triggered": float(honey_hit),
        "protocol_switch_count": float(switches),
        "physics_alarm_triggered": float(alarm),
        "unique_services": float(len(services)),
        "event_count": float(len(events)),
        "ftp_failed_logins": float(ftp_failed_logins),
        "ftp_honey_token_logins": float(ftp_honey_logins),
        "ftp_file_retrievals": float(ftp_retrievals),
        "ftp_credential_retrievals": float(ftp_credential_retrievals),
    }


def explicit_evidence(events: list[dict[str, Any]], features: dict[str, float]) -> tuple[str | None, list[str]]:
    critical: list[str] = []
    credentials: list[str] = []
    commands: list[str] = []
    setpoints: list[str] = []
    alarms: list[str] = []
    context: list[str] = []
    latest_process: str | None = None
    ftp_user = ""
    ordered = sorted(events, key=lambda item: item["_time"])
    for item in ordered:
        event = item["event"]
        event_type = str(event.get("event_type", ""))
        if event_type == "rate_limited":
            critical.append("gateway rate limit triggered")
        if event_type == "login_attempt":
            username = str(event.get("username", "unknown"))[:64]
            auth_state = "accepted" if bool(event.get("auth_success")) else "rejected"
            token_state = "honey-token matched" if bool(event.get("honey_token_hit")) else "no honey-token match"
            credentials.append(f"HMI credential for username {username} {auth_state}; {token_state}")
        if event_type == "setpoint_changed":
            data = event.get("data", {}) if isinstance(event.get("data"), dict) else {}
            before = data.get("before", {}) if isinstance(data.get("before"), dict) else {}
            after = data.get("after", {}) if isinstance(data.get("after"), dict) else {}
            changed = [f"{key}={value}" for key, value in after.items() if before.get(key) != value]
            if changed:
                origin = str(data.get("origin", "unknown"))
                setpoints.append(f"{origin} setpoints changed: " + ", ".join(changed))
        if event_type in {"READ_VAR", "WRITE_VAR"}:
            data = event.get("data", {}) if isinstance(event.get("data"), dict) else {}
            area = int(as_number(data.get("area")) or 0)
            db = int(as_number(data.get("db")) or 0)
            offset = int(as_number(data.get("offset")) or 0)
            length = int(as_number(data.get("length")) or 0)
            area_name = "DB" + str(db) if area == 0x84 else {0x81: "I", 0x82: "Q", 0x83: "M"}.get(area, f"area 0x{area:02x}")
            detail = f"S7 {event_type} {area_name} byte offset {offset} length {length} success={bool(data.get('success', event.get('success')))}"
            if event_type == "WRITE_VAR":
                commands.append(detail)
            else:
                context.append(detail)
        modbus = item.get("_modbus")
        if modbus:
            if "value" in modbus:
                object_name = modbus["object_name"]
                value = modbus.get("coil_state", modbus["value"])
                detail = f"Modbus {modbus['command']} {object_name} {modbus['reference_start']}={value}"
            elif "values" in modbus:
                object_name = modbus["object_name"]
                values = modbus["values"][:8]
                if modbus["function_code"] == 15:
                    values = ["ON" if value else "OFF" for value in values]
                detail = f"Modbus {modbus['command']} {object_name} {modbus['reference_start']}-{modbus.get('reference_end', modbus['reference_start'])} values={values}"
            else:
                detail = f"Modbus {modbus['command']} {modbus['object_name']} {modbus['reference_start']}-{modbus.get('reference_end', modbus['reference_start'])}"
            (commands if modbus["function_code"] in {5, 6, 15, 16} else context).append(detail)
        process_state = event.get("process_state")
        if isinstance(process_state, dict):
            keys = ("target_rpm", "valve_open_pct", "actual_rpm", "pressure_bar", "flow_m3h", "temp_c", "vibration_mms", "alarm_active")
            readings = [f"{key}={process_state[key]}" for key in keys if key in process_state]
            if readings:
                latest_process = "simulated process response: " + ", ".join(readings)
        data = event.get("data")
        if event_type in {"alarm_raised", "alarm_cleared"} and isinstance(data, dict):
            readings = [f"{key}={data[key]}" for key in ("pressure_bar", "temp_c", "vibration_mms", "pressure_trip_bar") if key in data]
            if readings:
                alarms.append(f"process alarm {event_type}: " + ", ".join(readings))
        if event_type == "tcp_session_open":
            context.append(f"TCP session to service port {event.get('listen_port', 'unknown')}")
        if source_protocol(event) == "ftp":
            command, argument = ftp_command(event)
            if command == "USER":
                ftp_user = argument[:128]
            if command == "PASS":
                response = _decode_logged_bytes(event.get("response"))
                reply = response.decode("utf-8", errors="replace").strip() if response else ""
                if reply.startswith(("530", "430")):
                    credentials.append("FTP login attempt rejected")
                elif reply.startswith("230"):
                    expected_user = os.getenv("AMM_HONEY_TOKEN_USER", "")
                    credentials.append("FTP honey-token account accepted" if expected_user and ftp_user == expected_user else "FTP login accepted")
            elif command == "RETR":
                filename = argument.replace("\\", "/").rsplit("/", 1)[-1]
                if filename.lower() in FTP_HONEY_FILES:
                    credentials.append(f"FTP honey-file retrieved: {filename}")
    if features["physics_alarm_triggered"]:
        alarms.append("physical-process alarm or emergency-stop signal observed")
    if features["max_setpoint_deviation"] > 0.25:
        setpoints.append(f"setpoint deviation reached {features['max_setpoint_deviation']:.2f} of baseline")
    evidence = list(dict.fromkeys(
        critical[-1:] + credentials[-3:] + commands[-5:] + setpoints[-3:] + alarms[-2:]
        + ([latest_process] if latest_process else []) + context[-1:]
    ))[:12]
    return None, evidence


def classify(ip: str, history: list[dict[str, Any]]) -> dict[str, Any]:
    features = feature_vector(history)
    x = np.asarray([[features[name] for name in FEATURES]], dtype=np.float64)
    probabilities = classifier.predict_proba(x)[0]
    prediction = int(np.argmax(probabilities))
    attack_type = CLASSES[prediction]
    confidence = float(probabilities[prediction])
    raw_anomaly = float(anomaly_model.score_samples(x)[0])
    anomaly = _normal_anomaly_score(raw_anomaly)

    # Strong, directly observed behavior can refine the ML class while retaining
    # model output and probabilities in every record for analyst review.
    override_reason = ""
    if features["honey_token_triggered"] or features["ftp_honey_token_logins"]:
        attack_type = "HMI_Credential_Attack"
        override_reason = "honey-token login observed"
    elif features["hmi_failed_logins"] >= 2 or features["ftp_failed_logins"] >= 2:
        attack_type = "HMI_Credential_Attack"
        override_reason = "repeated credential failures observed"
    elif features["max_setpoint_deviation"] > 0.35 or features["physics_alarm_triggered"]:
        attack_type = "Unauthorized_Control_Write"
        override_reason = "control deviation or process alarm observed"
    elif features["req_rate_per_sec"] >= 18.0:
        attack_type = "ICS_Flood_DoS"
        override_reason = "high request rate observed"
    elif features["unique_services"] >= 2 and features["req_rate_per_sec"] >= 1.2:
        attack_type = "Port_Scan_Recon"
        override_reason = "multiple services probed at reconnaissance rate"
    elif features["unique_func_codes"] >= 3 and features["address_sequentiality_score"] >= 0.5:
        attack_type = "Modbus_Enumeration"
        override_reason = "sequential Modbus address and function enumeration observed"
    elif features["ftp_credential_retrievals"] > 0:
        attack_type = "FTP_Credential_Harvesting"
        override_reason = "FTP maintenance or register file retrieval observed"

    risk = RISK_BASE[attack_type] + anomaly * 24.0 + min(confidence, 1.0) * 10.0
    risk += min(features["hmi_failed_logins"] * 2.5, 15.0)
    if features["honey_token_triggered"]:
        risk += 25.0
    if features["physics_alarm_triggered"]:
        risk += 20.0
    if features["max_setpoint_deviation"] > 0.35:
        risk += 10.0
    risk_score = int(round(float(np.clip(risk, 0, 100))))
    _, evidence = explicit_evidence(history, features)
    if not evidence:
        evidence.append(f"{len(history)} observed events across {features['unique_services']:.0f} service(s)")
    final_confidence = float(probabilities[CLASSES.index(attack_type)])
    rule_override_applied = attack_type != CLASSES[prediction]
    if rule_override_applied:
        if features["honey_token_triggered"] or features["ftp_honey_token_logins"]:
            final_confidence = max(final_confidence, 0.99)
        elif features["max_setpoint_deviation"] > 0.35 or features["physics_alarm_triggered"]:
            final_confidence = max(final_confidence, 0.95)
    recent = history[-1]["event"] if history else {}
    skill = "Automated Scanner"
    if features["max_setpoint_deviation"] > 0.35 or features["honey_token_triggered"]:
        skill = "Targeted ICS Adversary"
    elif features["unique_func_codes"] >= 3 or features["protocol_switch_count"] >= 2:
        skill = "Script/Tool Operator"
    ttps = list(TTP[attack_type])
    if features["ftp_credential_retrievals"] > 0:
        ttps.extend(("T0802", "T0882"))
    if features["ftp_honey_token_logins"] > 0:
        ttps.append("T1078")
    ttps = list(dict.fromkeys(ttps))
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "real_src_ip": ip,
        "risk_score": risk_score,
        "anomaly_score": round(anomaly, 4),
        "anomaly_raw_score": round(raw_anomaly, 6),
        "predicted_attack_type": attack_type,
        "model_predicted_attack_type": CLASSES[prediction],
        "model_confidence": round(float(probabilities[prediction]), 4),
        "rule_override_applied": rule_override_applied,
        "rule_override_reason": override_reason,
        "final_confidence": round(final_confidence, 4),
        "kill_chain_stage": TACTIC[attack_type],
        "mitre_ics_ttps": ttps,
        "attacker_skill_profile": skill,
        "reasoning": "; ".join(evidence),
        "evidence": evidence,
        "feature_vector": features,
        "event_id": recent.get("event_id", ""),
        "edge_session_id": recent.get("edge_session_id", ""),
        "model_version": metadata["model_version"],
        "training_source": metadata["training_source"],
    }


@app.get("/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "model_version": metadata["model_version"], "classes": CLASSES}


@app.post("/ingest")
def ingest(event: dict[str, Any]) -> dict[str, Any]:
    ip = str(event.get("real_src_ip", event.get("src_ip", ""))).strip()
    if not ip:
        ip = "unknown"
    now = time.time()
    entry = normalize_event(event, ip)
    with lock:
        history = actors[ip]
        cutoff = entry["_time"] - WINDOW_SECONDS
        # Source files are drained in batches by type, so timestamps arriving at
        # the API can be out of order across the edge, PLC, and HMI logs.
        # Filter the whole deque instead of assuming its left edge is oldest.
        history = deque((item for item in history if item["_time"] >= cutoff), maxlen=500)
        history.append(entry)
        actors[ip] = history
        actor_last_seen[ip] = now
        if len(actor_last_seen) > 10000:
            stale = [key for key, seen in actor_last_seen.items() if now - seen > 3600]
            for key in stale:
                actor_last_seen.pop(key, None)
                actors.pop(key, None)
        snapshot = list(history)
    analysis = classify(ip, snapshot)
    return {"analysis": analysis}
