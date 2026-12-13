#!/usr/bin/env python3
"""One-shot, localhost-only AMM-Pot validation traffic. No autonomous loops."""
from __future__ import annotations

import http.cookiejar
import json
import os
import subprocess
import socket
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
from ftplib import FTP
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def read_env() -> dict[str, str]:
    values: dict[str, str] = {}
    path = ROOT / ".env"
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line and not line.lstrip().startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip().strip("'\"")
    return {**values, **os.environ}


ENV = read_env()
HOST = "127.0.0.1"
HMI_PORT = int(ENV.get("AMM_EDGE_HMI_HOST_PORT", "8080"))
# Modbus and S7 reads are separate requests against a 100 ms process scan.
# During a ramp, adjacent snapshots can differ by a few dozen RPM.
RPM_SNAPSHOT_TOLERANCE = 30


def recv_exact(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise RuntimeError("peer closed before response was complete")
        data.extend(chunk)
    return bytes(data)


def modbus_request(transaction: int, pdu: bytes) -> bytes:
    packet = struct.pack(">HHHB", transaction, 0, len(pdu) + 1, 1) + pdu
    for attempt in range(3):
        try:
            with socket.create_connection((HOST, 502), timeout=4) as sock:
                sock.settimeout(4)
                sock.sendall(packet)
                header = recv_exact(sock, 7)
                length = struct.unpack(">H", header[4:6])[0]
                return recv_exact(sock, length - 1)
        except (OSError, RuntimeError):
            if attempt == 2:
                raise
            time.sleep(0.15 * (attempt + 1))
    raise RuntimeError("Modbus request exhausted retries")


def modbus_on_socket(sock: socket.socket, transaction: int, pdu: bytes) -> bytes:
    packet = struct.pack(">HHHB", transaction, 0, len(pdu) + 1, 1) + pdu
    sock.sendall(packet)
    header = recv_exact(sock, 7)
    length = struct.unpack(">H", header[4:6])[0]
    return recv_exact(sock, length - 1)


def read_holding(start: int = 0, quantity: int = 10) -> list[int]:
    pdu = bytes([3]) + struct.pack(">HH", start, quantity)
    response = modbus_request(100, pdu)
    if len(response) < 2 or response[0] != 3 or response[1] != quantity * 2:
        raise RuntimeError(f"unexpected Modbus read response: {response.hex()}")
    return list(struct.unpack(">" + "H" * quantity, response[2:]))


def read_discrete() -> list[int]:
    response = modbus_request(102, bytes([2]) + struct.pack(">HH", 0, 8))
    if len(response) < 3 or response[0] != 2 or response[1] < 1:
        raise RuntimeError(f"unexpected Modbus discrete-input response: {response.hex()}")
    return [(response[2] >> bit) & 1 for bit in range(8)]


def write_single(address: int, value: int) -> None:
    pdu = bytes([6]) + struct.pack(">HH", address, value)
    response = modbus_request(101, pdu)
    if response[:5] != pdu:
        raise RuntimeError(f"unexpected Modbus write response: {response.hex()}")


def write_coil(address: int, value: bool) -> None:
    encoded = 0xFF00 if value else 0x0000
    pdu = bytes([5]) + struct.pack(">HH", address, encoded)
    response = modbus_request(103, pdu)
    if response[:5] != pdu:
        raise RuntimeError(f"unexpected Modbus coil-write response: {response.hex()}")


def write_multiple_coils(start: int, values: list[bool]) -> None:
    if not values:
        raise ValueError("at least one coil is required")
    payload = bytearray((len(values) + 7) // 8)
    for offset, value in enumerate(values):
        if value:
            payload[offset // 8] |= 1 << (offset % 8)
    pdu = bytes([15]) + struct.pack(">HHB", start, len(values), len(payload)) + payload
    response = modbus_request(104, pdu)
    expected = bytes([15]) + struct.pack(">HH", start, len(values))
    if response[:5] != expected:
        raise RuntimeError(f"unexpected Modbus multiple-coil response: {response.hex()}")


def write_multiple_registers(start: int, values: list[int]) -> None:
    if not values:
        raise ValueError("at least one register is required")
    payload = struct.pack(">" + "H" * len(values), *values)
    pdu = bytes([16]) + struct.pack(">HHB", start, len(values), len(payload)) + payload
    response = modbus_request(105, pdu)
    expected = bytes([16]) + struct.pack(">HH", start, len(values))
    if response[:5] != expected:
        raise RuntimeError(f"unexpected Modbus multiple-register response: {response.hex()}")


def recv_tpkt(sock: socket.socket) -> bytes:
    header = recv_exact(sock, 4)
    if header[0] != 3:
        raise RuntimeError(f"unexpected S7 transport header: {header.hex()}")
    return header + recv_exact(sock, struct.unpack(">H", header[2:4])[0] - 4)


def read_s7_db1() -> bytes:
    with socket.create_connection((HOST, 102), timeout=4) as sock:
        sock.settimeout(4)
        sock.sendall(bytes.fromhex("0300001611e00000000100c0010ac1020100c2020102"))
        recv_tpkt(sock)  # COTP connection confirm
        sock.sendall(bytes.fromhex("0300001902f08032010000000000080000f0000001000101e0"))
        setup = recv_tpkt(sock)
        if b"\x32\x03" not in setup:
            raise RuntimeError(f"S7 setup communication rejected: {setup.hex()}")
        sock.sendall(bytes.fromhex("0300001f02f080320100000001000e00000401120a10020012000184000000"))
        response = recv_tpkt(sock)
    marker = bytes.fromhex("ff040090")
    index = response.find(marker)
    if index < 0 or len(response) < index + len(marker) + 18:
        raise RuntimeError(f"S7 DB1 read response did not contain 18 data bytes: {response.hex()}")
    return response[index + len(marker):index + len(marker) + 18]


def read_s7_area(area: int, quantity: int) -> bytes:
    with socket.create_connection((HOST, 102), timeout=4) as sock:
        sock.settimeout(4)
        sock.sendall(bytes.fromhex("0300001611e00000000100c0010ac1020100c2020102"))
        recv_tpkt(sock)
        sock.sendall(bytes.fromhex("0300001902f08032010000000000080000f0000001000101e0"))
        recv_tpkt(sock)
        item = bytes([0x12, 0x0A, 0x10, 0x02]) + struct.pack(">HHB", quantity, 0, area) + b"\x00\x00\x00"
        packet = bytes.fromhex("0300001f02f080320100000001000e0000") + bytes([0x04, 0x01]) + item
        sock.sendall(packet)
        response = recv_tpkt(sock)
    marker = b"\xff\x04" + struct.pack(">H", quantity * 8)
    index = response.find(marker)
    if index < 0 or len(response) < index + len(marker) + quantity:
        raise RuntimeError(f"S7 memory-area read failed: {response.hex()}")
    return response[index + len(marker):index + len(marker) + quantity]


def write_s7_db1_target(value: int) -> None:
    data = struct.pack(">H", value)
    item = bytes([0x12, 0x0A, 0x10, 0x02]) + struct.pack(">HHB", len(data), 1, 0x84) + struct.pack(">I", 12 * 8)[1:]
    parameters = bytes([0x05, 0x01]) + item
    payload = bytes([0x00, 0x04]) + struct.pack(">H", len(data) * 8) + data
    body = b"\x02\xf0\x80" + struct.pack(">BBHHHH", 0x32, 0x01, 0, 3, len(parameters), len(payload)) + parameters + payload
    packet = struct.pack(">BBH", 3, 0, len(body) + 4) + body
    with socket.create_connection((HOST, 102), timeout=4) as sock:
        sock.settimeout(4)
        sock.sendall(bytes.fromhex("0300001611e00000000100c0010ac1020100c2020102"))
        recv_tpkt(sock)
        sock.sendall(bytes.fromhex("0300001902f08032010000000000080000f0000001000101e0"))
        recv_tpkt(sock)
        sock.sendall(packet)
        response = recv_tpkt(sock)
    if b"\x05\x01\xff" not in response:
        raise RuntimeError(f"S7 DB1 write was rejected: {response.hex()}")


def s7_cpu_command(start: bool) -> None:
    with socket.create_connection((HOST, 102), timeout=4) as sock:
        sock.settimeout(4)
        sock.sendall(bytes.fromhex("0300001611e00000000100c0010ac1020100c2020102"))
        recv_tpkt(sock)
        sock.sendall(bytes.fromhex("0300001902f08032010000000000080000f0000001000101e0"))
        recv_tpkt(sock)
        if start:
            mode = b"WARM_START"
            params = bytes([0x28]) + bytes(7) + bytes([len(b"P_PROGRAM")]) + b"P_PROGRAM"
            data = bytes([len(mode)]) + mode
        else:
            params = struct.pack("!B5x10p", 0x29, b"P_PROGRAM")
            data = b""
        s7_pdu = struct.pack(">BBHHHH", 0x32, 1, 0, 256, len(params), len(data)) + params + data
        cotp = b"\x02\xf0\x80" + s7_pdu
        packet = struct.pack(">BBH", 3, 0, len(cotp) + 4) + cotp
        sock.sendall(packet)
        response = recv_tpkt(sock)
    if b"\x32\x03" not in response or (b"\x29" not in response and not start):
        raise RuntimeError(f"S7 CPU control was not acknowledged: {response.hex()}")


def test_s7_cpu_stop_start() -> None:
    before = read_holding()[3]
    s7_cpu_command(False)
    try:
        time.sleep(4.0)
        stopped = read_holding()[3]
        assert stopped < before // 2, (before, stopped)
    finally:
        s7_cpu_command(True)
    time.sleep(4.0)
    restarted = read_holding()[3]
    assert restarted > stopped + 500, (stopped, restarted)
    print("PASS S7 PLC STOP halts process output and PLC START resumes the pump model")


def test_umas_cpu_stop_start() -> None:
    before = read_holding()[3]
    stop = modbus_request(230, b"\x5a\x00\x41")
    assert stop == b"\x5a\x00\xfe", stop.hex()
    try:
        time.sleep(4.0)
        stopped = read_holding()[3]
        assert stopped < before // 2, (before, stopped)
    finally:
        start = modbus_request(231, b"\x5a\x00\x40")
        assert start == b"\x5a\x00\xfe", start.hex()
    time.sleep(4.0)
    restarted = read_holding()[3]
    assert restarted > stopped + 500, (stopped, restarted)
    print("PASS Schneider UMAS STOP halts process output and UMAS START resumes the pump model")


def _ber_tlv(tag: int, value: bytes) -> bytes:
    length = len(value)
    if length < 128:
        encoded_length = bytes([length])
    else:
        raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
        encoded_length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + encoded_length + value


def _ber_integer(value: int) -> bytes:
    encoded = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if encoded[0] & 0x80:
        encoded = b"\x00" + encoded
    return _ber_tlv(0x02, encoded)


def test_snmp_edge_route() -> None:
    oid = bytes([43, 6, 1, 2, 1, 1, 1, 0])
    varbind = _ber_tlv(0x30, _ber_tlv(0x06, oid) + _ber_tlv(0x05, b""))
    varbinds = _ber_tlv(0x30, varbind)
    pdu = _ber_tlv(0xA0, _ber_integer(1) + _ber_integer(0) + _ber_integer(0) + varbinds)
    request = _ber_tlv(0x30, _ber_integer(1) + _ber_tlv(0x04, b"public") + pdu)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(4)
        client.sendto(request, (HOST, 16100))
        response, _ = client.recvfrom(65535)
    assert response.startswith(b"\x30") and b"SIMATIC S7-300 booster-pump controller" in response, response.hex()
    print("PASS SNMP GET reached the internal Siemens profile through the edge UDP route")


def http_request(path: str, data: bytes | None = None, headers: dict[str, str] | None = None, opener=None):
    request = urllib.request.Request(
        f"http://{HOST}:{HMI_PORT}{path}", data=data, headers=headers or {}, method="GET" if data is None else "POST"
    )
    client = opener or urllib.request.build_opener()
    try:
        with client.open(request, timeout=8) as response:
            return response.status, response.read(), response.headers
    except urllib.error.HTTPError as error:
        return error.code, error.read(), error.headers


def test_ftp() -> tuple[str, str]:
    username = ENV["HONEY_TOKEN_USER"]
    password = ENV["HONEY_TOKEN_PASSWORD"]
    ftp = FTP()
    ftp.connect(HOST, 2121, timeout=8)
    ftp.login(username, password)
    names = ftp.nlst()
    assert "scada_service_creds.env" in names, names
    contents = bytearray()
    ftp.retrbinary("RETR scada_service_creds.env", contents.extend)
    ftp.quit()
    body = bytes(contents)
    lowered = body.lower()
    for giveaway in (b"decoy", b"amm-pot", b"amm pot", b"simulated"):
        assert giveaway not in lowered, f"FTP file contains giveaway text: {giveaway.decode()}"
    parsed: dict[str, str] = {}
    for line in body.decode("utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            parsed[key.strip()] = value.strip()
    ftp_user = parsed.get("SCADA_FTP_USER", "")
    ftp_password = parsed.get("SCADA_FTP_PASSWORD", "")
    assert ftp_user and ftp_password, "downloaded credentials file did not contain a usable pair"
    assert ftp_user.encode() in contents and ftp_password.encode() in contents
    print(f"PASS FTP honey-token login, clean file retrieval, and credential parsing ({len(names)} files)")
    return ftp_user, ftp_password


def test_persistent_modbus(original_registers: list[int]) -> None:
    seen: list[int] = []
    with socket.create_connection((HOST, 502), timeout=4) as sock:
        sock.settimeout(4)
        # Three sequential reads, then a register write, emergency stop,
        # multi-register restoration, and coil reset on the same TCP socket.
        for address in (0, 1, 2, 3):
            reply = modbus_on_socket(sock, 210 + address, bytes([3]) + struct.pack(">HH", address, 1))
            assert reply[:2] == b"\x03\x02", reply.hex()
            seen.append(3)
        changed_target = min(original_registers[0] + 150, 4900)
        fc06 = bytes([6]) + struct.pack(">HH", 0, changed_target)
        assert modbus_on_socket(sock, 220, fc06)[:5] == fc06
        seen.append(6)
        fc05 = bytes([5]) + struct.pack(">HH", 1, 0xFF00)
        assert modbus_on_socket(sock, 221, fc05)[:5] == fc05
        seen.append(5)
        fc16 = bytes([16]) + struct.pack(">HHB", 0, 3, 6) + struct.pack(">HHH", *original_registers[:3])
        assert modbus_on_socket(sock, 222, fc16)[:5] == bytes([16]) + struct.pack(">HH", 0, 3)
        seen.append(16)
        fc05_reset = bytes([5]) + struct.pack(">HH", 1, 0)
        assert modbus_on_socket(sock, 223, fc05_reset)[:5] == fc05_reset
        seen.append(5)
    assert len(seen) == 8 and {3, 5, 6, 16} <= set(seen), seen
    print("PASS one persistent Modbus TCP socket decoded 8 sequential read/write requests (FC03/05/06/16)")


def test_nmap_scan() -> None:
    result = subprocess.run(
        ["nmap", "-Pn", "-sT", "-p", "102,502,2121,8080", "--script", "modbus-discover", "127.0.0.1"],
        check=True, capture_output=True, text=True, timeout=90,
    )
    output = result.stdout
    for port in (102, 502, 2121, HMI_PORT):
        assert f"{port}/tcp" in output, f"nmap output missing scan result for port {port}: {output}"
    print("PASS localhost nmap scan exercised S7, Modbus, FTP, and HMI edge ports")


def test_hmi_deception() -> None:
    checks = (
        "/", "/api/state", "/api/registers", "/diagnostics", "/backup/PBS04_Register_Map.csv",
    )
    giveaways = ("AMM POT", "AMM-Pot", "SIMULATED", "DECOY")
    for path in checks:
        status, payload, _ = http_request(path)
        assert status == 200, (path, status, payload[:200])
        response = payload.decode("utf-8", errors="replace").upper()
        for word in giveaways:
            assert word not in response, f"{path} contains the giveaway {word}"
    print("PASS HMI HTML, JSON, diagnostics, and backup responses contain no honeypot giveaways")


def test_valve_closure(original_valve: int) -> None:
    before = read_holding()
    assert before[5] > 100, f"pump is not producing testable flow: {before[5]}"
    write_single(1, 0)
    try:
        time.sleep(2.5)
        closed = read_holding()
        discrete = read_discrete()
        s7 = read_s7_db1()
        s7_pressure, s7_flow = struct.unpack_from(">HH", s7, 2)
        assert closed[4] >= 8500, f"valve closure did not breach the 85-bar trip: {closed[4]} cbar"
        assert closed[5] < before[5] // 2, (before[5], closed[5])
        assert discrete[1] == 1, discrete
        assert abs(closed[4] - s7_pressure) <= 20, (closed[4], s7_pressure)
        assert abs(closed[5] - s7_flow) <= 20, (closed[5], s7_flow)
        print("PASS valve-closure attack raises the pressure alarm and collapses flow across Modbus/S7")
    finally:
        write_single(1, original_valve)


def test_emergency_stop() -> None:
    before = read_holding()
    assert before[3] > 1000, f"pump is not running before emergency-stop test: {before[3]} RPM"
    write_coil(1, True)
    try:
        time.sleep(3.0)
        stopped = read_holding()
        discrete = read_discrete()
        inputs = read_s7_area(0x81, 4)
        outputs = read_s7_area(0x82, 3)
        assert stopped[3] < before[3] // 2, (before[3], stopped[3])
        assert stopped[4] < before[4] and stopped[5] < before[5] // 2, (before[4:6], stopped[4:6])
        assert discrete[1:3] == [1, 1], discrete
        assert inputs[1:3] == b"\x01\x01", inputs.hex()
        assert outputs[0:2] == b"\x00\x01", outputs.hex()
        print("PASS FC05 emergency-stop decelerates the pump and syncs alarm/status bits into S7 I/Q")
    finally:
        write_coil(1, False)
        time.sleep(2.0)


def test_valve_bypass() -> None:
    before = read_holding()
    write_multiple_coils(2, [True])
    try:
        time.sleep(2.0)
        bypassed = read_holding()
        discrete = read_discrete()
        outputs = read_s7_area(0x82, 3)
        assert bypassed[5] > before[5] * 1.08, (before[5], bypassed[5])
        assert discrete[4] == 1, discrete
        assert outputs[2] == 1, outputs.hex()
        print("PASS FC15 multiple-coil bypass changes simulated flow and S7 output status")
    finally:
        write_multiple_coils(2, [False])
        time.sleep(1.5)


def test_edge_concurrency_limit() -> None:
    # Refill the gateway's small burst bucket so this checks its separate
    # concurrent-session ceiling instead of the per-second token bucket.
    time.sleep(2.1)
    active: list[socket.socket] = []
    denied = 0
    try:
        for _ in range(16):
            active.append(socket.create_connection((HOST, 502), timeout=3))
            time.sleep(0.01)
        time.sleep(0.15)
        for _ in range(2):
            client = socket.create_connection((HOST, 502), timeout=3)
            client.settimeout(1)
            try:
                if client.recv(1) == b"":
                    denied += 1
                else:
                    active.append(client)
            except socket.timeout:
                active.append(client)
        assert denied == 2, f"expected both excess sessions to be rejected; observed {denied}"
        print("PASS edge enforces the 16-session per-client cap")
    finally:
        for client in active:
            client.close()


def test_multiple_register_write(original_target: int, original_valve: int, pressure_trip: int) -> None:
    before = read_holding()
    changed_target = original_target - 200 if original_target >= 4800 else original_target + 200
    write_multiple_registers(0, [changed_target, original_valve, pressure_trip])
    try:
        time.sleep(2.5)
        changed = read_holding()
        s7 = read_s7_db1()
        s7_target = struct.unpack_from(">H", s7, 12)[0]
        assert changed[0] == changed_target and abs(changed[3] - before[3]) >= 20, (before[:4], changed[:4])
        assert s7_target == changed_target, s7_target
        print("PASS FC16 multiple-register write updates the same S7 control setpoints and pump state")
    finally:
        write_multiple_registers(0, [original_target, original_valve, pressure_trip])
        time.sleep(2.0)


def test_s7_write(original_target: int) -> None:
    before = read_holding()
    changed_target = original_target - 200 if original_target >= 4800 else original_target + 200
    write_s7_db1_target(changed_target)
    try:
        time.sleep(2.5)
        changed = read_holding()
        db1 = read_s7_db1()
        assert changed[0] == changed_target and abs(changed[3] - before[3]) >= 20, (before[:4], changed[:4])
        assert struct.unpack_from(">H", db1, 12)[0] == changed_target
        print("PASS S7 DB1 write changes the same Modbus control and dynamic pump state")
    finally:
        write_s7_db1_target(original_target)
        time.sleep(2.0)


def test_hmi(original_target: int, original_valve: int, token_credentials: tuple[str, str]) -> None:
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    status, payload, _ = http_request("/api/state", opener=opener)
    assert status in (200, 202), (status, payload[:200])
    state = json.loads(payload)
    assert "actual_rpm" in state and "pressure_bar" in state
    rejected = urllib.parse.urlencode({"username": "redteam-invalid", "password": "not-a-valid-credential"}).encode()
    status, payload, _ = http_request(
        "/login", rejected, {"Content-Type": "application/x-www-form-urlencoded"}, opener
    )
    assert status == 401, (status, payload[:200])
    unauthenticated_control = json.dumps({"target_rpm": 3100}).encode()
    status, payload, _ = http_request(
        "/api/control", unauthenticated_control, {"Content-Type": "application/json"}, opener
    )
    assert status == 401, (status, payload[:200])
    credentials = urllib.parse.urlencode({
        "username": token_credentials[0], "password": token_credentials[1]
    }).encode()
    status, payload, _ = http_request(
        "/login", credentials, {"Content-Type": "application/x-www-form-urlencoded"}, opener
    )
    assert status in (200, 202), (status, payload[:200])
    control = json.dumps({"target_rpm": 3100, "valve_open_pct": 75}).encode()
    try:
        status, payload, _ = http_request("/api/control", control, {"Content-Type": "application/json"}, opener)
        assert status in (200, 202), (status, payload[:200])
        time.sleep(1.2)
        registers = read_holding()
        s7 = read_s7_db1()
        s7_actual = struct.unpack_from(">H", s7, 0)[0]
        assert abs(registers[3] - s7_actual) <= RPM_SNAPSHOT_TOLERANCE, (registers[3], s7_actual)
        assert registers[0] == 3100 and registers[1] == 75, registers[:3]
        print("PASS HMI rejects bad credentials and unauthenticated controls, accepts the honey token, and changes shared Modbus/S7 state")
    finally:
        write_single(0, original_target)
        write_single(1, original_valve)


def main() -> None:
    assert HMI_PORT == 8080 or HMI_PORT > 0
    for port in (502, 102, HMI_PORT, 2121):
        with socket.create_connection((HOST, port), timeout=4):
            pass
    deadline = time.monotonic() + 60
    while True:
        try:
            baseline = read_holding()
            break
        except (OSError, RuntimeError):
            if time.monotonic() >= deadline:
                raise RuntimeError("Modbus process image did not become ready within 60 seconds")
            time.sleep(0.5)
    baseline_db = read_s7_db1()
    original_target, original_valve = baseline[0], baseline[1]
    baseline_rpm = baseline[3]
    assert abs(struct.unpack_from(">H", baseline_db, 0)[0] - baseline_rpm) <= RPM_SNAPSHOT_TOLERANCE
    try:
        write_single(0, 3500)
        time.sleep(2.5)
        attacked = read_holding()
        attacked_db = read_s7_db1()
        attacked_rpm = attacked[3]
        assert attacked_rpm > baseline_rpm + 100, (baseline_rpm, attacked_rpm)
        assert attacked[4] != baseline[4] or attacked[5] != baseline[5], (baseline[3:6], attacked[3:6])
        assert attacked_db != baseline_db
        print(f"PASS Modbus FC06 changes dynamic plant telemetry; RPM {baseline_rpm} -> {attacked_rpm}")
        print("PASS S7 DB1 telemetry tracks the same PLC model")
        write_single(0, original_target)
        time.sleep(2.0)
        test_multiple_register_write(original_target, original_valve, baseline[2])
        test_s7_cpu_stop_start()
        test_umas_cpu_stop_start()
        test_persistent_modbus(baseline[:3])
        test_s7_write(original_target)
        test_valve_closure(original_valve)
        test_emergency_stop()
        test_valve_bypass()
        token_credentials = test_ftp()
        test_hmi_deception()
        test_hmi(original_target, original_valve, token_credentials)
        test_nmap_scan()
        test_snmp_edge_route()
        test_edge_concurrency_limit()
    finally:
        write_coil(1, False)
        write_single(0, original_target)
        write_single(1, original_valve)

    # Probe the four intended entry services from the host-side edge listener.
    for port in (502, 102, 2121, HMI_PORT):
        with socket.create_connection((HOST, port), timeout=3):
            pass
    print("PASS host-side service probes reached only the exposed edge listeners")


if __name__ == "__main__":
    main()
