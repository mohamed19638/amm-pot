# Copyright (C) 2026 AMM-Pot contributors
#
# This file is part of the GPL-licensed Conpot-derived core. See LICENSE.txt.

"""Stateful booster-station process image and internal HMI state bridge."""

import json
import logging
import math
import random
import struct
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import conpot.core as conpot_core

logger = logging.getLogger(__name__)

HOLDING_KEY = "memoryModbusSlave1BlockD"
COILS_KEY = "memoryModbusSlave1BlockA"
DISCRETE_KEY = "memoryModbusSlave1BlockB"
ANALOG_KEY = "memoryModbusSlave1BlockC"
S7_DB_KEY = "s7_db1"
S7_INPUTS_KEY = "s7_inputs"
S7_OUTPUTS_KEY = "s7_outputs"


def _clamp(value, low, high):
    return min(high, max(low, value))


def _word(value):
    return int(_clamp(round(value), 0, 65535))


class OilPlantCycle:
    """Mutate Conpot's shared Modbus/S7 memory with a deterministic plant model.

    Holding-register offsets 0..2 are commands (40001..40003). Offsets 3..9
    are live outputs. DB1 bytes 0..11 carry six telemetry words and bytes
    12..17 carry the three command words for S7 clients and the HMI bridge.
    """

    def __init__(self, scan_ms=100):
        self.scan_ms = max(10, int(scan_ms))
        self._stop = threading.Event()
        self._lock = threading.RLock()
        self._rng = random.Random()
        self._last_tick = time.monotonic()
        self._actual_rpm = 0.0
        self._pressure_bar = 0.0
        self._flow_m3h = 0.0
        self._temp_c = 38.0
        self._vibration_mms = 1.1
        self._power_kw = 0.0
        self._tank_level_pct = 72.0
        self._alarm_active = False
        self._running = False
        self._last_controls = None
        self._last_coils = None
        self._last_origin = "unknown"
        self._databus = None
        self._last_cpu_running = True
        self._image = None
        self._http_server = None
        self._thread = threading.Thread(
            target=self._run, name="amm-pot-oil-plant", daemon=True
        )
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._http_server is not None:
            self._http_server.shutdown()
            self._http_server.server_close()
        self._thread.join(timeout=2)

    def _initialize(self):
        self._databus = conpot_core.get_databus()
        self._databus.initialized.wait()
        self._lock = self._databus.data_lock
        self._image = {
            "coils": self._databus.get_value(COILS_KEY),
            "discrete": self._databus.get_value(DISCRETE_KEY),
            "analog": self._databus.get_value(ANALOG_KEY),
            "holding": self._databus.get_value(HOLDING_KEY),
            "db1": self._databus.get_value(S7_DB_KEY),
            "inputs": self._databus.get_value(S7_INPUTS_KEY),
            "outputs": self._databus.get_value(S7_OUTPUTS_KEY),
        }
        self._last_controls = self._controls_from_holding()
        self._last_coils = tuple(int(value) for value in self._image["coils"][:3])
        try:
            self._last_cpu_running = bool(self._databus.get_value("plc_cpu_running")[0])
        except (AssertionError, TypeError, IndexError):
            self._last_cpu_running = True
        self._write_controls_to_db1(self._last_controls)
        self._http_server = ThreadingHTTPServer(("0.0.0.0", 9001), self._handler_type())
        self._http_server.daemon_threads = True
        threading.Thread(
            target=self._http_server.serve_forever,
            name="amm-pot-state-bridge",
            daemon=True,
        ).start()
        logger.info("AMM-Pot process model ready; internal state bridge on :9001")

    def _controls_from_holding(self):
        holding = self._image["holding"]
        return {
            "target_rpm": int(holding[0]),
            "valve_open_pct": int(holding[1]),
            "pressure_trip_cbar": int(holding[2]),
        }

    def _controls_from_db1(self):
        db1 = self._image["db1"]
        return {
            "target_rpm": struct.unpack_from(">H", db1, 12)[0],
            "valve_open_pct": struct.unpack_from(">H", db1, 14)[0],
            "pressure_trip_cbar": struct.unpack_from(">H", db1, 16)[0],
        }

    def _write_controls_to_db1(self, controls):
        struct.pack_into(
            ">HHH",
            self._image["db1"],
            12,
            _word(controls["target_rpm"]),
            _word(controls["valve_open_pct"]),
            _word(controls["pressure_trip_cbar"]),
        )

    def _apply_controls(self, controls, origin):
        self._last_origin = origin
        controls = {
            "target_rpm": int(_clamp(controls["target_rpm"], 0, 5000)),
            "valve_open_pct": int(_clamp(controls["valve_open_pct"], 0, 100)),
            "pressure_trip_cbar": int(_clamp(controls["pressure_trip_cbar"], 100, 15000)),
        }
        before = self._controls_from_holding()
        holding = self._image["holding"]
        holding[0] = controls["target_rpm"]
        holding[1] = controls["valve_open_pct"]
        holding[2] = controls["pressure_trip_cbar"]
        self._write_controls_to_db1(controls)
        self._last_controls = controls
        if controls != before:
            self._write_event(
                "setpoint_changed",
                {"origin": origin, "before": before, "after": controls},
            )

    def _sync_s7_writes(self):
        s7_controls = self._controls_from_db1()
        holding_controls = self._controls_from_holding()
        if s7_controls != self._last_controls:
            self._apply_controls(s7_controls, "s7comm")
        elif holding_controls != self._last_controls:
            self._apply_controls(holding_controls, "modbus")
        else:
            self._last_controls = holding_controls
            self._write_controls_to_db1(self._last_controls)

    def _sync_coil_writes(self):
        coils = self._image["coils"]
        current = tuple(int(value) for value in coils[:3])
        if self._last_coils is not None and current != self._last_coils:
            self._last_origin = "modbus"
            self._write_event(
                "control_changed",
                {
                    "origin": "modbus",
                    "before": list(self._last_coils),
                    "after": list(current),
                },
            )
        self._last_coils = current

    def _set_coil(self, index, value, origin):
        self._last_origin = origin
        coils = self._image["coils"]
        before = int(coils[index])
        after = int(bool(value))
        coils[index] = after
        current = tuple(int(item) for item in coils[:3])
        self._last_coils = current
        if before != after:
            self._write_event(
                "control_changed",
                {"origin": origin, "coil": index, "before": before, "after": after},
            )

    def _step(self):
        now = time.monotonic()
        dt = _clamp(now - self._last_tick, 0.01, 1.0)
        self._last_tick = now
        image = self._image
        coils = image["coils"]
        holding = image["holding"]
        self._sync_s7_writes()
        self._sync_coil_writes()

        try:
            cpu_running = bool(self._databus.get_value("plc_cpu_running")[0])
            cpu_origin = str(self._databus.get_value("plc_cpu_origin"))
        except (AssertionError, TypeError, IndexError):
            cpu_running, cpu_origin = True, "unknown"
        if cpu_running != self._last_cpu_running:
            self._last_origin = cpu_origin
            self._write_event("plc_cpu_state_change", {
                "origin": cpu_origin, "running": cpu_running,
                "previous_running": self._last_cpu_running,
            })
            self._last_cpu_running = cpu_running

        run_cmd = bool(coils[0])
        emergency_stop = bool(coils[1])
        valve_bypass = bool(coils[2])
        controls = self._controls_from_holding()
        commanded_rpm = 0.0 if emergency_stop or not run_cmd or not cpu_running else controls["target_rpm"]
        rpm_tau = 2.5 if commanded_rpm > self._actual_rpm else 1.5
        rpm_alpha = 1.0 - math.exp(-dt / rpm_tau)
        self._actual_rpm += (commanded_rpm - self._actual_rpm) * rpm_alpha

        speed_ratio = self._actual_rpm / 2800.0
        valve_pct = controls["valve_open_pct"]
        effective_valve = min(1.0, valve_pct / 100.0 + (0.2 if valve_bypass else 0.0))
        if commanded_rpm <= 0:
            pressure_target = 0.0
            flow_target = 0.0
            power_target = 0.0
        else:
            pressure_target = 35.0 * speed_ratio**2 + 70.0 * (1.0 - effective_valve)
            flow_target = 100.0 * speed_ratio * effective_valve
            power_target = 4.0 + 20.0 * speed_ratio**3 * (0.65 + 0.35 * effective_valve)

        pressure_noise = self._rng.gauss(0.0, 0.12)
        flow_noise = self._rng.gauss(0.0, 0.35)
        self._pressure_bar += (pressure_target - self._pressure_bar) * (1 - math.exp(-dt / 1.0))
        self._flow_m3h += (flow_target - self._flow_m3h) * (1 - math.exp(-dt / 1.2))
        pressure_reading = max(0.0, self._pressure_bar + pressure_noise)
        flow_reading = max(0.0, self._flow_m3h + flow_noise)

        temp_target = 38.0 + pressure_target * 0.16
        if commanded_rpm > 0 and flow_target < 10.0:
            temp_target += 12.0
        temp_target += max(0.0, speed_ratio - 1.0) * 20.0
        self._temp_c += (temp_target - self._temp_c) * (1 - math.exp(-dt / 35.0))
        temp_reading = max(0.0, self._temp_c + self._rng.gauss(0.0, 0.08))

        vibration_target = 1.1 + max(0.0, speed_ratio - 1.0) * 2.2
        if commanded_rpm > 0 and flow_target < 10.0:
            vibration_target += 2.6
        self._vibration_mms += (vibration_target - self._vibration_mms) * (1 - math.exp(-dt / 1.5))
        vibration_reading = max(0.0, self._vibration_mms + self._rng.gauss(0.0, 0.025))
        power_reading = max(0.0, power_target + self._rng.gauss(0.0, 0.08))
        self._power_kw = power_reading

        inflow_m3h = 90.0 if commanded_rpm > 0 else 45.0
        self._tank_level_pct = _clamp(
            self._tank_level_pct
            + ((inflow_m3h - flow_reading) * dt / (3600.0 * 120.0) * 100.0),
            0.0,
            100.0,
        )

        trip_bar = controls["pressure_trip_cbar"] / 100.0
        alarm = (
            emergency_stop
            or pressure_reading >= trip_bar
            or temp_reading >= 85.0
            or vibration_reading >= 6.5
        )
        running = commanded_rpm > 1.0
        self._write_outputs(
            controls,
            pressure_reading,
            flow_reading,
            temp_reading,
            vibration_reading,
            power_reading,
            alarm,
            running,
            emergency_stop,
            valve_bypass,
        )
        if alarm != self._alarm_active:
            self._alarm_active = alarm
            self._write_event(
                "alarm_raised" if alarm else "alarm_cleared",
                {
                    "origin": self._last_origin,
                    "pressure_bar": round(pressure_reading, 2),
                    "temp_c": round(temp_reading, 2),
                    "vibration_mms": round(vibration_reading, 3),
                    "pressure_trip_bar": trip_bar,
                },
            )
        self._alarm_active = alarm
        self._running = running

    def _write_outputs(
        self,
        controls,
        pressure,
        flow,
        temperature,
        vibration,
        power,
        alarm,
        running,
        emergency_stop,
        valve_bypass,
    ):
        image = self._image
        holding = image["holding"]
        actual = _word(self._actual_rpm)
        pressure_word = _word(pressure * 100.0)
        flow_word = _word(flow * 10.0)
        temp_word = _word(temperature * 10.0)
        vibration_word = _word(vibration * 100.0)
        power_word = _word(power * 10.0)
        tank_word = _word(self._tank_level_pct * 100.0)
        # Preserve the writable command registers; all outputs update in-place.
        holding[3] = actual
        holding[4] = pressure_word
        holding[5] = flow_word
        holding[6] = temp_word
        holding[7] = vibration_word
        holding[8] = power_word
        holding[9] = tank_word
        analog = image["analog"]
        for index, value in enumerate(
            [actual, pressure_word, flow_word, temp_word, vibration_word, power_word, tank_word, int(alarm)]
        ):
            analog[index] = value

        discrete = image["discrete"]
        discrete[0] = int(running)
        discrete[1] = int(alarm)
        discrete[2] = int(emergency_stop)
        discrete[3] = int(flow < 10.0 and running)
        discrete[4] = int(valve_bypass)

        image["outputs"][0] = int(running)
        image["outputs"][1] = int(emergency_stop)
        image["outputs"][2] = int(valve_bypass)
        image["inputs"][0] = int(running)
        image["inputs"][1] = int(alarm)
        image["inputs"][2] = int(emergency_stop)
        image["inputs"][3] = int(flow < 10.0 and running)

        # Shared S7 telemetry layout: RPM, pressure cbar, flow deci-m3/h,
        # temperature deci-C, vibration centi-mm/s, power deci-kW.
        struct.pack_into(
            ">HHHHHH",
            image["db1"],
            0,
            actual,
            pressure_word,
            flow_word,
            temp_word,
            vibration_word,
            power_word,
        )
        self._write_controls_to_db1(controls)

    def _snapshot(self):
        controls = self._controls_from_holding()
        return {
            "device_id": "PBS-04-PLC-01",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "run_cmd": bool(self._image["coils"][0]),
            "cpu_running": bool(self._last_cpu_running),
            "emergency_stop": bool(self._image["coils"][1]),
            "valve_bypass": bool(self._image["coils"][2]),
            **controls,
            "actual_rpm": int(self._actual_rpm),
            "pressure_bar": round(self._pressure_bar, 2),
            "flow_m3h": round(self._flow_m3h, 2),
            "temp_c": round(self._temp_c, 2),
            "vibration_mms": round(self._vibration_mms, 3),
            "power_kw": round(self._power_kw, 2),
            "tank_level_pct": round(self._tank_level_pct, 2),
            "alarm_active": self._alarm_active,
        }

    def _write_event(self, event_type, data):
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "sensorid": "PBS04-PLC-01",
            "event_type": event_type,
            "data": data,
        }
        if self._image is not None:
            event["process_state"] = self._snapshot()
        try:
            with open("/var/log/ammpot/physics_events.jsonl", "a", encoding="utf-8") as stream:
                stream.write(json.dumps(event, separators=(",", ":")) + "\n")
        except OSError:
            logger.exception("Could not append AMM-Pot physics event")

    def _handler_type(self):
        plant = self

        class StateHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                logger.info("state bridge: " + fmt, *args)

            def _reply(self, status, body):
                payload = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self):
                if self.path != "/state":
                    self._reply(404, {"error": "not_found"})
                    return
                with plant._lock:
                    state = plant._snapshot()
                self._reply(200, state)

            def do_POST(self):
                if self.path != "/control":
                    self._reply(404, {"error": "not_found"})
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length < 1 or length > 4096:
                        self._reply(413, {"error": "invalid_body_size"})
                        return
                    payload = json.loads(self.rfile.read(length).decode("utf-8"))
                    if not isinstance(payload, dict):
                        raise ValueError("body must be a JSON object")
                    with plant._lock:
                        controls = plant._controls_from_holding()
                        for key, low, high in (
                            ("target_rpm", 0, 5000),
                            ("valve_open_pct", 0, 100),
                            ("pressure_trip_cbar", 100, 15000),
                        ):
                            if key in payload:
                                value = payload[key]
                                if isinstance(value, bool) or not isinstance(value, int):
                                    raise ValueError(key + " must be an integer")
                                controls[key] = int(_clamp(value, low, high))
                        for key, index in (("run_cmd", 0), ("emergency_stop", 1), ("valve_bypass", 2)):
                            if key in payload:
                                if not isinstance(payload[key], bool):
                                    raise ValueError(key + " must be boolean")
                                plant._set_coil(index, payload[key], "hmi")
                        plant._apply_controls(controls, "hmi")
                        state = plant._snapshot()
                    self._reply(202, {"accepted": True, "state": state})
                except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                    self._reply(400, {"error": str(exc)})

        return StateHandler

    def _run(self):
        try:
            self._initialize()
            while not self._stop.wait(self.scan_ms / 1000.0):
                with self._lock:
                    self._step()
        except Exception:
            logger.exception("AMM-Pot process model stopped unexpectedly")
