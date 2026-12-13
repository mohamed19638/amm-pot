package main

import (
	"testing"
	"time"
)

func TestEventLooksLikeWriteAllModbusFunctions(t *testing.T) {
	for _, code := range []float64{5, 6, 15, 16} {
		event := map[string]any{"data": map[string]any{"function_code": code}}
		if !eventLooksLikeWrite(event) {
			t.Errorf("function code %v was not classified as a write", code)
		}
	}
}

func TestEventLooksLikeWritePLCControlTypes(t *testing.T) {
	for _, eventType := range []string{"WRITE_VAR", "PLC_STOP", "PLC_START", "UMAS_STOP", "UMAS_START"} {
		if !eventLooksLikeWrite(map[string]any{"event_type": eventType}) {
			t.Errorf("event type %s was not classified as a write/control", eventType)
		}
	}
}

func TestTimestampSkewCorrelation(t *testing.T) {
	opened := time.Now().UTC()
	s := &shipper{state: persistentState{Correlations: map[string]correlation{
		"23001": {RealSrcIP: "192.0.2.20", EdgeSessionID: "session-a", OpenedAt: opened},
	}}}
	event := map[string]any{
		"src_port": float64(23001), "protocol": "modbus", "function_code": float64(5),
		"timestamp": opened.Add(-1500 * time.Millisecond).Format(time.RFC3339Nano),
	}
	s.correlateConpot(event)
	if event["real_src_ip"] != "192.0.2.20" || event["edge_session_id"] != "session-a" {
		t.Fatalf("small negative clock skew lost edge mapping: %#v", event)
	}
}

func TestPhysicsAttributionUsesRecentProtocolActor(t *testing.T) {
	seen := time.Now().UTC().Add(-time.Minute)
	s := &shipper{state: persistentState{ActorHistory: map[string][]actor{
		"modbus": {
			{RealSrcIP: "192.0.2.31", EdgeSessionID: "old", Protocol: "modbus", SeenAt: seen.Add(-time.Minute)},
			{RealSrcIP: "192.0.2.32", EdgeSessionID: "recent", Protocol: "modbus", SeenAt: seen},
		},
	}}}
	event := map[string]any{"timestamp": seen.Add(time.Second).Format(time.RFC3339Nano), "data": map[string]any{"origin": "modbus"}}
	s.correlatePhysics(event)
	if event["real_src_ip"] != "192.0.2.32" || event["edge_session_id"] != "recent" || event["actor_protocol"] != "modbus" {
		t.Fatalf("physics event received incorrect actor attribution: %#v", event)
	}
}

func TestPhysicsAttributionMapsControlWritesToActor(t *testing.T) {
	opened := time.Now().UTC().Add(-time.Minute)
	for _, test := range []struct {
		name, protocol, eventType, origin string
		functionCode                      float64
	}{
		{name: "Modbus FC05", protocol: "modbus", functionCode: 5, origin: "modbus"},
		{name: "Modbus FC06", protocol: "modbus", functionCode: 6, origin: "modbus"},
		{name: "Modbus FC15", protocol: "modbus", functionCode: 15, origin: "modbus"},
		{name: "Modbus FC16", protocol: "modbus", functionCode: 16, origin: "modbus"},
		{name: "S7 WRITE_VAR", protocol: "s7comm", eventType: "WRITE_VAR", origin: "s7comm"},
		{name: "UMAS STOP", protocol: "modbus", eventType: "UMAS_STOP", origin: "umas"},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := &shipper{state: persistentState{Correlations: map[string]correlation{
				"23001": {RealSrcIP: "192.0.2.44", EdgeSessionID: "edge-session", OpenedAt: opened},
			}}}
			conpot := map[string]any{
				"src_port": float64(23001), "protocol": test.protocol,
				"event_type": test.eventType,
				"timestamp":  opened.Add(time.Second).Format(time.RFC3339Nano),
			}
			if test.functionCode != 0 {
				conpot["function_code"] = test.functionCode
			}
			s.correlateConpot(conpot)
			if conpot["real_src_ip"] != "192.0.2.44" {
				t.Fatalf("Conpot event lost edge actor mapping: %#v", conpot)
			}
			physics := map[string]any{
				"timestamp": opened.Add(2 * time.Second).Format(time.RFC3339Nano),
				"data":      map[string]any{"origin": test.origin},
			}
			s.correlatePhysics(physics)
			if physics["real_src_ip"] != "192.0.2.44" || physics["edge_session_id"] != "edge-session" {
				t.Fatalf("physics event lost %s attribution: %#v", test.name, physics)
			}
		})
	}
}

func TestPhysicsAttributionPrefersCausalPastActor(t *testing.T) {
	eventTime := time.Now().UTC()
	s := &shipper{state: persistentState{ActorHistory: map[string][]actor{
		"modbus": {
			{RealSrcIP: "192.0.2.51", EdgeSessionID: "past", Protocol: "modbus", SeenAt: eventTime.Add(-time.Second)},
			{RealSrcIP: "192.0.2.52", EdgeSessionID: "future", Protocol: "modbus", SeenAt: eventTime.Add(time.Second)},
		},
	}}}
	physics := map[string]any{
		"timestamp": eventTime.Format(time.RFC3339Nano),
		"data":      map[string]any{"origin": "modbus"},
	}
	s.correlatePhysics(physics)
	if physics["edge_session_id"] != "past" {
		t.Fatalf("future actor overrode the causal past actor: %#v", physics)
	}
}

func TestTelemetryPollSuppressedAndThreatsActionable(t *testing.T) {
	if !isTelemetryPoll(map[string]any{"event_type": "telemetry_poll"}) {
		t.Fatal("routine telemetry poll was not excluded from AI inference")
	}
	if isTelemetryPoll(map[string]any{"event_type": "http_request", "method": "GET", "path": "/missing", "status": float64(404)}) {
		t.Fatal("suspicious 404 request was excluded from AI inference")
	}
	if !actionableAI(map[string]any{"risk_score": float64(20), "predicted_attack_type": "Normal_Plant_Baseline"}) ||
		!actionableAI(map[string]any{"risk_score": float64(4), "predicted_attack_type": "Port_Scan_Recon"}) {
		t.Fatal("actionable AI result was suppressed")
	}
	if actionableAI(map[string]any{"risk_score": float64(4), "predicted_attack_type": "Normal_Plant_Baseline"}) {
		t.Fatal("benign AI baseline result was not suppressed")
	}
}

func TestFTPPasswordIsRedactedBeforeForwarding(t *testing.T) {
	event := map[string]any{"protocol": "ftp", "request": "b'PASS secret-value\\r\\n'"}
	redactFTPPassword(event)
	request, _ := event["request"].(string)
	if request == "" || request == "b'PASS secret-value\\r\\n'" || containsSecret(request) {
		t.Fatalf("FTP password was not redacted: %q", request)
	}
}

func TestMalformedFTPRecordDoesNotLeakPassword(t *testing.T) {
	s := &shipper{state: persistentState{ActorHistory: map[string][]actor{}}}
	item, err := s.prepareEvent(
		sourceFile{name: "conpot_events.jsonl", sourcetype: "ammpot:ics"},
		1,
		0,
		[]byte(`{"protocol":"ftp","request":"b'PASS secret-value'`),
	)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := item.Event["raw"].(string)
	if raw == "" || containsSecret(raw) {
		t.Fatalf("malformed FTP record leaked a password: %q", raw)
	}
}

func TestHMIControlChangeAttributesPhysicsActor(t *testing.T) {
	seen := time.Now().UTC()
	s := &shipper{state: persistentState{ActorHistory: map[string][]actor{}}}
	s.cacheHMIActor(map[string]any{
		"event_type": "control_change", "real_src_ip": "192.0.2.61",
		"edge_session_id": "hmi-session", "timestamp": seen.Format(time.RFC3339Nano),
	})
	physics := map[string]any{
		"timestamp": seen.Add(time.Second).Format(time.RFC3339Nano),
		"data":      map[string]any{"origin": "hmi"},
	}
	s.correlatePhysics(physics)
	if physics["real_src_ip"] != "192.0.2.61" || physics["edge_session_id"] != "hmi-session" {
		t.Fatalf("HMI physical event lost its actor: %#v", physics)
	}
}

func containsSecret(value string) bool {
	for i := 0; i+6 <= len(value); i++ {
		if value[i:i+6] == "secret" {
			return true
		}
	}
	return false
}
