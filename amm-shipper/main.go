package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	logDir         = "/var/log/ammpot"
	statePath      = "/var/lib/amm-shipper/state.json"
	maxQueueEvents = 50000
	maxQueueBytes  = 64 << 20
)

type cursor struct {
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
}

type correlation struct {
	RealSrcIP     string    `json:"real_src_ip"`
	EdgeSessionID string    `json:"edge_session_id"`
	OpenedAt      time.Time `json:"opened_at"`
}

type actor struct {
	RealSrcIP     string    `json:"real_src_ip"`
	EdgeSessionID string    `json:"edge_session_id"`
	Protocol      string    `json:"protocol"`
	SeenAt        time.Time `json:"seen_at"`
}

type pendingEvent struct {
	ID           string         `json:"id"`
	Source       string         `json:"source"`
	Sourcetype   string         `json:"sourcetype"`
	Event        map[string]any `json:"event"`
	HECDone      bool           `json:"hec_done"`
	AIIngested   bool           `json:"ai_ingested"`
	AIOutput     map[string]any `json:"ai_output,omitempty"`
	AIOutputSent bool           `json:"ai_output_sent"`
}

type persistentState struct {
	Cursors      map[string]cursor      `json:"cursors"`
	Correlations map[string]correlation `json:"correlations"`
	LastActors   map[string]actor       `json:"last_actors"`
	ActorHistory map[string][]actor     `json:"actor_history"`
	Pending      []pendingEvent         `json:"pending"`
}

type sourceFile struct {
	name       string
	sourcetype string
}

type shipper struct {
	state       persistentState
	client      *http.Client
	hecURL      string
	hecToken    string
	aiURL       string
	maxQueue    int
	maxQueueB   int
	hecBackoff  time.Duration
	aiBackoff   time.Duration
	hecNextTry  time.Time
	aiNextTry   time.Time
	pendingSize int64
	stateDirty  bool
}

func main() {
	if err := os.MkdirAll(filepath.Dir(statePath), 0750); err != nil {
		log.Fatalf("create state directory: %v", err)
	}
	state, err := loadState(statePath)
	if err != nil {
		log.Fatalf("load shipper state: %v", err)
	}
	token := os.Getenv("SPLUNK_HEC_TOKEN")
	if token == "" {
		log.Fatal("SPLUNK_HEC_TOKEN must be set")
	}
	hecURL := strings.TrimRight(env("SPLUNK_HEC_URL", "https://splunk:8088/services/collector/event"), "/")
	aiURL := strings.TrimRight(env("AMM_AI_URL", "http://amm-ai:9200"), "/")
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: env("SPLUNK_HEC_SKIP_VERIFY", "true") == "true"},
			MaxIdleConns:    16, IdleConnTimeout: 30 * time.Second,
		},
	}
	s := &shipper{
		state: state, client: client, hecURL: hecURL, hecToken: token, aiURL: aiURL,
		maxQueue: maxQueueEvents, maxQueueB: maxQueueBytes,
		hecBackoff: time.Second, aiBackoff: time.Second,
	}
	s.pendingSize = pendingBytes(s.state.Pending)
	log.Printf("PBS-04 telemetry forwarder ready; sources in %s", logDir)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for range ticker.C {
		if err := s.readSources(); err != nil {
			log.Printf("read logs: %v", err)
		}
		s.flushPending()
		if s.stateDirty {
			if err := saveState(statePath, s.state); err != nil {
				log.Printf("persist state: %v", err)
			} else {
				s.stateDirty = false
			}
		}
	}
}

func loadState(path string) (persistentState, error) {
	state := persistentState{
		Cursors: make(map[string]cursor), Correlations: make(map[string]correlation),
		LastActors: make(map[string]actor), Pending: make([]pendingEvent, 0),
		ActorHistory: make(map[string][]actor),
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return state, err
	}
	if state.Cursors == nil {
		state.Cursors = make(map[string]cursor)
	}
	if state.Correlations == nil {
		state.Correlations = make(map[string]correlation)
	}
	if state.LastActors == nil {
		state.LastActors = make(map[string]actor)
	}
	if state.ActorHistory == nil {
		state.ActorHistory = make(map[string][]actor)
	}
	if state.Pending == nil {
		state.Pending = make([]pendingEvent, 0)
	}
	return state, nil
}

func saveState(path string, state persistentState) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	file, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return nil
}

func (s *shipper) readSources() error {
	sources := []sourceFile{
		{name: "edge_events.jsonl", sourcetype: "ammpot:edge"},
		{name: "conpot_events.jsonl", sourcetype: "ammpot:ics"},
		{name: "hmi_events.jsonl", sourcetype: "ammpot:hmi"},
		{name: "physics_events.jsonl", sourcetype: "ammpot:physics"},
	}
	for _, source := range sources {
		if err := s.readSource(source); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%s: %w", source.name, err)
		}
	}
	return nil
}

func (s *shipper) readSource(source sourceFile) error {
	path := filepath.Join(logDir, source.name)
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	inode := fileInode(info)
	position := s.state.Cursors[source.name]
	if position.Inode != inode || info.Size() < position.Offset {
		position = cursor{Inode: inode, Offset: 0}
	}
	if _, err := file.Seek(position.Offset, io.SeekStart); err != nil {
		return err
	}
	reader := bufio.NewReader(file)
	for {
		lineStart := position.Offset
		line, readErr := reader.ReadBytes('\n')
		if len(line) == 0 && readErr != nil {
			break
		}
		if readErr != nil && !bytes.HasSuffix(line, []byte{'\n'}) {
			break
		}
		lineLength := len(line)
		if len(s.state.Pending) >= s.maxQueue || s.pendingSize+int64(lineLength)+1024 > int64(s.maxQueueB) {
			log.Printf("persistent outbox at capacity; pausing %s at byte %d", source.name, lineStart)
			break
		}
		line = bytes.TrimSpace(line)
		if len(line) != 0 {
			item, err := s.prepareEvent(source, inode, lineStart, line)
			if err != nil {
				return err
			}
			s.state.Pending = append(s.state.Pending, item)
			encoded, _ := json.Marshal(item)
			s.pendingSize += int64(len(encoded))
		}
		position.Offset = lineStart + int64(lineLength)
		s.state.Cursors[source.name] = position
		s.stateDirty = true
		if readErr != nil {
			break
		}
	}
	return nil
}

func (s *shipper) prepareEvent(source sourceFile, inode uint64, offset int64, line []byte) (pendingEvent, error) {
	var event map[string]any
	if err := json.Unmarshal(line, &event); err != nil {
		raw := ftpPassPattern.ReplaceAllString(string(line), "${1}[REDACTED]")
		event = map[string]any{"event_type": "source_parse_error", "source": source.name, "raw": raw}
	}
	redactFTPPassword(event)
	sessionID := stringValue(event["edge_session_id"])
	if source.name == "edge_events.jsonl" {
		s.cacheEdge(event)
	}
	if source.name == "conpot_events.jsonl" {
		s.correlateConpot(event)
	}
	if source.name == "hmi_events.jsonl" {
		s.cacheHMIActor(event)
	}
	if source.name == "physics_events.jsonl" {
		s.correlatePhysics(event)
	}
	if sessionID == "" {
		sessionID = stringValue(event["edge_session_id"])
	}
	idSource := fmt.Sprintf("%s:%d:%d", source.name, inode, offset)
	id := sha256.Sum256([]byte(idSource))
	event["event_id"] = hex.EncodeToString(id[:])
	return pendingEvent{ID: hex.EncodeToString(id[:]), Source: source.name, Sourcetype: source.sourcetype, Event: event}, nil
}

func (s *shipper) cacheEdge(event map[string]any) {
	if stringValue(event["event_type"]) != "tcp_session_open" && stringValue(event["event_type"]) != "udp_session_open" {
		return
	}
	port := integerValue(event["backend_local_port"])
	sessionID := stringValue(event["edge_session_id"])
	if port < 1 || sessionID == "" {
		return
	}
	openedAt := eventTime(event)
	for key, item := range s.state.Correlations {
		if !item.OpenedAt.IsZero() && openedAt.Sub(item.OpenedAt) > 10*time.Minute {
			delete(s.state.Correlations, key)
		}
	}
	s.state.Correlations[strconv.Itoa(port)] = correlation{
		RealSrcIP:     stringValue(event["real_src_ip"]),
		EdgeSessionID: sessionID,
		OpenedAt:      openedAt,
	}
	s.stateDirty = true
}

func (s *shipper) correlateConpot(event map[string]any) {
	port := integerValue(event["src_port"])
	if port > 0 {
		if mapping, ok := s.state.Correlations[strconv.Itoa(port)]; ok {
			when := eventTime(event)
			age := when.Sub(mapping.OpenedAt)
			if mapping.OpenedAt.IsZero() || (age >= -5*time.Second && age <= 10*time.Minute) {
				event["real_src_ip"] = mapping.RealSrcIP
				event["edge_session_id"] = mapping.EdgeSessionID
				if strings.Contains(strings.ToLower(stringValue(event["protocol"])), "modbus") || strings.Contains(strings.ToLower(stringValue(event["protocol"])), "s7") {
					if eventLooksLikeWrite(event) && mapping.RealSrcIP != "" {
						protocol := strings.ToLower(stringValue(event["protocol"]))
						origin := protocol
						if strings.HasPrefix(strings.ToUpper(stringValue(event["event_type"])), "UMAS_") {
							origin = "umas"
						}
						s.rememberActor(origin, actor{RealSrcIP: mapping.RealSrcIP, EdgeSessionID: mapping.EdgeSessionID, Protocol: protocol, SeenAt: when})
					}
				}
			}
		}
	}
}

func (s *shipper) cacheHMIActor(event map[string]any) {
	if stringValue(event["event_type"]) != "control_change" {
		return
	}
	ip := stringValue(event["real_src_ip"])
	if ip != "" {
		s.rememberActor("hmi", actor{RealSrcIP: ip, EdgeSessionID: stringValue(event["edge_session_id"]), Protocol: "hmi", SeenAt: eventTime(event)})
	}
}

func (s *shipper) rememberActor(origin string, item actor) {
	if item.RealSrcIP == "" {
		return
	}
	if s.state.ActorHistory == nil {
		s.state.ActorHistory = make(map[string][]actor)
	}
	if s.state.LastActors == nil {
		s.state.LastActors = make(map[string]actor)
	}
	history := append(s.state.ActorHistory[origin], item)
	if len(history) > 32 {
		history = append([]actor(nil), history[len(history)-32:]...)
	}
	s.state.ActorHistory[origin] = history
	s.state.LastActors[origin] = item
	s.stateDirty = true
}

func (s *shipper) correlatePhysics(event map[string]any) {
	data, ok := event["data"].(map[string]any)
	if !ok {
		return
	}
	origin := strings.ToLower(stringValue(data["origin"]))
	if origin == "" {
		return
	}
	if origin == "modbus" {
		origin = "modbus"
	} else if origin == "s7comm" {
		origin = "s7comm"
	} else if origin == "hmi" {
		origin = "hmi"
	}
	when := eventTime(event)
	var selected actor
	var closestFuture actor
	for _, candidate := range s.state.ActorHistory[origin] {
		age := when.Sub(candidate.SeenAt)
		if age >= 0 && age <= 10*time.Minute && (selected.SeenAt.IsZero() || candidate.SeenAt.After(selected.SeenAt)) {
			selected = candidate
		} else if age < 0 && age >= -5*time.Second && (closestFuture.SeenAt.IsZero() || candidate.SeenAt.Before(closestFuture.SeenAt)) {
			closestFuture = candidate
		}
	}
	if selected.SeenAt.IsZero() {
		selected = closestFuture
	}
	if selected.SeenAt.IsZero() {
		if legacy, ok := s.state.LastActors[origin]; ok {
			age := when.Sub(legacy.SeenAt)
			if age >= -5*time.Second && age <= 10*time.Minute {
				selected = legacy
			}
		}
	}
	if !selected.SeenAt.IsZero() {
		event["real_src_ip"] = selected.RealSrcIP
		event["edge_session_id"] = selected.EdgeSessionID
		event["actor_protocol"] = selected.Protocol
		event["actor_seen_at"] = selected.SeenAt.UTC().Format(time.RFC3339Nano)
	}
}

func (s *shipper) flushPending() {
	if len(s.state.Pending) == 0 {
		return
	}
	now := time.Now()
	changed := false
	remaining := make([]pendingEvent, 0, len(s.state.Pending))
	for _, item := range s.state.Pending {
		if !item.HECDone && !now.Before(s.hecNextTry) {
			if err := s.sendHEC(item.Sourcetype, item.Source, item.Event); err != nil {
				log.Printf("HEC delivery will retry: %v", err)
				s.hecNextTry = time.Now().Add(s.hecBackoff)
				s.hecBackoff = min(s.hecBackoff*2, time.Minute)
			} else {
				item.HECDone = true
				s.hecBackoff, s.hecNextTry, changed = time.Second, time.Time{}, true
			}
		}
		if !item.AIIngested && item.Sourcetype != "ammpot:ai" {
			if isTelemetryPoll(item.Event) {
				item.AIIngested, item.AIOutputSent, changed = true, true, true
			} else if !time.Now().Before(s.aiNextTry) {
				analysis, err := s.sendAI(item.Event)
				if err != nil {
					log.Printf("AI delivery will retry: %v", err)
					s.aiNextTry = time.Now().Add(s.aiBackoff)
					s.aiBackoff = min(s.aiBackoff*2, time.Minute)
				} else {
					item.AIIngested = true
					item.AIOutput = analysis
					if !actionableAI(analysis) {
						item.AIOutputSent = true
					}
					s.aiBackoff, s.aiNextTry, changed = time.Second, time.Time{}, true
				}
			}
		}
		if item.Sourcetype == "ammpot:ai" {
			item.AIIngested = true
		}
		if item.AIOutput != nil && !item.AIOutputSent && !now.Before(s.hecNextTry) {
			item.AIOutput["event_id"] = item.ID + ":ai"
			if err := s.sendHEC("ammpot:ai", "amm-ai", item.AIOutput); err != nil {
				log.Printf("AI result HEC delivery will retry: %v", err)
				s.hecNextTry = time.Now().Add(s.hecBackoff)
				s.hecBackoff = min(s.hecBackoff*2, time.Minute)
			} else {
				item.AIOutputSent = true
				s.hecBackoff, s.hecNextTry, changed = time.Second, time.Time{}, true
			}
		}
		complete := item.HECDone && (item.Sourcetype == "ammpot:ai" || item.AIIngested) && (item.AIOutput == nil || item.AIOutputSent)
		if !complete {
			remaining = append(remaining, item)
		} else {
			changed = true
		}
	}
	if changed || len(remaining) != len(s.state.Pending) {
		s.state.Pending = remaining
		s.pendingSize = pendingBytes(remaining)
		s.stateDirty = true
		if err := saveState(statePath, s.state); err != nil {
			log.Printf("persist outbox progress: %v", err)
		}
		s.stateDirty = false
	}
}

func (s *shipper) sendHEC(sourcetype, source string, event map[string]any) error {
	envelope := map[string]any{
		"time": eventEpoch(event), "host": env("AMM_SENSOR_HOST", "amm-pot"),
		"source": source, "sourcetype": sourcetype, "index": "ammpot", "event": event,
	}
	data, err := json.Marshal(envelope)
	if err != nil {
		return err
	}
	request, err := http.NewRequest(http.MethodPost, s.hecURL, bytes.NewReader(data))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Splunk "+s.hecToken)
	request.Header.Set("Content-Type", "application/json")
	response, err := s.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("HEC status %d: %s", response.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (s *shipper) sendAI(event map[string]any) (map[string]any, error) {
	data, err := json.Marshal(event)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequest(http.MethodPost, s.aiURL+"/ingest", bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := s.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("AI status %d: %s", response.StatusCode, strings.TrimSpace(string(body)))
	}
	var result struct {
		Analysis map[string]any `json:"analysis"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}
	return result.Analysis, nil
}

func pendingBytes(items []pendingEvent) int64 {
	var total int64
	for _, item := range items {
		data, _ := json.Marshal(item)
		total += int64(len(data))
	}
	return total
}

func fileInode(info os.FileInfo) uint64 {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return stat.Ino
	}
	return 0
}

func eventTime(event map[string]any) time.Time {
	for _, key := range []string{"timestamp", "event_time", "session_time"} {
		if value := stringValue(event[key]); value != "" {
			if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
				return parsed
			}
		}
	}
	return time.Now().UTC()
}

func eventEpoch(event map[string]any) float64 {
	return float64(eventTime(event).UnixNano()) / float64(time.Second)
}

func eventLooksLikeWrite(event map[string]any) bool {
	if isWriteType(stringValue(event["event_type"])) || isWriteType(stringValue(event["type"])) {
		return true
	}
	var inspect func(any) bool
	inspect = func(value any) bool {
		switch typed := value.(type) {
		case map[string]any:
			for key, child := range typed {
				if strings.EqualFold(key, "function_code") || strings.EqualFold(key, "function") || strings.EqualFold(key, "fc") {
					code := integerValue(child)
					if code == 5 || code == 6 || code == 15 || code == 16 {
						return true
					}
				}
				if inspect(child) {
					return true
				}
			}
		case []any:
			for _, child := range typed {
				if inspect(child) {
					return true
				}
			}
		}
		return false
	}
	return inspect(event)
}

func isWriteType(value string) bool {
	switch strings.ToUpper(value) {
	case "WRITE", "WRITE_VAR", "PLC_STOP", "PLC_START", "UMAS_STOP", "UMAS_START", "CONTROL_CHANGE", "CONTROL_CHANGED", "SETPOINT_CHANGED", "PLC_CPU_STATE_CHANGE":
		return true
	default:
		return false
	}
}

func isTelemetryPoll(event map[string]any) bool {
	return stringValue(event["event_type"]) == "telemetry_poll" ||
		(stringValue(event["event_type"]) == "http_request" && stringValue(event["method"]) == "GET" && stringValue(event["path"]) == "/api/state" && integerValue(event["status"]) == 200)
}

func actionableAI(analysis map[string]any) bool {
	if analysis == nil {
		return false
	}
	if integerValue(analysis["risk_score"]) >= 20 {
		return true
	}
	return stringValue(analysis["predicted_attack_type"]) != "" && stringValue(analysis["predicted_attack_type"]) != "Normal_Plant_Baseline"
}

var ftpPassPattern = regexp.MustCompile(`(?i)(PASS[ \t]+)[^'"]+`)

func redactFTPPassword(event map[string]any) {
	if !strings.EqualFold(stringValue(event["protocol"]), "ftp") {
		return
	}
	request, ok := event["request"].(string)
	if !ok {
		return
	}
	event["request"] = ftpPassPattern.ReplaceAllString(request, "${1}[REDACTED]")
}

func integerValue(value any) int {
	switch typed := value.(type) {
	case float64:
		return int(typed)
	case int:
		return typed
	case json.Number:
		parsed, _ := typed.Int64()
		return int(parsed)
	case string:
		parsed, _ := strconv.Atoi(typed)
		return parsed
	default:
		return 0
	}
}

func stringValue(value any) string {
	if text, ok := value.(string); ok {
		return text
	}
	return ""
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
