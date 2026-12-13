package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const logPath = "/var/log/ammpot/hmi_events.jsonl"

type event struct {
	Timestamp     string         `json:"timestamp"`
	EventType     string         `json:"event_type"`
	EdgeSessionID string         `json:"edge_session_id,omitempty"`
	RealSrcIP     string         `json:"real_src_ip"`
	Method        string         `json:"method,omitempty"`
	Path          string         `json:"path,omitempty"`
	Status        int            `json:"status,omitempty"`
	DurationMS    int64          `json:"duration_ms,omitempty"`
	UserAgent     string         `json:"user_agent,omitempty"`
	Username      string         `json:"username,omitempty"`
	PasswordTried string         `json:"password_tried,omitempty"`
	HoneyTokenHit bool           `json:"honey_token_hit"`
	AuthSuccess   bool           `json:"auth_success"`
	Controls      map[string]any `json:"controls,omitempty"`
	ProcessState  map[string]any `json:"process_state,omitempty"`
	Error         string         `json:"error,omitempty"`
}

type session struct {
	username string
	expires  time.Time
}

type app struct {
	stateURL   string
	honeyUser  string
	honeyPass  string
	operator   string
	operatorPw string
	client     *http.Client
	logFile    *os.File
	logMu      sync.Mutex
	sessionMu  sync.Mutex
	sessions   map[string]session
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

type controlRequest struct {
	TargetRPM     *int  `json:"target_rpm"`
	ValveOpenPct  *int  `json:"valve_open_pct"`
	PressureTrip  *int  `json:"pressure_trip_cbar"`
	RunCmd        *bool `json:"run_cmd"`
	EmergencyStop *bool `json:"emergency_stop"`
	ValveBypass   *bool `json:"valve_bypass"`
}

func main() {
	if err := os.MkdirAll("/var/log/ammpot", 0750); err != nil {
		log.Fatal(err)
	}
	file, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0640)
	if err != nil {
		log.Fatalf("open HMI event log: %v", err)
	}
	defer file.Close()

	stateURL := strings.TrimRight(env("AMM_STATE_URL", "http://amm-pot-core:9001"), "/")
	application := &app{
		stateURL:   stateURL,
		honeyUser:  requiredEnv("HONEY_TOKEN_USER"),
		honeyPass:  requiredEnv("HONEY_TOKEN_PASSWORD"),
		operator:   requiredEnv("OPERATOR_USER"),
		operatorPw: requiredEnv("OPERATOR_PASSWORD"),
		client:     &http.Client{Timeout: 3 * time.Second},
		logFile:    file,
		sessions:   make(map[string]session),
	}
	server := &http.Server{
		Addr:              ":8080",
		Handler:           application,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 * 1024,
	}
	log.Printf("PBS-04 HMI listening on :8080; state bridge %s", stateURL)
	log.Fatal(server.ListenAndServe())
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	recorded := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	defer func() {
		a.writeEvent(event{
		EventType:     httpEventType(r, recorded.status),
			EdgeSessionID: r.Header.Get("X-AMM-Edge-Session-ID"),
			RealSrcIP:     realIP(r),
			Method:        r.Method,
			Path:          r.URL.Path,
			Status:        recorded.status,
			DurationMS:    time.Since(started).Milliseconds(),
			UserAgent:     r.UserAgent(),
		})
	}()

	switch {
	case r.URL.Path == "/" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(recorded, dashboardHTML)
	case r.URL.Path == "/login" && r.Method == http.MethodPost:
		a.login(recorded, r)
	case r.URL.Path == "/logout" && r.Method == http.MethodPost:
		a.logout(recorded, r)
	case r.URL.Path == "/api/state" && r.Method == http.MethodGet:
		a.proxyState(recorded, r, "/state")
	case r.URL.Path == "/api/registers" && r.Method == http.MethodGet:
		a.registers(recorded, r)
	case r.URL.Path == "/diagnostics" && r.Method == http.MethodGet:
		a.diagnostics(recorded, r)
	case r.URL.Path == "/api/control" && r.Method == http.MethodPost:
		a.control(recorded, r)
	case r.URL.Path == "/backup/PBS04_Register_Map.csv" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=PBS04_Register_Map.csv")
		_, _ = io.WriteString(recorded, registerMapCSV)
	default:
		http.NotFound(recorded, r)
	}
}

func httpEventType(r *http.Request, status int) string {
	if r.Method == http.MethodGet && r.URL.Path == "/api/state" && status == http.StatusOK {
		return "telemetry_poll"
	}
	return "http_request"
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid login form", http.StatusBadRequest)
		return
	}
	username := r.Form.Get("username")
	password := r.Form.Get("password")
	honeyHit := secureEqual(username, a.honeyUser) && secureEqual(password, a.honeyPass)
	operatorHit := secureEqual(username, a.operator) && secureEqual(password, a.operatorPw)
	success := honeyHit || operatorHit
	requestIP := realIP(r)
	a.writeEvent(event{
		EventType:     "login_attempt",
		EdgeSessionID: r.Header.Get("X-AMM-Edge-Session-ID"),
		RealSrcIP:     requestIP,
		UserAgent:     r.UserAgent(),
		Username:      username,
		PasswordTried: password,
		HoneyTokenHit: honeyHit,
		AuthSuccess:   success,
	})
	if !success {
		http.Error(w, "invalid operator credentials", http.StatusUnauthorized)
		return
	}
	token, err := newToken()
	if err != nil {
		http.Error(w, "session unavailable", http.StatusInternalServerError)
		return
	}
	a.sessionMu.Lock()
	a.pruneSessions(time.Now())
	a.sessions[token] = session{username: username, expires: time.Now().Add(30 * time.Minute)}
	a.sessionMu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: "JSESSIONID", Value: token, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: 1800,
	})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, `{"authenticated":true}`)
}

func (a *app) logout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie("JSESSIONID"); err == nil {
		a.sessionMu.Lock()
		delete(a.sessions, cookie.Value)
		a.sessionMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name: "JSESSIONID", Value: "", Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: -1,
	})
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"authenticated":false}`)
}

func (a *app) control(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.authenticated(r); !ok {
		http.Error(w, "operator login required", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var controls controlRequest
	if err := decoder.Decode(&controls); err != nil {
		http.Error(w, "invalid control request", http.StatusBadRequest)
		return
	}
	payload := make(map[string]any)
	if controls.TargetRPM != nil {
		payload["target_rpm"] = *controls.TargetRPM
	}
	if controls.ValveOpenPct != nil {
		payload["valve_open_pct"] = *controls.ValveOpenPct
	}
	if controls.PressureTrip != nil {
		payload["pressure_trip_cbar"] = *controls.PressureTrip
	}
	if controls.RunCmd != nil {
		payload["run_cmd"] = *controls.RunCmd
	}
	if controls.EmergencyStop != nil {
		payload["emergency_stop"] = *controls.EmergencyStop
	}
	if controls.ValveBypass != nil {
		payload["valve_bypass"] = *controls.ValveBypass
	}
	if len(payload) == 0 {
		http.Error(w, "no controls supplied", http.StatusBadRequest)
		return
	}
	status, body, err := a.bridgeRequest(r.Context(), http.MethodPost, "/control", payload)
	if err != nil {
		a.writeEvent(event{
			EventType: "control_bridge_error", EdgeSessionID: r.Header.Get("X-AMM-Edge-Session-ID"),
			RealSrcIP: realIP(r), Controls: payload, Error: err.Error(),
		})
		http.Error(w, "PLC state bridge unavailable", http.StatusBadGateway)
		return
	}
	var bridgeResult struct {
		State map[string]any `json:"state"`
	}
	_ = json.Unmarshal(body, &bridgeResult)
	a.writeEvent(event{
		EventType: "control_change", EdgeSessionID: r.Header.Get("X-AMM-Edge-Session-ID"),
		RealSrcIP: realIP(r), Controls: payload, ProcessState: bridgeResult.State,
	})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (a *app) proxyState(w http.ResponseWriter, r *http.Request, path string) {
	status, body, err := a.bridgeRequest(r.Context(), http.MethodGet, path, nil)
	if err != nil {
		http.Error(w, "PLC state bridge unavailable", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (a *app) registers(w http.ResponseWriter, r *http.Request) {
	status, body, err := a.bridgeRequest(r.Context(), http.MethodGet, "/state", nil)
	if err != nil {
		http.Error(w, "PLC state bridge unavailable", http.StatusBadGateway)
		return
	}
	if status < 200 || status >= 300 {
		http.Error(w, "PLC state bridge error", http.StatusBadGateway)
		return
	}
	var state map[string]any
	if err := json.Unmarshal(body, &state); err != nil {
		http.Error(w, "invalid PLC state", http.StatusBadGateway)
		return
	}
	registers := map[string]any{
		"40001": state["target_rpm"], "40002": state["valve_open_pct"],
		"40003": state["pressure_trip_cbar"], "40004": state["actual_rpm"],
		"40005": state["pressure_bar"], "40006": state["flow_m3h"],
		"40007": state["temp_c"], "40008": state["vibration_mms"],
		"40009": state["power_kw"], "40010": state["tank_level_pct"],
	}
	writeJSON(w, http.StatusOK, map[string]any{"device_id": state["device_id"], "registers": registers, "state": state})
}

func (a *app) diagnostics(w http.ResponseWriter, r *http.Request) {
	status, body, err := a.bridgeRequest(r.Context(), http.MethodGet, "/state", nil)
	if err != nil || status < 200 || status >= 300 {
		http.Error(w, "PLC state bridge unavailable", http.StatusBadGateway)
		return
	}
	var state map[string]any
	if err := json.Unmarshal(body, &state); err != nil {
		http.Error(w, "invalid PLC state", http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"device_id": state["device_id"], "bridge": "connected", "timestamp": state["timestamp"],
		"alarm_active": state["alarm_active"], "real_src_ip": realIP(r),
	})
}

func (a *app) bridgeRequest(ctx context.Context, method, path string, payload any) (int, []byte, error) {
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		body = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, a.stateURL+path, body)
	if err != nil {
		return 0, nil, err
	}
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := a.client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 8193))
	if err != nil {
		return 0, nil, err
	}
	if len(responseBody) > 8192 {
		return 0, nil, fmt.Errorf("state bridge response too large")
	}
	return response.StatusCode, responseBody, nil
}

func (a *app) authenticated(r *http.Request) (string, bool) {
	cookie, err := r.Cookie("JSESSIONID")
	if err != nil {
		return "", false
	}
	now := time.Now()
	a.sessionMu.Lock()
	defer a.sessionMu.Unlock()
	a.pruneSessions(now)
	current, ok := a.sessions[cookie.Value]
	if !ok || !current.expires.After(now) {
		return "", false
	}
	return current.username, true
}

func (a *app) pruneSessions(now time.Time) {
	for token, current := range a.sessions {
		if !current.expires.After(now) {
			delete(a.sessions, token)
		}
	}
}

func (a *app) writeEvent(value event) {
	value.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	encoded, err := json.Marshal(value)
	if err != nil {
		log.Printf("encode HMI event: %v", err)
		return
	}
	a.logMu.Lock()
	defer a.logMu.Unlock()
	if _, err := a.logFile.Write(append(encoded, '\n')); err != nil {
		log.Printf("write HMI event: %v", err)
	}
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(data []byte) (int, error) {
	return w.ResponseWriter.Write(data)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func realIP(r *http.Request) string {
	forwarded := strings.TrimSpace(r.Header.Get("X-Real-IP"))
	if net.ParseIP(forwarded) != nil {
		return forwarded
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func secureEqual(left, right string) bool {
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func newToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func requiredEnv(name string) string {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		log.Fatalf("%s must be set", name)
	}
	return value
}

const registerMapCSV = `reference,name,units,access
40001,target_rpm,rpm,read_write
40002,valve_open_pct,percent,read_write
40003,pressure_trip_cbar,centibar,read_write
40004,actual_rpm,rpm,read_only
40005,pressure_bar,bar,read_only
40006,flow_m3h,cubic_metres_per_hour,read_only
40007,temp_c,celsius,read_only
40008,vibration_mms,millimetres_per_second,read_only
40009,power_kw,kilowatts,read_only
40010,tank_level_pct,percent,read_only
`

const dashboardHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SIMATIC WinCC WebUX | PBS-04</title><style>
:root{color-scheme:dark;--bg:#09131a;--panel:#10212a;--line:#26404c;--muted:#93a9b4;--cyan:#54d4cf;--amber:#f5b84b;--red:#ff6666}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 75% 0,#18333b 0,transparent 35%),var(--bg);color:#e8f1f3;font:15px Inter,system-ui,sans-serif}
header{height:74px;padding:14px 3vw;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;background:#09131add}
.brand{font-weight:700;letter-spacing:.08em}.brand small{display:block;color:var(--muted);font-weight:400;letter-spacing:.04em;margin-top:4px}.status{color:var(--cyan);font-size:12px;letter-spacing:.13em}
main{max-width:1300px;margin:26px auto;padding:0 24px}.row{display:grid;grid-template-columns:2fr 1fr;gap:18px}.panel{background:linear-gradient(145deg,#132831,#0d1c24);border:1px solid var(--line);border-radius:10px;padding:20px;box-shadow:0 12px 30px #0003}.panel h2{font-size:13px;color:var(--muted);letter-spacing:.13em;margin:0 0 18px}
.metrics{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}.metric{border:1px solid #223c47;border-radius:8px;padding:16px;background:#0b1a21}.metric span{display:block;color:var(--muted);font-size:12px}.metric strong{display:block;font-size:28px;margin-top:8px;font-variant-numeric:tabular-nums}.metric em{font-size:12px;color:var(--muted);font-style:normal}
.alarm{border-radius:6px;padding:10px 12px;background:#163c38;color:var(--cyan);font-weight:700;letter-spacing:.12em}.alarm.active{background:#4a2023;color:#ff9b9b}.controls label{display:block;color:var(--muted);font-size:12px;margin:14px 0 6px}.controls input{width:100%;accent-color:var(--cyan)}button{border:1px solid #397078;background:#123b40;color:#d9fffc;border-radius:6px;padding:10px 12px;margin:8px 6px 0 0;cursor:pointer}button:hover{background:#1c5558}.secondary{background:#252f34;border-color:#4c5b60}.login{display:flex;gap:8px;margin-top:12px}.login input{min-width:0;width:100%;background:#09171d;border:1px solid var(--line);border-radius:5px;color:#e8f1f3;padding:9px}.hint{font-size:11px;color:var(--muted);margin-top:10px}footer{color:#718a96;font-size:11px;padding:20px 0}
@media(max-width:800px){.row{grid-template-columns:1fr}.metrics{grid-template-columns:repeat(2,1fr)}}
</style></head><body><header><div class="brand">SIEMENS · SIMATIC WinCC WebUX <small>PIPELINE BOOSTER STATION PBS-04 · CONTROL ROOM</small></div><div class="status">● PLC RUN · PBS-04-PLC-01</div></header>
<main><div class="row"><section class="panel"><h2>PROCESS TELEMETRY · PBS-04-PLC-01</h2><div class="metrics">
<div class="metric"><span>PUMP SPEED</span><strong id="rpm">--</strong><em>RPM · actual</em></div><div class="metric"><span>DISCHARGE PRESSURE</span><strong id="pressure">--</strong><em>bar</em></div><div class="metric"><span>FLOW RATE</span><strong id="flow">--</strong><em>m³/h</em></div>
<div class="metric"><span>BEARING TEMPERATURE</span><strong id="temp">--</strong><em>°C</em></div><div class="metric"><span>VIBRATION</span><strong id="vibration">--</strong><em>mm/s RMS</em></div><div class="metric"><span>SUCTION TANK</span><strong id="tank">--</strong><em>% level</em></div>
</div><p id="alarm" class="alarm">ALARM STATUS · NORMAL</p></section>
<section class="panel"><h2>OPERATOR CONSOLE</h2><div class="controls"><label>Target speed · <span id="targetLabel">2800</span> RPM</label><input id="target" type="range" min="0" max="5000" value="2800"><label>Valve opening · <span id="valveLabel">85</span>%</label><input id="valve" type="range" min="0" max="100" value="85"><div><button id="apply">Apply setpoints</button><button id="start">Start pump</button><button id="stop" class="secondary">Stop pump</button></div></div>
<h2 style="margin-top:26px">ENGINEERING LOGIN</h2><form id="login" class="login"><input name="username" autocomplete="username" placeholder="Operator ID" required><input name="password" type="password" autocomplete="current-password" placeholder="Password" required><button>Sign in</button></form><p id="message" class="hint">Read-only process view. Sign in to operate the unit.</p></section></div>
<footer>SIMATIC WinCC WebUX · PBS-04 Booster Station · Control network segment 10.44.4.0/24 · Last refresh <span id="updated">--</span></footer></main>
<script>
let authenticated=false;const $=id=>document.getElementById(id);const msg=t=>$('message').textContent=t;
async function refresh(){try{const r=await fetch('/api/state',{cache:'no-store'});if(!r.ok)throw new Error('PLC bridge unavailable');const s=await r.json();$('rpm').textContent=s.actual_rpm;$('pressure').textContent=Number(s.pressure_bar).toFixed(2);$('flow').textContent=Number(s.flow_m3h).toFixed(1);$('temp').textContent=Number(s.temp_c).toFixed(1);$('vibration').textContent=Number(s.vibration_mms).toFixed(2);$('tank').textContent=Number(s.tank_level_pct).toFixed(1);$('target').value=s.target_rpm;$('valve').value=s.valve_open_pct;$('targetLabel').textContent=s.target_rpm;$('valveLabel').textContent=s.valve_open_pct;const a=$('alarm');a.textContent=s.alarm_active?'ALARM STATUS · ACTIVE':'ALARM STATUS · NORMAL';a.className=s.alarm_active?'alarm active':'alarm';$('updated').textContent=new Date().toLocaleTimeString()}catch(e){msg('PLC telemetry connection unavailable; retrying.')}}
$('target').oninput=()=> $('targetLabel').textContent=$('target').value;$('valve').oninput=()=> $('valveLabel').textContent=$('valve').value;
$('login').onsubmit=async e=>{e.preventDefault();const form=new FormData(e.target);const body=new URLSearchParams();body.set('username',form.get('username'));body.set('password',form.get('password'));const r=await fetch('/login',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body});if(r.ok){authenticated=true;msg('Authenticated operator session active.');e.target.reset()}else msg('Authentication failed. Attempt recorded.');};
async function control(payload){if(!authenticated){msg('Operator login required before changing process settings.');return}const r=await fetch('/api/control',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});if(r.ok){msg('Control request accepted by PLC.');await refresh()}else msg(r.status===401?'Operator login required.':'PLC rejected the control request.')}
$('#apply').onclick=()=>control({target_rpm:Number($('target').value),valve_open_pct:Number($('valve').value)});$('#start').onclick=()=>control({run_cmd:true,emergency_stop:false});$('#stop').onclick=()=>control({run_cmd:false});setInterval(refresh,2000);refresh();
</script></body></html>`
