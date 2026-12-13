package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	logPath          = "/var/log/ammpot/edge_events.jsonl"
	maxPayloadSample = 256
	maxSessionTime   = 10 * time.Minute
	limiterMaxIPs    = 10000
)

type event struct {
	Timestamp        string `json:"timestamp"`
	EventType        string `json:"event_type"`
	EdgeSessionID    string `json:"edge_session_id"`
	RealSrcIP        string `json:"real_src_ip"`
	RealSrcPort      int    `json:"real_src_port"`
	Backend          string `json:"backend,omitempty"`
	BackendLocalPort int    `json:"backend_local_port,omitempty"`
	ListenPort       int    `json:"listen_port,omitempty"`
	BytesIn          int64  `json:"bytes_in,omitempty"`
	BytesOut         int64  `json:"bytes_out,omitempty"`
	DurationMS       int64  `json:"duration_ms,omitempty"`
	FirstPayloadHex  string `json:"first_payload_hex,omitempty"`
	Reason           string `json:"reason,omitempty"`
	UserAgent        string `json:"user_agent,omitempty"`
	HTTPMethod       string `json:"http_method,omitempty"`
	HTTPPath         string `json:"http_path,omitempty"`
	HTTPStatus       int    `json:"http_status,omitempty"`
}

type route struct {
	listenPort int
	backend    string
}

type ipState struct {
	tokens   float64
	updated  time.Time
	lastSeen time.Time
	active   int
}

type limiter struct {
	mu        sync.Mutex
	clients   map[string]*ipState
	maxActive int
	rate      float64
	burst     float64
}

type eventWriter struct {
	mu   sync.Mutex
	file *os.File
}

type payloadTap struct {
	mu      sync.Mutex
	bytes   []byte
	counted int64
	onFirst func([]byte)
}

type countingReader struct {
	reader io.Reader
	count  *int64
	tap    *payloadTap
}

type countingWriter struct {
	writer io.Writer
	count  *int64
}

var (
	writer      *eventWriter
	clients     *limiter
	ftpPublicIP string
)

func main() {
	var err error
	writer, err = newEventWriter(logPath)
	if err != nil {
		log.Fatalf("open event log: %v", err)
	}
	defer writer.close()

	maxActive := envInt("MAX_CONNECTIONS_PER_IP", 16, 1, 10000)
	rate := envFloat("RATE_LIMIT_PER_SEC", 10, 0.1, 100000)
	burst := envFloat("RATE_LIMIT_BURST", 20, 1, 100000)
	clients = &limiter{
		clients:   make(map[string]*ipState),
		maxActive: maxActive,
		rate:      rate,
		burst:     burst,
	}

	routes, err := parseRoutes(os.Getenv("EDGE_TCP_ROUTES"))
	if err != nil {
		log.Fatalf("EDGE_TCP_ROUTES: %v", err)
	}
	if len(routes) == 0 {
		log.Fatal("EDGE_TCP_ROUTES must define at least one TCP route")
	}
	udpRoutes, err := parseRoutes(os.Getenv("EDGE_UDP_ROUTES"))
	if err != nil {
		log.Fatalf("EDGE_UDP_ROUTES: %v", err)
	}
	publicIP := net.ParseIP(env("EDGE_FTP_PUBLIC_IP", "127.0.0.1")).To4()
	if publicIP == nil {
		log.Fatal("EDGE_FTP_PUBLIC_IP must be an IPv4 address")
	}
	ftpPublicIP = publicIP.String()

	for _, configured := range routes {
		r := configured
		go serveTCP(r)
	}
	for _, configured := range udpRoutes {
		r := configured
		go serveUDP(r)
	}
	if target := strings.TrimSpace(os.Getenv("EDGE_HTTP_TARGET")); target != "" {
		go func() {
			if err := serveHTTP(target); err != nil {
				log.Fatalf("HTTP gateway: %v", err)
			}
		}()
	}
	log.Printf("PBS-04 gateway ready: %d TCP and %d UDP routes; rate %.1f/s burst %.0f; cap %d/IP",
		len(routes), len(udpRoutes), rate, burst, maxActive)
	select {}
}

func parseRoutes(raw string) ([]route, error) {
	var routes []route
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		parts := strings.SplitN(item, "=", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("route %q must be PORT=HOST:PORT", item)
		}
		backend := strings.TrimSpace(parts[1])
		backendHost, backendPorts, err := net.SplitHostPort(backend)
		if err != nil {
			return nil, fmt.Errorf("invalid backend in %q: %w", item, err)
		}
		listenStart, listenEnd, err := parsePortRange(parts[0])
		if err != nil {
			return nil, fmt.Errorf("invalid listen port in %q: %w", item, err)
		}
		backendStart, backendEnd, err := parsePortRange(backendPorts)
		if err != nil {
			return nil, fmt.Errorf("invalid backend port in %q: %w", item, err)
		}
		if listenEnd-listenStart != backendEnd-backendStart {
			return nil, fmt.Errorf("port ranges in %q must have equal lengths", item)
		}
		for offset := 0; offset <= listenEnd-listenStart; offset++ {
			routes = append(routes, route{
				listenPort: listenStart + offset,
				backend:    net.JoinHostPort(backendHost, strconv.Itoa(backendStart+offset)),
			})
		}
	}
	return routes, nil
}

func parsePortRange(value string) (int, int, error) {
	parts := strings.Split(strings.TrimSpace(value), "-")
	if len(parts) < 1 || len(parts) > 2 {
		return 0, 0, fmt.Errorf("expected PORT or PORT-PORT")
	}
	start, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || start < 1 || start > 65535 {
		return 0, 0, fmt.Errorf("port is out of range")
	}
	end := start
	if len(parts) == 2 {
		end, err = strconv.Atoi(strings.TrimSpace(parts[1]))
		if err != nil || end < start || end > 65535 {
			return 0, 0, fmt.Errorf("port range is invalid")
		}
	}
	return start, end, nil
}

func serveTCP(r route) {
	address := net.JoinHostPort("0.0.0.0", strconv.Itoa(r.listenPort))
	listener, err := net.Listen("tcp", address)
	if err != nil {
		log.Fatalf("listen %s: %v", address, err)
	}
	log.Printf("TCP gateway listening on %s -> %s", address, r.backend)
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Printf("accept %s: %v", address, err)
			continue
		}
		go handleTCP(conn, r)
	}
}

func serveUDP(r route) {
	address := net.JoinHostPort("0.0.0.0", strconv.Itoa(r.listenPort))
	packetConn, err := net.ListenPacket("udp", address)
	if err != nil {
		log.Fatalf("listen UDP %s: %v", address, err)
	}
	listener, ok := packetConn.(*net.UDPConn)
	if !ok {
		log.Fatalf("UDP listener %s has unexpected type", address)
	}
	log.Printf("UDP gateway listening on %s -> %s", address, r.backend)
	buffer := make([]byte, 65535)
	for {
		n, clientAddr, readErr := listener.ReadFromUDP(buffer)
		if readErr != nil {
			log.Printf("read UDP %s: %v", address, readErr)
			continue
		}
		payload := append([]byte(nil), buffer[:n]...)
		go handleUDP(listener, clientAddr, payload, r)
	}
}

func handleUDP(listener *net.UDPConn, clientAddr *net.UDPAddr, payload []byte, r route) {
	started := time.Now()
	clientIP := clientAddr.IP.String()
	sessionID := newSessionID()
	if ok, reason := clients.begin(clientIP); !ok {
		writeEvent(event{EventType: "rate_limited", EdgeSessionID: sessionID,
			RealSrcIP: clientIP, RealSrcPort: clientAddr.Port, ListenPort: r.listenPort, Reason: reason})
		return
	}
	defer clients.end(clientIP)
	backendAddress, err := net.ResolveUDPAddr("udp", r.backend)
	if err != nil {
		writeEvent(event{EventType: "backend_connect_failed", EdgeSessionID: sessionID,
			RealSrcIP: clientIP, RealSrcPort: clientAddr.Port, ListenPort: r.listenPort, Backend: r.backend,
			DurationMS: time.Since(started).Milliseconds(), Reason: err.Error()})
		return
	}
	backend, err := net.DialUDP("udp", nil, backendAddress)
	if err != nil {
		writeEvent(event{EventType: "backend_connect_failed", EdgeSessionID: sessionID,
			RealSrcIP: clientIP, RealSrcPort: clientAddr.Port, ListenPort: r.listenPort, Backend: r.backend,
			DurationMS: time.Since(started).Milliseconds(), Reason: err.Error()})
		return
	}
	defer backend.Close()
	backendLocalPort := backend.LocalAddr().(*net.UDPAddr).Port
	writeEvent(event{EventType: "udp_session_open", EdgeSessionID: sessionID, RealSrcIP: clientIP,
		RealSrcPort: clientAddr.Port, Backend: r.backend, BackendLocalPort: backendLocalPort,
		ListenPort: r.listenPort, BytesIn: int64(len(payload))})
	first := payload
	if len(first) > maxPayloadSample {
		first = first[:maxPayloadSample]
	}
	writeEvent(event{EventType: "udp_first_payload", EdgeSessionID: sessionID, RealSrcIP: clientIP,
		RealSrcPort: clientAddr.Port, Backend: r.backend, BackendLocalPort: backendLocalPort,
		ListenPort: r.listenPort, FirstPayloadHex: hex.EncodeToString(first), BytesIn: int64(len(payload))})
	_, err = backend.Write(payload)
	if err != nil {
		writeEvent(event{EventType: "udp_session_close", EdgeSessionID: sessionID, RealSrcIP: clientIP,
			RealSrcPort: clientAddr.Port, Backend: r.backend, BackendLocalPort: backendLocalPort,
			ListenPort: r.listenPort, BytesIn: int64(len(payload)), DurationMS: time.Since(started).Milliseconds(), Reason: err.Error()})
		return
	}
	_ = backend.SetReadDeadline(time.Now().Add(3 * time.Second))
	response := make([]byte, 65535)
	n, err := backend.Read(response)
	bytesOut := 0
	reason := "response_received"
	if err == nil {
		bytesOut, err = listener.WriteToUDP(response[:n], clientAddr)
		if err != nil {
			reason = err.Error()
		}
	} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		reason = "backend_timeout"
	} else {
		reason = err.Error()
	}
	writeEvent(event{EventType: "udp_session_close", EdgeSessionID: sessionID, RealSrcIP: clientIP,
		RealSrcPort: clientAddr.Port, Backend: r.backend, BackendLocalPort: backendLocalPort,
		ListenPort: r.listenPort, BytesIn: int64(len(payload)), BytesOut: int64(bytesOut),
		DurationMS: time.Since(started).Milliseconds(), Reason: reason})
}

func handleTCP(client net.Conn, r route) {
	start := time.Now()
	clientIP, clientPort := remoteAddress(client.RemoteAddr())
	sessionID := newSessionID()
	if ok, reason := clients.begin(clientIP); !ok {
		writeEvent(event{
			EventType:     "rate_limited",
			EdgeSessionID: sessionID,
			RealSrcIP:     clientIP,
			RealSrcPort:   clientPort,
			ListenPort:    r.listenPort,
			Reason:        reason,
		})
		client.Close()
		return
	}
	defer clients.end(clientIP)
	defer client.Close()

	backend, err := net.DialTimeout("tcp", r.backend, 3*time.Second)
	if err != nil {
		writeEvent(event{
			EventType:     "backend_connect_failed",
			EdgeSessionID: sessionID,
			RealSrcIP:     clientIP,
			RealSrcPort:   clientPort,
			Backend:       r.backend,
			ListenPort:    r.listenPort,
			DurationMS:    time.Since(start).Milliseconds(),
			Reason:        err.Error(),
		})
		return
	}
	defer backend.Close()
	backendLocalPort := 0
	if local, ok := backend.LocalAddr().(*net.TCPAddr); ok {
		backendLocalPort = local.Port
	}

	// Publish the join key before proxying. Conpot can log the backend
	// connection immediately, before this session eventually closes.
	writeEvent(event{
		Timestamp:        time.Now().UTC().Format(time.RFC3339Nano),
		EventType:        "tcp_session_open",
		EdgeSessionID:    sessionID,
		RealSrcIP:        clientIP,
		RealSrcPort:      clientPort,
		Backend:          r.backend,
		BackendLocalPort: backendLocalPort,
		ListenPort:       r.listenPort,
	})

	_ = client.SetDeadline(time.Now().Add(maxSessionTime))
	_ = backend.SetDeadline(time.Now().Add(maxSessionTime))
	var bytesIn int64
	var bytesOut int64
	tap := &payloadTap{onFirst: func(payload []byte) {
		writeEvent(event{
			EventType: "tcp_first_payload", EdgeSessionID: sessionID,
			RealSrcIP: clientIP, RealSrcPort: clientPort, Backend: r.backend,
			BackendLocalPort: backendLocalPort, ListenPort: r.listenPort,
			FirstPayloadHex: hex.EncodeToString(payload), BytesIn: int64(len(payload)),
		})
	}}
	done := make(chan string, 2)
	go func() {
		_, copyErr := io.Copy(backend, &countingReader{reader: client, count: &bytesIn, tap: tap})
		if tcp, ok := backend.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		done <- closeReason(copyErr)
	}()
	go func() {
		var copyErr error
		responseWriter := &countingWriter{writer: client, count: &bytesOut}
		if r.listenPort == 2121 {
			_, copyErr = copyFTPReplies(responseWriter, backend)
		} else {
			_, copyErr = io.Copy(responseWriter, backend)
		}
		if tcp, ok := client.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		done <- closeReason(copyErr)
	}()
	reason := <-done
	_ = client.Close()
	_ = backend.Close()
	otherReason := <-done
	if reason == "peer_closed" {
		reason = otherReason
	}

	writeEvent(event{
		EventType:        "tcp_session_close",
		EdgeSessionID:    sessionID,
		RealSrcIP:        clientIP,
		RealSrcPort:      clientPort,
		Backend:          r.backend,
		BackendLocalPort: backendLocalPort,
		ListenPort:       r.listenPort,
		BytesIn:          atomic.LoadInt64(&bytesIn),
		BytesOut:         atomic.LoadInt64(&bytesOut),
		DurationMS:       time.Since(start).Milliseconds(),
		FirstPayloadHex:  tap.hex(),
		Reason:           reason,
	})
}

func copyFTPReplies(destination io.Writer, source io.Reader) (int64, error) {
	reader := bufio.NewReader(source)
	var total int64
	for {
		line, readErr := reader.ReadString('\n')
		if len(line) > 0 {
			line = rewritePassiveAddress(line, ftpPublicIP)
			written, writeErr := io.WriteString(destination, line)
			total += int64(written)
			if writeErr != nil {
				return total, writeErr
			}
			if written != len(line) {
				return total, io.ErrShortWrite
			}
		}
		if readErr != nil {
			return total, readErr
		}
	}
}

func rewritePassiveAddress(line, publicIP string) string {
	if !strings.HasPrefix(line, "227 ") {
		return line
	}
	start := strings.IndexByte(line, '(')
	end := strings.IndexByte(line, ')')
	if start < 0 || end <= start {
		return line
	}
	parts := strings.Split(line[start+1:end], ",")
	address := strings.Split(publicIP, ".")
	if len(parts) != 6 || len(address) != 4 {
		return line
	}
	copy(parts[:4], address)
	return line[:start+1] + strings.Join(parts, ",") + line[end:]
}

func closeReason(err error) string {
	if err == nil {
		return "peer_closed"
	}
	if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		return "session_timeout"
	}
	if strings.Contains(strings.ToLower(err.Error()), "use of closed network connection") {
		return "peer_closed"
	}
	return err.Error()
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if n > 0 {
		atomic.AddInt64(r.count, int64(n))
		r.tap.add(p[:n])
	}
	return n, err
}

func (w *countingWriter) Write(p []byte) (int, error) {
	n, err := w.writer.Write(p)
	if n > 0 {
		atomic.AddInt64(w.count, int64(n))
	}
	return n, err
}

func (t *payloadTap) add(p []byte) {
	t.mu.Lock()
	if len(t.bytes) >= maxPayloadSample {
		t.mu.Unlock()
		return
	}
	first := len(t.bytes) == 0
	remaining := maxPayloadSample - len(t.bytes)
	if len(p) > remaining {
		p = p[:remaining]
	}
	t.bytes = append(t.bytes, p...)
	var firstPayload []byte
	if first {
		firstPayload = append([]byte(nil), t.bytes...)
	}
	onFirst := t.onFirst
	t.mu.Unlock()
	if first && onFirst != nil {
		onFirst(firstPayload)
	}
}

func (t *payloadTap) hex() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return hex.EncodeToString(t.bytes)
}

func serveHTTP(target string) error {
	parsed, err := url.Parse(target)
	if err != nil {
		return err
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("HTTP target must be an absolute http(s) URL")
	}
	proxy := httputil.NewSingleHostReverseProxy(parsed)
	originalDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		ip, _ := clientIPFromRemote(req.RemoteAddr)
		originalDirector(req)
		req.Header.Set("X-Real-IP", ip)
		req.Header.Set("X-Forwarded-For", ip)
	}
	server := &http.Server{
		Addr:              ":8080",
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handleHTTP(proxy, w, r) }),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 * 1024,
	}
	log.Printf("HTTP gateway listening on :8080 -> %s", parsed.String())
	return server.ListenAndServe()
}

func handleHTTP(proxy *httputil.ReverseProxy, w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	clientIP, clientPort := remoteAddressString(r.RemoteAddr)
	sessionID := newSessionID()
	if ok, reason := clients.begin(clientIP); !ok {
		writeEvent(event{
			EventType:     "rate_limited",
			EdgeSessionID: sessionID,
			RealSrcIP:     clientIP,
			RealSrcPort:   clientPort,
			ListenPort:    8080,
			Reason:        reason,
			HTTPMethod:    r.Method,
			HTTPPath:      r.URL.Path,
		})
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	defer clients.end(clientIP)

	tap := &payloadTap{}
	r.Header.Set("X-AMM-Edge-Session-ID", sessionID)
	if r.Body != nil {
		r.Body = &tapReadCloser{ReadCloser: r.Body, tap: tap}
	}
	countingResponse := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	proxy.ServeHTTP(countingResponse, r)
	writeEvent(event{
		EventType:       "http_request",
		EdgeSessionID:   sessionID,
		RealSrcIP:       clientIP,
		RealSrcPort:     clientPort,
		ListenPort:      8080,
		BytesIn:         atomic.LoadInt64(&tap.counted),
		BytesOut:        countingResponse.bytes,
		DurationMS:      time.Since(start).Milliseconds(),
		FirstPayloadHex: tap.hex(),
		UserAgent:       r.UserAgent(),
		HTTPMethod:      r.Method,
		HTTPPath:        r.URL.Path,
		HTTPStatus:      countingResponse.status,
	})
}

type tapReadCloser struct {
	io.ReadCloser
	tap *payloadTap
}

func (r *tapReadCloser) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if n > 0 {
		r.tap.add(p[:n])
		atomic.AddInt64(&r.tap.counted, int64(n))
	}
	return n, err
}

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

func (w *statusWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (l *limiter) begin(ip string) (bool, string) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	state := l.clients[ip]
	if state == nil {
		l.prune(now)
		if len(l.clients) >= limiterMaxIPs {
			return false, "limiter_capacity"
		}
		state = &ipState{tokens: l.burst, updated: now, lastSeen: now}
		l.clients[ip] = state
	}
	elapsed := now.Sub(state.updated).Seconds()
	state.tokens += elapsed * l.rate
	if state.tokens > l.burst {
		state.tokens = l.burst
	}
	state.updated = now
	state.lastSeen = now
	if state.active >= l.maxActive {
		return false, "per_ip_concurrency_cap"
	}
	if state.tokens < 1 {
		return false, "per_ip_rate_limit"
	}
	state.tokens--
	state.active++
	return true, ""
}

func (l *limiter) end(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if state := l.clients[ip]; state != nil && state.active > 0 {
		state.active--
		state.lastSeen = time.Now()
	}
}

func (l *limiter) prune(now time.Time) {
	for ip, state := range l.clients {
		if state.active == 0 && now.Sub(state.lastSeen) > 10*time.Minute {
			delete(l.clients, ip)
		}
	}
}

func newEventWriter(path string) (*eventWriter, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0640)
	if err != nil {
		return nil, err
	}
	return &eventWriter{file: file}, nil
}

func (w *eventWriter) write(e event) {
	if e.Timestamp == "" {
		e.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	data, err := json.Marshal(e)
	if err != nil {
		log.Printf("encode edge event: %v", err)
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, err := w.file.Write(append(data, '\n')); err != nil {
		log.Printf("write edge event: %v", err)
	}
}

func (w *eventWriter) close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.file.Close()
}

func writeEvent(e event) {
	if writer != nil {
		writer.write(e)
	}
}

func remoteAddress(addr net.Addr) (string, int) {
	if tcp, ok := addr.(*net.TCPAddr); ok {
		return tcp.IP.String(), tcp.Port
	}
	return remoteAddressString(addr.String())
}

func remoteAddressString(value string) (string, int) {
	host, portText, err := net.SplitHostPort(value)
	if err != nil {
		return value, 0
	}
	port, _ := strconv.Atoi(portText)
	return host, port
}

func clientIPFromRemote(remote string) (string, int) {
	return remoteAddressString(remote)
}

func newSessionID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("fallback-%d-%d", time.Now().UnixNano(), atomic.AddInt64(&fallbackID, 1))
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

var fallbackID int64

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func envInt(name string, fallback, minimum, maximum int) int {
	value, err := strconv.Atoi(os.Getenv(name))
	if err != nil {
		return fallback
	}
	if value < minimum {
		return minimum
	}
	if value > maximum {
		return maximum
	}
	return value
}

func envFloat(name string, fallback, minimum, maximum float64) float64 {
	value, err := strconv.ParseFloat(os.Getenv(name), 64)
	if err != nil {
		return fallback
	}
	if value < minimum {
		return minimum
	}
	if value > maximum {
		return maximum
	}
	return value
}
