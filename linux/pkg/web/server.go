package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/ashanews9776-eng/asha_scanner/linux/pkg/dns"
	"github.com/ashanews9776-eng/asha_scanner/linux/pkg/parser"
	"github.com/ashanews9776-eng/asha_scanner/linux/pkg/scanner"
	"github.com/ashanews9776-eng/asha_scanner/linux/pkg/vpn"
)

//go:embed html/index.html
var appHTML string

// Server coordinates the local web dashboard and native desktop UI.
type Server struct {
	port       int
	token      string
	engine     *scanner.Engine
	vpnMgr     *vpn.Manager
	lastState  scanner.ScanProgress
	results    []scanner.ScanResult
	isScanning bool
	cancelFn   context.CancelFunc
	mu         sync.Mutex
	tele       *Telemetry
	teleStop   chan struct{}
	connecting bool
}

// NewServer returns an initialized web server with a per-session CSRF token.
func NewServer(port int) *Server {
	tokBytes := make([]byte, 32)
	_, _ = rand.Read(tokBytes)
	return &Server{
		port:  port,
		token: hex.EncodeToString(tokBytes),
		tele:  NewTelemetry(vpn.DefaultTunDevice, vpn.DefaultSocksPort),
	}
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if !strings.HasPrefix(host, "127.0.0.1:") && !strings.HasPrefix(host, "localhost:") {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			if !strings.HasPrefix(origin, "http://127.0.0.1:") && !strings.HasPrefix(origin, "http://localhost:") {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		tok := r.Header.Get("X-Asha-Token")
		if len(tok) == 0 || subtle.ConstantTimeCompare([]byte(tok), []byte(s.token)) != 1 {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/scan/start", s.requireAuth(s.handleStartScan))
	mux.HandleFunc("/api/scan/status", s.requireAuth(s.handleScanStatus))
	mux.HandleFunc("/api/scan/stop", s.requireAuth(s.handleStopScan))
	mux.HandleFunc("/api/vpn/connect", s.requireAuth(s.handleVpnConnect))
	mux.HandleFunc("/api/vpn/disconnect", s.requireAuth(s.handleVpnDisconnect))
	mux.HandleFunc("/api/vpn/status", s.requireAuth(s.handleVpnStatus))
	mux.HandleFunc("/api/dns/test", s.requireAuth(s.handleDnsTest))
	mux.HandleFunc("/api/dns/apply", s.requireAuth(s.handleDnsApply))
	mux.HandleFunc("/api/export", s.requireAuth(s.handleExport))

	return mux
}

// Start launches the HTTP server listener.
func (s *Server) Start() error {
	addr := fmt.Sprintf("127.0.0.1:%d", s.port)
	// The telemetry sampler was constructed but never run, so ping, speed and
	// exit country stayed empty for the whole session.
	s.mu.Lock()
	if s.teleStop == nil {
		s.teleStop = make(chan struct{})
		go s.tele.Run(s.currentVpnStatus, s.teleStop)
	}
	s.mu.Unlock()
	return http.ListenAndServe(addr, s.routes())
}

// currentVpnStatus reports the live session's status for the telemetry loop.
func (s *Server) currentVpnStatus() string {
	s.mu.Lock()
	mgr := s.vpnMgr
	s.mu.Unlock()
	if mgr == nil {
		return string(vpn.StatusDisconnected)
	}
	st, _ := mgr.Status()
	return string(st)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	// The page embeds the session token, so serve it only under a loopback
	// Host — a DNS-rebinding page must not be able to read it.
	if !strings.HasPrefix(r.Host, "127.0.0.1:") && !strings.HasPrefix(r.Host, "localhost:") {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	html := strings.ReplaceAll(appHTML, "__ASHA_SESSION_TOKEN__", s.token)
	w.Write([]byte(html))
}

func (s *Server) handleStartScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Count       int      `json:"count"`
		Concurrency int      `json:"concurrency"`
		Mode        string   `json:"mode"`
		SpeedTest   bool     `json:"speedTest"`
		ProxyLink   string   `json:"proxyLink"`
		ExplicitIPs []string `json:"explicitIps"`
		Gentle      bool     `json:"gentle"`
		Fragment    bool     `json:"fragment"`
	}

	_ = json.NewDecoder(r.Body).Decode(&req)

	s.mu.Lock()
	if s.isScanning {
		s.mu.Unlock()
		http.Error(w, "Scan already in progress", http.StatusConflict)
		return
	}

	cfg := scanner.DefaultScanConfig()
	if req.Count > 0 {
		cfg.Count = req.Count
	}
	if req.Concurrency > 0 {
		cfg.Concurrency = req.Concurrency
	}
	if req.Mode != "" {
		cfg.Mode = scanner.ProbeMode(req.Mode)
	}
	cfg.SpeedTest = req.SpeedTest
	cfg.Gentle = req.Gentle
	cfg.ExplicitIPs = req.ExplicitIPs
	cfg.AntiDpi.Enabled = req.Fragment

	if req.ProxyLink != "" {
		if p, err := parser.Parse(req.ProxyLink); err == nil {
			cfg.Proxy = p
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	s.cancelFn = cancel
	s.isScanning = true
	s.engine = scanner.NewEngine(cfg)
	s.mu.Unlock()

	go func() {
		defer func() {
			s.mu.Lock()
			s.isScanning = false
			s.mu.Unlock()
		}()

		results, _ := s.engine.Scan(ctx, func(progress scanner.ScanProgress) {
			s.mu.Lock()
			s.lastState = progress
			s.mu.Unlock()
		})

		s.mu.Lock()
		s.results = results
		s.mu.Unlock()
	}()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "started"})
}

func (s *Server) handleScanStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	resp := map[string]interface{}{
		"isScanning": s.isScanning,
		"progress":   s.lastState,
		"results":    s.results,
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleStopScan(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.cancelFn != nil {
		s.cancelFn()
		s.isScanning = false
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "stopped"})
}

func (s *Server) handleVpnConnect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Protocol   string `json:"protocol"`
		CleanIP    string `json:"cleanIp"`
		ProxyLink  string `json:"proxyLink"`
		BypassIran bool   `json:"bypassIran"`
		KillSwitch bool   `json:"killSwitch"`
		// Aether v2.5.0 options (ignored by transports that cannot use them).
		HandshakeVia string `json:"handshakeVia"`
		Nat64        string `json:"nat64"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	// Connect runs for up to ~90s (first-run identity registration included),
	// so it must NOT run inside the request: the response returns immediately
	// with "connecting", and the 1.5s status poll drives the UI to its final
	// state. The mutex still serializes a second click.
	s.mu.Lock()
	if s.connecting {
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "connecting"})
		return
	}
	s.connecting = true

	opts := vpn.DefaultTunnelOptions()
	if req.Protocol != "" {
		opts.Protocol = req.Protocol
	}
	opts.CleanIP = req.CleanIP
	opts.BypassIran = req.BypassIran
	opts.KillSwitch = req.KillSwitch
	opts.HandshakeVia = req.HandshakeVia
	opts.Nat64 = req.Nat64
	if req.ProxyLink != "" {
		p, err := parser.Parse(req.ProxyLink)
		if err != nil {
			s.connecting = false
			s.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "error", "message": "Invalid config link: " + err.Error()})
			return
		}
		opts.Proxy = p
		if req.Protocol == "" {
			opts.Protocol = "custom"
		}
	}

	prevMgr := s.vpnMgr
	mgr := vpn.NewManager(opts)
	s.vpnMgr = mgr
	s.tele.Restart(mgr.SocksPort(), mgr.TunDeviceName())
	s.mu.Unlock()

	go func() {
		if prevMgr != nil {
			prevMgr.Disconnect()
		}
		err := mgr.Connect()
		s.mu.Lock()
		if s.vpnMgr == mgr {
			s.connecting = false
		}
		s.mu.Unlock()
		if err != nil {
			mgr.SetMessage(err.Error())
		}
	}()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "connecting"})
}

func (s *Server) handleVpnDisconnect(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	// Cancelling a connect-in-progress counts as a disconnect too: the
	// connect goroutine honours it at its next checkpoint.
	s.connecting = false
	mgr := s.vpnMgr
	s.mu.Unlock()

	if mgr != nil {
		mgr.Disconnect()
	}
	s.tele.Reset()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "disconnected"})
}

func (s *Server) handleVpnStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	mgr := s.vpnMgr
	s.mu.Unlock()

	status := vpn.StatusDisconnected
	durationSec := int64(0)
	msg := ""
	coreLog := ""
	if mgr != nil {
		st, dur := mgr.Status()
		status = st
		durationSec = int64(dur.Seconds())
		msg = mgr.MessageText()
		coreLog = mgr.CoreLogTail()
	}

	w.Header().Set("Content-Type", "application/json")
	pingMs, downBps, upBps, country := s.tele.Snapshot()
	if pingMs == 0 && status != "CONNECTED" {
		pingMs = 0
	}
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"status":      status,
		"durationSec": durationSec,
		"message":     msg,
		"coreLog":     coreLog,
		"version":     vpn.Version,
		"ping":        pingMs,
		"speedDown":   downBps,
		"speedUp":     upBps,
		"exitCountry": country,
	})
}

func (s *Server) handleDnsTest(w http.ResponseWriter, r *http.Request) {
	results := dns.TestAll()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(results)
}

func (s *Server) handleDnsApply(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP string `json:"ip"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	err := dns.ApplyDNS(req.IP, "8.8.8.8")

	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "error", "message": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "applied"})
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	s.mu.Lock()
	items := s.results
	s.mu.Unlock()

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	switch format {
	case "csv":
		w.Write([]byte(scanner.ExportCSV(items)))
	case "json":
		j, _ := scanner.ExportJSON(items)
		w.Write([]byte(j))
	case "ips":
		w.Write([]byte(scanner.ExportIPs(items)))
	default:
		w.Write([]byte(scanner.ExportIPs(items)))
	}
}
