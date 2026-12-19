package vpn

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/ashanews9776-eng/asha_scanner/linux/pkg/parser"
)

// TunnelStatus tracks active connection states.
type TunnelStatus string

const (
	StatusDisconnected TunnelStatus = "DISCONNECTED"
	StatusConnecting   TunnelStatus = "CONNECTING"
	StatusConnected    TunnelStatus = "CONNECTED"
	StatusError        TunnelStatus = "ERROR"
)

// TunnelOptions configures the VPN setup.
type TunnelOptions struct {
	Protocol      string // pow | aether24 | masque | wom | wireguard | gool | psiphon | tor | shard | custom
	CleanIP       string
	Proxy         *parser.ProxyConfig
	BypassIran    bool
	KillSwitch    bool
	TunDevice     string
	SocksPort     int
	HttpPort      int
	SystemVpnMode bool
	// HandshakeVia is Aether v2.5's --handshake-via: a two-letter region
	// (Psiphon is started there) or a socks5:// / http:// proxy. The HTTP/3
	// handshake goes through it, then the flow migrates to this line, so the
	// exit stays in that country at full speed. MASQUE-family only.
	HandshakeVia string
	// Nat64 is Aether v2.5's --nat64 for WOM/gool: auto, off, NL, GB, FI,
	// US, a list such as "NL,GB", or /96 prefixes. It picks the exit country.
	Nat64 string
}

// DefaultTunnelOptions creates default settings.
func DefaultTunnelOptions() TunnelOptions {
	return TunnelOptions{
		Protocol:      "pow",
		BypassIran:    true,
		KillSwitch:    false,
		TunDevice:     DefaultTunDevice,
		SocksPort:     10808,
		HttpPort:      10809,
		SystemVpnMode: true,
	}
}

// Manager orchestrates process spawning and Linux network routing.
type Manager struct {
	opts       TunnelOptions
	status     TunnelStatus
	activeCmd  *exec.Cmd
	activeDone chan error
	tun2socks  *exec.Cmd
	tunDone    chan error
	ks         KillSwitch
	gwInfo     *DefaultGatewayInfo
	configFile string
	// What setupSystemRouting actually created, so teardown undoes exactly
	// that and nothing else.
	tunUp         bool
	routesUp      bool
	bypassApplied bool
	gnomeProxySet bool
	mu            sync.Mutex
	startTime     time.Time
	Message       string
	// last 20 lines of the aether core's output, for honest error reports.
	coreOutput []string
}

// NewManager creates a VPN session controller.
func NewManager(opts TunnelOptions) *Manager {
	if opts.Protocol == "" {
		opts.Protocol = "pow"
	}
	if opts.TunDevice == "" {
		opts.TunDevice = DefaultTunDevice
	}
	if opts.SocksPort == 0 {
		opts.SocksPort = 10808
	}
	if opts.HttpPort == 0 {
		opts.HttpPort = 10809
	}
	return &Manager{
		opts:   opts,
		status: StatusDisconnected,
	}
}

// Status returns current state and elapsed connection duration.
func (m *Manager) Status() (TunnelStatus, time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	duration := time.Duration(0)
	if m.status == StatusConnected {
		duration = time.Since(m.startTime)
	}
	return m.status, duration
}

// SocksPort exposes the active local SOCKS port for telemetry probes.
// The aether-family backends serve on their own fixed port (10822), not the
// generic option value — telemetry must probe whichever is actually live.
func (m *Manager) SocksPort() int {
	if m.isAetherProtocol(m.opts.Protocol) {
		return 10822
	}
	return m.opts.SocksPort
}

// TunDeviceName exposes the active TUN device for traffic counters.
func (m *Manager) TunDeviceName() string {
	return m.opts.TunDevice
}

// FindBinary searches for an executable in standard local and system paths.
func FindBinary(name string) string {
	execPath, err := os.Executable()
	execDir := ""
	if err == nil {
		execDir = filepath.Dir(execPath)
	}

	candidates := []string{
		filepath.Join(execDir, "bin", name),
		filepath.Join(execDir, "bin", "pt", name), // bundled pluggable transports
		filepath.Join(execDir, "pt", name),
		filepath.Join(execDir, name),
		filepath.Join("linux/bin", name),
		filepath.Join("linux/bin/pt", name),
		filepath.Join("./bin", name),
		filepath.Join("./bin/pt", name),
		filepath.Join("./", name),
		filepath.Join("/usr/local/bin", name),
		filepath.Join("/usr/local/bin/pt", name),
		filepath.Join("/usr/bin", name),
	}

	for _, c := range candidates {
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() && (fi.Mode()&0111 != 0) {
			return c
		}
	}

	if p, err := exec.LookPath(name); err == nil {
		return p
	}

	return ""
}

// Connect initiates the VPN tunnel.
func (m *Manager) Connect() error {
	// The lock only guards STATUS transitions. The long network operations
	// below (registration, tunnel-up polls, privileged helper calls) run
	// UNLOCKED — holding it here would freeze Status(), which the UI polls
	// every 1.5s, and make the whole app appear hung while connecting.
	m.mu.Lock()
	if m.status == StatusConnected || m.status == StatusConnecting {
		m.mu.Unlock()
		return fmt.Errorf("VPN tunnel already active")
	}

	m.status = StatusConnecting
	m.mu.Unlock()

	// 1. Detect default gateway for routing
	gw, _ := DetectDefaultGateway()
	m.mu.Lock()
	m.gwInfo = gw
	m.mu.Unlock()

	// A disconnect racing this connect is honoured at every checkpoint below.
	checkCancelled := func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.status == StatusDisconnected
	}

	socksTargetPort := m.opts.SocksPort
	isAetherFamily := m.isAetherProtocol(m.opts.Protocol)

	if isAetherFamily {
		// Launch Aether CLI Core
		aetherBin := FindBinary("aether")
		if aetherBin == "" {
			m.setStatus(StatusError)
			return fmt.Errorf("aether binary not found. Please run: cd linux && make build")
		}

		socksTargetPort = 10822
		proto := strings.ToLower(m.opts.Protocol)

		// Persistent identity location — /tmp is wiped on reboot, which would
		// force re-registration on every boot.
		configDir, cfgErr := os.UserConfigDir()
		if cfgErr != nil || configDir == "" {
			configDir = filepath.Join(os.Getenv("HOME"), ".local", "share")
		}
		configDir = filepath.Join(configDir, "asha-scanner")
		_ = os.MkdirAll(configDir, 0o700)
		idFile := filepath.Join(configDir, "uac-pow.toml")

		// ── Per-transport CLI mapping (Aether v2.5.0 flags) ───────────────
		// tun2socks always dials socksTargetPort (10822); each transport is
		// arranged so its EXIT proxy listens there:
		//   pow      → psiphon chain served on --psiphon-bind 10822; the
		//              warp-side proxy moves to 10823 to free the port
		//   psiphon  → --psiphon-only: the --bind proxy IS plain psiphon
		//   tor      → --tor-only: the --bind proxy IS plain tor
		//   else     → the tunnel proxy on --bind
		warpBind := fmt.Sprintf("127.0.0.1:%d", socksTargetPort+1)
		args := []string{
			"--bind", fmt.Sprintf("127.0.0.1:%d", socksTargetPort),
			"--config", idFile,
			"--log-level", "warning",
			"--scan", "balanced",
			// Iran resets a whole ClientHello whose SNI ends in
			// cloudflareclient.com — fragmentation fixes both the h2 transport
			// and the WARP API registration, whatever the transport. The
			// post-quantum-first groups mirror the PattNG registration set.
			"--fragment",
			"--tls-groups", "X25519MLKEM768:X25519:P-256:P-384",
		}

		switch proto {
		case "pow", "aether24":
			// Asha PoW = warp → psiphon chain in ONE process (the core does
			// the chain internally; no separate outer-leg plumbing needed).
			// --wg makes the tunnel hop classic WireGuard on the uac-pow
			// identity, matching the Android PoW implementation.
			args = append(args, "--wg", "--psiphon",
				"--bind", warpBind,
				"--psiphon-bind", fmt.Sprintf("127.0.0.1:%d", socksTargetPort))
		case "psiphon":
			args = append(args, "--psiphon-only")
		case "tor":
			args = append(args, "--tor-only")
		case "masque":
			args = append(args, "--masque")
		case "wireguard", "wg":
			args = append(args, "--wg")
		case "gool":
			args = append(args, "--gool")
		case "mim":
			args = append(args, "--mim")
		case "wom":
			// WOM = wg over masque = gool in the CLI's terms.
			args = append(args, "--gool")
		default:
			args = append(args, "--masque")
		}

		// Bundled helper binaries: the core searches next to itself, ./pt and
		// PATH — the explicit flag beats all three whatever the layout.
		if psiphonBin := FindBinary("psiphon-tunnel-core"); psiphonBin != "" &&
			(proto == "pow" || proto == "aether24" || proto == "psiphon") {
			args = append(args, "--psiphon-bin", psiphonBin,
				"--psiphon-dir", filepath.Join(configDir, "psiphon"))
		}
		// Aether v2.5.0: foreign exit via an HTTP/3 handshake helper, and the
		// NAT64 country for WOM/gool. Only for the transports that accept them
		// — the CLI refuses to start on a flag it cannot use.
		if via := NormalizeHandshakeVia(m.opts.HandshakeVia); via != "" && handshakeViaProto(proto) {
			args = append(args, "--handshake-via", via)
			if !strings.Contains(via, "://") {
				// A region starts psiphon-tunnel-core; its default port 1821
				// may be taken, so give it a free one, and its own data dir.
				if psiphonBin := FindBinary("psiphon-tunnel-core"); psiphonBin != "" {
					args = append(args, "--psiphon-bin", psiphonBin)
				}
				args = append(args, "--psiphon-dir", filepath.Join(configDir, "psiphon"))
				if port := freeLoopbackPort(); port > 0 {
					args = append(args, "--psiphon-bind", fmt.Sprintf("127.0.0.1:%d", port))
				}
			}
		}
		if n := NormalizeNat64(m.opts.Nat64); n != "" && n != "auto" && (proto == "wom" || proto == "gool") {
			args = append(args, "--nat64", n)
		}
		if proto == "tor" {
			if lyrebirdBin := FindBinary("lyrebird"); lyrebirdBin != "" {
				args = append(args, "--tor-pt", "lyrebird="+lyrebirdBin)
			}
			args = append(args, "--tor-dir", filepath.Join(configDir, "tor"))
		}

		// ── WARP peer selection (tunnel transports only) ───────────────────
		// The core scans ~297 gateways and picks the best endpoint —
		// a scanned clean HTTPS IP is NOT a WARP UDP endpoint and would break
		// the handshake. Only pass --peer when CleanIP is a genuine
		// WARP-range endpoint, and never for the tunnel-less modes.
		peer := m.opts.CleanIP
		if peer != "" {
			if !strings.Contains(peer, ":") {
				peer += ":2408"
			}
			if err := validatePeer(peer); err != nil {
				m.setStatus(StatusError)
				return fmt.Errorf("invalid clean IP: %w", err)
			}
			if !isWarpPeerEndpoint(peer) {
				peer = "" // not a WARP endpoint — drop it, the core scans
			}
		}
		switch proto {
		case "pow", "aether24", "wireguard", "wg", "masque", "gool", "mim", "wom":
			if peer != "" {
				args = append(args, "--peer", peer)
			}
		}

		// Core-side DNS: keeps domain resolution inside the tunnel even when
		// the system resolver path is unreliable (see route-up DNS handling).
		args = append(args, "--dns", "1.1.1.1,8.8.8.8")

		// #nosec G204 — bundled binary, args built internally (peer whitelisted)
		// Args[0] is the program name; without it "--bind" was swallowed.
		cmd := &exec.Cmd{Path: aetherBin, Args: append([]string{aetherBin}, args...)}
		// Capture the core's output: when the tunnel never comes up (a failed
		// registration, a refused peer), the reason is in these lines and
		// nowhere else — without them the error report is empty.
		pipe, perr := cmd.StdoutPipe()
		if perr == nil {
			cmd.Stderr = cmd.Stdout
			go func() {
				sc := bufio.NewScanner(pipe)
				sc.Buffer(make([]byte, 16*1024), 64*1024)
				for sc.Scan() {
					line := strings.TrimSpace(sc.Text())
					if line == "" {
						continue
					}
					m.mu.Lock()
					m.coreOutput = append(m.coreOutput, line)
					if len(m.coreOutput) > 20 {
						m.coreOutput = m.coreOutput[len(m.coreOutput)-20:]
					}
					m.mu.Unlock()
				}
			}()
		}

		if err := cmd.Start(); err != nil {
			m.setStatus(StatusError)
			return fmt.Errorf("failed to start aether core: %w", err)
		}
		doneCh := make(chan error, 1)
		go func() { doneCh <- cmd.Wait() }()
		m.mu.Lock()
		m.activeCmd = cmd
		m.activeDone = doneCh
		m.mu.Unlock()

	} else if strings.EqualFold(m.opts.Protocol, "shard") {
		m.setStatus(StatusError)
		return fmt.Errorf("SHARD is not available in the Linux edition yet — use Custom Proxy with a VLESS/Trojan link, or Asha PoW")
	} else {
		// Launch Xray Core for VLESS / Trojan / Custom Proxy
		xrayBin := FindBinary("xray")
		if xrayBin == "" {
			m.setStatus(StatusError)
			return fmt.Errorf("xray binary not found. Please run: cd linux && make build")
		}

		cfgPath, err := m.writeXrayConfig()
		if err != nil {
			m.setStatus(StatusError)
			return fmt.Errorf("xray config generation failed: %w", err)
		}
		m.mu.Lock()
		m.configFile = cfgPath
		m.mu.Unlock()

		// #nosec G204 — bundled binary, config written internally
		cmd := &exec.Cmd{Path: xrayBin, Args: []string{xrayBin, "run", "-c", cfgPath}}
		if err := cmd.Start(); err != nil {
			m.setStatus(StatusError)
			return fmt.Errorf("failed to start xray process: %w", err)
		}
		doneCh := make(chan error, 1)
		go func() { doneCh <- cmd.Wait() }()
		m.mu.Lock()
		m.activeCmd = cmd
		m.activeDone = doneCh
		m.mu.Unlock()
	}

	// Verify that the local proxy backend is actively responding. This result
	// is load-bearing: a dead SOCKS backend plus TUN routes equals a total
	// system blackout with a green CONNECTED UI — the worst failure shape.
	// The core's own last output lines are reported so the user sees WHY.
	// Aether opens its SOCKS listener only after registration + gateway scan
	// (see the deadline below); xray binds instantly. In both cases the wait
	// continues while the process is alive and bails out early if it dies.
	socksReady := false
	// Aether-family transports open their SOCKS listener only AFTER
	// registration + gateway scan; --scan balanced runs with a 120s budget,
	// so the wait must cover registration (tens of seconds on a filtered
	// carrier) plus the whole scan. 45s killed working connects mid-scan —
	// the exact "stuck at connecting" report. Xray opens instantly.
	probeDeadline := time.Now().Add(45 * time.Second)
	if isAetherFamily {
		probeDeadline = time.Now().Add(170 * time.Second)
	}
	m.mu.Lock()
	coreDone := m.activeDone
	m.mu.Unlock()
	for time.Now().Before(probeDeadline) {
		if checkCancelled() {
			break
		}
		if probeSocks5Once(socksTargetPort) {
			socksReady = true
			break
		}
		if coreDone == nil {
			break
		}
		select {
		case <-coreDone:
			// Core exited immediately (reaped by Wait goroutine — no zombie!).
			coreDone = nil
		default:
		}
		if coreDone == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if checkCancelled() {
		m.cleanupProcesses()
		return nil
	}
	if !socksReady {
		m.mu.Lock()
		tail := strings.Join(m.coreOutput, " | ")
		m.mu.Unlock()
		m.setStatus(StatusError)
		m.cleanupProcesses()
		if tail != "" {
			return fmt.Errorf("VPN core did not come up: %s", tail)
		}
		return fmt.Errorf("VPN core did not come up — registration may be blocked; try Psiphon/SHARD first")
	}

	// ── Wait until the tunnel PROVABLY carries traffic ──────────────────
	// A fresh identity file means the core must REGISTER first, which on a
	// filtered carrier can take tens of seconds. Routing system traffic into
	// the TUN before that moment is exactly the "CONNECTED but nothing works"
	// defect: every packet blackholes inside a half-born tunnel.
	m.mu.Lock()
	m.Message = "Establishing tunnel…"
	m.mu.Unlock()
	if !tunnelUpThroughSocks(socksTargetPort, 75*time.Second, checkCancelled) {
		m.mu.Lock()
		cancelled := m.status == StatusDisconnected
		tail := strings.Join(m.coreOutput, " | ")
		m.mu.Unlock()
		if cancelled {
			m.cleanupProcesses()
			return nil
		}
		m.setStatus(StatusError)
		m.cleanupProcesses()
		if tail != "" {
			return fmt.Errorf("tunnel did not carry traffic: %s", tail)
		}
		return fmt.Errorf("tunnel did not carry traffic — registration may be blocked; try another protocol")
	}
	m.mu.Lock()
	m.Message = "Tunnel established — routing…"
	m.mu.Unlock()

	if checkCancelled() {
		m.cleanupProcesses()
		return nil
	}

	// 3. Configure Network Routing (TUN vs Desktop System Proxy)
	proxyIP := routableProxyIP(m.opts)
	tunConfigured := false
	if m.opts.SystemVpnMode {
		tunConfigured = m.setupSystemRouting(socksTargetPort, proxyIP, checkCancelled)
	}

	// A disconnect that landed while routing was being built must win: undo
	// whatever this goroutine managed to set up and report nothing.
	if checkCancelled() {
		m.teardownSystemRouting(proxyIP)
		m.cleanupProcesses()
		return nil
	}

	// Graceful fallback: If TUN interface creation was not authorized, enable GNOME Desktop System Proxy!
	if !tunConfigured {
		// Only xray exposes an HTTP inbound. The aether family serves SOCKS
		// alone, so pointing GNOME's HTTP/HTTPS proxy at the xray port would
		// send browsers to a port nothing listens on.
		httpPort := m.opts.HttpPort
		if isAetherFamily {
			httpPort = 0
		}
		gnomeErr := SetGnomeProxy(socksTargetPort, httpPort)
		m.mu.Lock()
		m.opts.SystemVpnMode = false
		m.gnomeProxySet = gnomeErr == nil
		if gnomeErr == nil {
			m.Message = fmt.Sprintf("Connected (GNOME Desktop System Proxy on 127.0.0.1:%d)", socksTargetPort)
		} else {
			m.Message = fmt.Sprintf("Connected (SOCKS5 proxy on 127.0.0.1:%d — set it in your apps)", socksTargetPort)
		}
		m.mu.Unlock()
	} else {
		m.mu.Lock()
		m.Message = "Connected (Whole-Device TUN Mode)"
		m.mu.Unlock()
	}

	m.mu.Lock()
	if m.status == StatusDisconnected {
		// Disconnected between the check above and here.
		m.mu.Unlock()
		m.teardownSystemRouting(proxyIP)
		m.cleanupProcesses()
		return nil
	}
	m.status = StatusConnected
	m.startTime = time.Now()
	m.mu.Unlock()
	return nil
}

// routableProxyIP is the address pinned via the physical gateway so the core's
// own connection to its server never loops back into the TUN.
func routableProxyIP(opts TunnelOptions) string {
	proxyIP := opts.CleanIP
	if proxyIP == "" && opts.Proxy != nil {
		proxyIP = opts.Proxy.Address
	}
	if host, _, err := net.SplitHostPort(proxyIP); err == nil {
		proxyIP = host
	}
	return proxyIP
}

// setupSystemRouting brings up asha0 + tun2socks + routes (+ Iran bypass and
// kill switch when requested) and proves the chain end to end. Every piece it
// manages to create is recorded on the manager, so teardownSystemRouting can
// undo exactly that — including the kill switch when the proof fails and the
// session falls back to the desktop proxy (previously the firewall stayed up
// after disconnect and cut the machine off).
func (m *Manager) setupSystemRouting(socksPort int, proxyIP string, cancelled func() bool) bool {
	if cancelled() {
		return false
	}
	if err := runHelperBounded(90*time.Second, "tun-up", m.opts.TunDevice, "10.0.0.2/24", userOwner()); err != nil {
		return false
	}
	m.mu.Lock()
	m.tunUp = true
	m.mu.Unlock()

	tun2socksBin := FindBinary("tun2socks")
	if tun2socksBin == "" || cancelled() {
		m.teardownSystemRouting(proxyIP)
		return false
	}
	tunArgs := []string{
		tun2socksBin,
		"-device", m.opts.TunDevice,
		"-proxy", fmt.Sprintf("socks5://127.0.0.1:%d", socksPort),
		"-loglevel", "warn",
	}
	// #nosec G204 — bundled binary, internal args
	tCmd := &exec.Cmd{Path: tun2socksBin, Args: tunArgs}
	if err := tCmd.Start(); err != nil {
		m.teardownSystemRouting(proxyIP)
		return false
	}
	tDone := make(chan error, 1)
	go func() { tDone <- tCmd.Wait() }()
	m.mu.Lock()
	m.tun2socks = tCmd
	m.tunDone = tDone
	m.mu.Unlock()
	// Start() only proves the process spawned. Give it a moment, then confirm
	// it is STILL alive — a tun2socks that died at TUN-attach turns the /1
	// routes into a total system blackout while the UI shows CONNECTED.
	select {
	case <-tDone:
		m.teardownSystemRouting(proxyIP)
		return false
	case <-time.After(900 * time.Millisecond):
	}
	if cancelled() {
		m.teardownSystemRouting(proxyIP)
		return false
	}

	if err := runHelperBounded(120*time.Second, "route-up", m.opts.TunDevice, proxyIP, gwIP(m.gwInfo), gwDev(m.gwInfo)); err != nil {
		// Without the /1 routes there is no VPN at all — saying TUN Mode here
		// would be a lie. Tear the half-setup down and fall back.
		m.teardownSystemRouting(proxyIP)
		return false
	}
	m.mu.Lock()
	m.routesUp = true
	m.mu.Unlock()

	if m.opts.BypassIran && m.gwInfo != nil && !cancelled() {
		_ = boundedCall(45*time.Second, "iran-bypass", func() error {
			n, err := ApplyIranBypassRoutes(m.gwInfo)
			if err == nil && n > 0 {
				m.mu.Lock()
				m.bypassApplied = true
				m.mu.Unlock()
			}
			return err
		})
	}
	if m.opts.KillSwitch && !cancelled() {
		_ = boundedCall(45*time.Second, "killswitch", func() error { return m.ks.Enable(proxyIP, m.opts.TunDevice) })
	}

	// ── End-to-end proof ─────────────────────────────────────
	// The routes claim every packet enters asha0, but only a real dial from
	// THIS process (whose traffic follows the system table) proves the whole
	// chain works: TUN → tun2socks → core → exit. If the proof fails, the
	// honest outcome is to tear the TUN down (kill switch included) and fall
	// back to the desktop proxy — never a green CONNECTED over a blackholed
	// system.
	verified := false
	for attempt := 0; attempt < 2 && !verified && !cancelled(); attempt++ {
		conn, derr := net.DialTimeout("tcp", "1.1.1.1:443", 5*time.Second)
		if derr != nil {
			time.Sleep(1200 * time.Millisecond)
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: false, ServerName: "1.1.1.1"})
		herr := tlsConn.Handshake()
		_ = tlsConn.Close()
		if herr == nil {
			verified = true
		} else {
			time.Sleep(800 * time.Millisecond)
		}
	}
	if !verified {
		m.teardownSystemRouting(proxyIP)
		m.mu.Lock()
		m.Message = "TUN routing failed verification — fell back to Desktop System Proxy"
		m.mu.Unlock()
		return false
	}
	return true
}

// teardownSystemRouting undoes whatever setupSystemRouting created, in reverse
// order. Safe to call repeatedly and from a concurrent Disconnect: each piece
// is claimed under the lock exactly once.
func (m *Manager) teardownSystemRouting(proxyIP string) {
	m.mu.Lock()
	bypass := m.bypassApplied
	routes := m.routesUp
	tunUp := m.tunUp
	t2s := m.tun2socks
	tDone := m.tunDone
	m.bypassApplied, m.routesUp, m.tunUp, m.tun2socks, m.tunDone = false, false, false, nil, nil
	m.mu.Unlock()

	// Unconditional: Disable is a no-op unless Enable succeeded, and the
	// firewall must never outlive the session that installed it.
	_ = boundedCall(30*time.Second, "killswitch-off", func() error { m.ks.Disable(); return nil })
	if bypass {
		_ = boundedCall(30*time.Second, "iran-bypass-down", func() error { RemoveIranBypassRoutes(); return nil })
	}
	if routes {
		_ = runHelperBounded(30*time.Second, "route-down", m.opts.TunDevice, proxyIP)
	}
	killAndWait(t2s, tDone)
	if tunUp {
		_ = runHelperBounded(30*time.Second, "tun-down", m.opts.TunDevice)
	}
}

// setStatus records a status transition, except that a user's Disconnect is
// final: a connect that fails after it must not resurrect an ERROR state.
func (m *Manager) setStatus(st TunnelStatus) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.status == StatusDisconnected && st == StatusError {
		return
	}
	m.status = st
}

// isAetherProtocol routes protocols to the Aether CLI backend. Everything
// NOT listed here (shard, custom proxy) goes to the xray backend. Psiphon,
// tor and mim MUST be listed — otherwise they fall into the xray branch and
// become a blackhole, the exact "green UI, no traffic" defect.
func (m *Manager) isAetherProtocol(p string) bool {
	switch strings.ToLower(p) {
	case "pow", "aether24", "masque", "wom", "wireguard", "wg",
		"gool", "mim", "psiphon", "tor":
		return true
	default:
		return false
	}
}

// validatePeer rejects endpoint strings that carry anything beyond a
// host:port pair. exec.Command passes arguments without a shell, but the
// validation keeps hostile values out of the core's config surface anyway.
// warpPeerCIDRs are the WARP UDP endpoint ranges (mirrors the helper's
// CF_WARP_CIDRS — a scanned HTTPS edge IP is not a WARP endpoint).
var warpPeerCIDRs = []string{
	"162.159.192.0/24", "162.159.193.0/24", "162.159.195.0/24",
	"188.114.96.0/24", "188.114.97.0/24", "188.114.98.0/24", "188.114.99.0/24",
}

// isWarpPeerEndpoint reports whether host (IP[:port]) is inside a WARP
// endpoint range, i.e. a valid --peer target for the WireGuard transport.
func isWarpPeerEndpoint(peer string) bool {
	host := peer
	if h, _, err := net.SplitHostPort(peer); err == nil {
		host = h
	}
	ip := net.ParseIP(strings.Split(host, "%")[0])
	if ip == nil || ip.To4() == nil {
		return false
	}
	v4 := ip.To4()
	for _, cidr := range warpPeerCIDRs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if network.Contains(v4) {
			return true
		}
	}
	return false
}

func validatePeer(peer string) error {
	if peer == "" {
		return nil
	}
	if len(peer) > 253 {
		return fmt.Errorf("peer endpoint too long")
	}
	for _, r := range peer {
		ok := r == '.' || r == ':' || (r >= '0' && r <= '9') ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '-'
		if !ok {
			return fmt.Errorf("peer endpoint contains an invalid character %q", r)
		}
	}
	return nil
}

// gwIP/gwDev safely unwrap the detected default-gateway info.
func gwIP(gw *DefaultGatewayInfo) string {
	if gw == nil {
		return ""
	}
	return gw.Gateway
}

func gwDev(gw *DefaultGatewayInfo) string {
	if gw == nil {
		return ""
	}
	return gw.Device
}

// userOwner resolves the desktop user so the unprivileged UI process may
// attach to the TUN device.
func userOwner() string {
	user := os.Getenv("USER")
	if user == "" {
		user = os.Getenv("LOGNAME")
	}
	return user
}

// SetMessage records a progress/failure line shown by the status endpoint.
func (m *Manager) SetMessage(text string) {
	m.mu.Lock()
	m.Message = text
	m.mu.Unlock()
}

// MessageText returns the latest status message safely under lock.
func (m *Manager) MessageText() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.Message
}

// CoreLogTail returns the last lines of the active core's output — surfaced
// through /api/vpn/status so the UI (and support) can see exactly where a
// connect attempt is, instead of guessing.
func (m *Manager) CoreLogTail() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.coreOutput) == 0 {
		return ""
	}
	return m.coreOutput[len(m.coreOutput)-1]
}

// boundedCall runs a Go function with a hard deadline. Used for helpers that
// internally shell out to pkexec/sudo — a dialog nobody answers must delay
// the connect, never hang it forever.
func boundedCall(timeout time.Duration, name string, fn func() error) error {
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(timeout):
		return fmt.Errorf("%s timed out after %s", name, timeout)
	}
}

// runHelperBounded runs a privileged helper action with a hard deadline.
// A pkexec dialog nobody answers must delay the connect attempt — never hang
// it forever (Connect holds the status mutex the UI polls).
func runHelperBounded(timeout time.Duration, args ...string) error {
	done := make(chan error, 1)
	go func() { done <- executeHelper(args...) }()
	select {
	case err := <-done:
		return err
	case <-time.After(timeout):
		return fmt.Errorf("network helper timed out after %s", timeout)
	}
}

// Disconnect gracefully tears down the VPN tunnel.
func (m *Manager) Disconnect() {
	// Mark the session over FIRST and release the lock: a Connect still in
	// flight checks this status at every step and tears down whatever it
	// builds afterwards, and Status() stays responsive during the teardown
	// (the privileged helper calls below can take seconds each).
	m.mu.Lock()
	if m.status == StatusDisconnected {
		m.mu.Unlock()
		return
	}
	m.status = StatusDisconnected
	proxyIP := routableProxyIP(m.opts)
	gnome := m.gnomeProxySet
	m.gnomeProxySet = false
	m.mu.Unlock()

	// Always: setupSystemRouting records exactly what it created, so this is
	// correct for full TUN mode, a TUN attempt that fell back to the desktop
	// proxy (whose kill switch previously survived disconnect), and a connect
	// that never got that far.
	m.teardownSystemRouting(proxyIP)
	if gnome {
		ResetGnomeProxy()
	}

	m.cleanupProcesses()
	m.mu.Lock()
	if m.configFile != "" {
		_ = os.Remove(m.configFile)
		m.configFile = ""
	}
	m.mu.Unlock()
}

func (m *Manager) cleanupProcesses() {
	m.mu.Lock()
	t2s, tDone := m.tun2socks, m.tunDone
	core, cDone := m.activeCmd, m.activeDone
	m.tun2socks, m.tunDone = nil, nil
	m.activeCmd, m.activeDone = nil, nil
	m.mu.Unlock()
	killAndWait(t2s, tDone)
	killAndWait(core, cDone)
}

func killAndWait(c *exec.Cmd, done chan error) {
	if c == nil || c.Process == nil {
		return
	}
	_ = c.Process.Kill()
	if done != nil {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	} else {
		_, _ = c.Process.Wait()
	}
}

// writeXrayConfig creates an Xray JSON configuration.
func (m *Manager) writeXrayConfig() (string, error) {
	tempDir := os.TempDir()
	cfgFile := filepath.Join(tempDir, fmt.Sprintf("asha-xray-%d.json", time.Now().UnixNano()))

	targetIP := m.opts.CleanIP
	targetPort := 443
	var proxyCfg *parser.ProxyConfig
	if m.opts.Proxy != nil {
		proxyCfg = m.opts.Proxy
		if targetIP == "" {
			targetIP = proxyCfg.Address
		}
		targetPort = proxyCfg.Port
	}

	if proxyCfg == nil {
		// There is no usable "clean IP only" xray session: without a real
		// VLESS/Trojan config the outbound would be a placeholder UUID that
		// can never authenticate.
		return "", fmt.Errorf("a VLESS or Trojan config link is required for this protocol")
	}

	if targetIP == "" {
		targetIP = "104.16.1.1"
	}

	configMap := map[string]interface{}{
		"log": map[string]interface{}{
			"loglevel": "warning",
		},
		"inbounds": []map[string]interface{}{
			{
				"tag":      "socks-in",
				"port":     m.opts.SocksPort,
				"listen":   "127.0.0.1",
				"protocol": "socks",
				"settings": map[string]interface{}{
					"udp": true,
				},
			},
			{
				"tag":      "http-in",
				"port":     m.opts.HttpPort,
				"listen":   "127.0.0.1",
				"protocol": "http",
			},
		},
		"outbounds": []map[string]interface{}{
			{
				"tag":      "proxy",
				"protocol": "vless",
				"settings": map[string]interface{}{
					"vnext": []map[string]interface{}{
						{
							"address": targetIP,
							"port":    targetPort,
							"users": []map[string]interface{}{
								{
									"id":         "00000000-0000-0000-0000-000000000000",
									"encryption": "none",
								},
							},
						},
					},
				},
				"streamSettings": map[string]interface{}{
					"network":  "ws",
					"security": "tls",
					"tlsSettings": map[string]interface{}{
						"serverName": "speed.cloudflare.com",
					},
				},
			},
			{
				"tag":      "direct",
				"protocol": "freedom",
			},
		},
	}

	if proxyCfg != nil {
		outbound := configMap["outbounds"].([]map[string]interface{})[0]
		outbound["protocol"] = string(proxyCfg.Protocol)
		isTcp := proxyCfg.Network == "" || strings.EqualFold(proxyCfg.Network, "tcp")
		isTlsOrReality := strings.EqualFold(proxyCfg.Security, "tls") || strings.EqualFold(proxyCfg.Security, "reality")
		if proxyCfg.Protocol == parser.ProtocolVless {
			user := map[string]interface{}{
				"id":         proxyCfg.UUID,
				"encryption": proxyCfg.Encryption,
			}
			if proxyCfg.Flow != "" && isTcp && isTlsOrReality {
				user["flow"] = proxyCfg.Flow
			}
			outbound["settings"] = map[string]interface{}{
				"vnext": []map[string]interface{}{
					{
						"address": targetIP,
						"port":    proxyCfg.Port,
						"users":   []map[string]interface{}{user},
					},
				},
			}
		} else if proxyCfg.Protocol == parser.ProtocolTrojan {
			srv := map[string]interface{}{
				"address":  targetIP,
				"port":     proxyCfg.Port,
				"password": proxyCfg.Password,
			}
			if proxyCfg.Flow != "" && isTcp && isTlsOrReality {
				srv["flow"] = proxyCfg.Flow
			}
			outbound["settings"] = map[string]interface{}{
				"servers": []map[string]interface{}{srv},
			}
		}

		netType := strings.ToLower(proxyCfg.Network)
		if netType == "splithttp" {
			netType = "xhttp"
		}
		if netType == "" {
			netType = "tcp"
		}
		secType := strings.ToLower(proxyCfg.Security)
		if secType == "" {
			secType = "none"
		}
		stream := map[string]interface{}{
			"network":  netType,
			"security": secType,
		}
		switch secType {
		case "tls":
			tlsCfg := map[string]interface{}{
				"serverName":    proxyCfg.EffectiveSNI(),
				"allowInsecure": proxyCfg.AllowInsecure,
			}
			if proxyCfg.Fingerprint != "" {
				tlsCfg["fingerprint"] = proxyCfg.Fingerprint
			}
			if len(proxyCfg.ALPN) > 0 {
				tlsCfg["alpn"] = proxyCfg.ALPN
			}
			stream["tlsSettings"] = tlsCfg
		case "reality":
			realityCfg := map[string]interface{}{
				"serverName": proxyCfg.EffectiveSNI(),
			}
			if proxyCfg.Fingerprint != "" {
				realityCfg["fingerprint"] = proxyCfg.Fingerprint
			}
			if proxyCfg.PublicKey != "" {
				realityCfg["publicKey"] = proxyCfg.PublicKey
			}
			if proxyCfg.ShortID != "" {
				realityCfg["shortId"] = proxyCfg.ShortID
			}
			stream["realitySettings"] = realityCfg
		}

		hostHeader := proxyCfg.HostHeader
		if hostHeader == "" {
			hostHeader = proxyCfg.EffectiveSNI()
		}
		path := proxyCfg.Path
		if path == "" {
			path = "/"
		}
		switch netType {
		case "ws":
			wsCfg := map[string]interface{}{
				"path": path,
			}
			if hostHeader != "" {
				wsCfg["headers"] = map[string]interface{}{"Host": hostHeader}
			}
			stream["wsSettings"] = wsCfg
		case "httpupgrade":
			huCfg := map[string]interface{}{"path": path}
			if hostHeader != "" {
				huCfg["host"] = hostHeader
			}
			stream["httpupgradeSettings"] = huCfg
		case "grpc":
			stream["grpcSettings"] = map[string]interface{}{
				"serviceName": proxyCfg.ServiceName,
				"multiMode":   strings.EqualFold(proxyCfg.Mode, "multi"),
			}
		case "xhttp":
			xhttpCfg := map[string]interface{}{"path": path}
			if hostHeader != "" {
				xhttpCfg["host"] = hostHeader
			}
			if proxyCfg.Mode != "" {
				xhttpCfg["mode"] = proxyCfg.Mode
			}
			stream["xhttpSettings"] = xhttpCfg
		}
		outbound["streamSettings"] = stream
	}

	data, err := json.MarshalIndent(configMap, "", "  ")
	if err != nil {
		return "", err
	}

	if err := os.WriteFile(cfgFile, data, 0600); err != nil {
		return "", err
	}

	return cfgFile, nil
}

// probeSocks5Once performs a single SOCKS5 greeting attempt; true when the
// listener answered with a valid greeting.
func probeSocks5Once(port int) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 700*time.Millisecond)
	if err != nil {
		return false
	}
	_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	resp := make([]byte, 2)
	_ = conn.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	ok := false
	if n, err := conn.Read(resp); err == nil && n == 2 && resp[0] == 0x05 && resp[1] == 0x00 {
		ok = true
	}
	conn.Close()
	return ok
}

// probeSocks5Ready checks if the local SOCKS5 proxy server is accepting connections.
func probeSocks5Ready(port int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 500*time.Millisecond)
		if err == nil {
			// SOCKS5 Greeting: [0x05, 0x01, 0x00]
			_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
			resp := make([]byte, 2)
			_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			if n, err := conn.Read(resp); err == nil && n == 2 && resp[0] == 0x05 && resp[1] == 0x00 {
				conn.Close()
				return true
			}
			conn.Close()
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}

// tunnelUpThroughSocks proves the FULL chain works — SOCKS handshake, CONNECT
// to a public endpoint, and a TLS handshake through the tunnel — by dialing
// from THIS process. A fresh install must register its identity first, which
// on a filtered carrier takes tens of seconds; only after this proof is the
// system traffic routed into the TUN.
func tunnelUpThroughSocks(port int, deadline time.Duration, cancelled func() bool) bool {
	hardDeadline := time.Now().Add(deadline)
	for time.Now().Before(hardDeadline) {
		if cancelled != nil && cancelled() {
			return false
		}
		if socksTunnelWorks(port) {
			return true
		}
		time.Sleep(1200 * time.Millisecond)
	}
	return false
}

// socksTunnelWorks performs a SOCKS5 CONNECT to 1.1.1.1:443 and completes a
// TLS handshake through it — one full round trip over the real exit.
func socksTunnelWorks(port int) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))

	// Greeting: VER=5, NMETHODS=1, METHOD=0 (no auth)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return false
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(conn, greet); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
		return false
	}
	// CONNECT 1.1.1.1:443 (ATYP=IPv4)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xBB}); err != nil {
		return false
	}
	resp := make([]byte, 10)
	if _, err := io.ReadFull(conn, resp); err != nil || resp[1] != 0x00 {
		return false
	}
	// A TLS handshake through the tunnel proves the exit forwards traffic.
	tlsConn := tls.Client(conn, &tls.Config{ServerName: "1.1.1.1"}) // 1.1.1.1's cert carries the IP as a SAN
	if err := tlsConn.Handshake(); err != nil {
		return false
	}
	_ = tlsConn.Close()
	return true
}

// handshakeViaProto reports whether a transport's (outer) hop is an HTTP/3
// MASQUE handshake, the only kind --handshake-via can carry.
func handshakeViaProto(proto string) bool {
	switch proto {
	case "masque", "mim", "wom", "gool":
		return true
	}
	return false
}

var countryCode = regexp.MustCompile(`^[A-Za-z]{2}$`)

// NormalizeHandshakeVia returns a valid --handshake-via value, or "" when the
// input is empty, "off" or not something Aether accepts (a two-letter region,
// or a socks5://, socks5h:// or http:// proxy URL).
func NormalizeHandshakeVia(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" || strings.EqualFold(v, "off") {
		return ""
	}
	if countryCode.MatchString(v) {
		return strings.ToUpper(v)
	}
	l := strings.ToLower(v)
	if strings.HasPrefix(l, "socks5://") || strings.HasPrefix(l, "socks5h://") || strings.HasPrefix(l, "http://") {
		if strings.ContainsAny(v, " \t\n") {
			return ""
		}
		return v
	}
	return ""
}

// nat64Countries are the countries Aether v2.5.0 has public NAT64s in.
var nat64Countries = map[string]bool{"NL": true, "GB": true, "FI": true, "US": true}

// NormalizeNat64 returns a valid --nat64 value ("auto", "off", upper-cased
// country codes, or /96 prefixes), or "" when the input is not one.
func NormalizeNat64(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	if l := strings.ToLower(v); l == "auto" || l == "off" {
		return l
	}
	var countries, prefixes []string
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		switch {
		case part == "":
		case nat64Countries[strings.ToUpper(part)]:
			// Aether refuses (and exits on) a country it has no NAT64 in.
			countries = append(countries, strings.ToUpper(part))
		case strings.HasSuffix(part, "/96") && strings.Contains(part, ":"):
			if _, _, err := net.ParseCIDR(part); err != nil {
				return ""
			}
			prefixes = append(prefixes, part)
		default:
			return ""
		}
	}
	switch {
	case len(countries) > 0 && len(prefixes) == 0:
		return strings.Join(countries, ",")
	case len(prefixes) > 0 && len(countries) == 0:
		return strings.Join(prefixes, ",")
	}
	return ""
}

func freeLoopbackPort() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
