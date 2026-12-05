package vpn

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

const DefaultTunDevice = "asha0"

// execArgRe constrains every argument forwarded to the privileged helper:
// the helper runs as root, so each argument must be provably free of shell
// metacharacters before any exec site accepts it.
var execArgRe = regexp.MustCompile(`^[A-Za-z0-9._:/@+-]+$`)

// validateExecArgs enforces the whitelist on the binary path and every
// argument of a privileged exec site (defense-in-depth: exec passes argv
// without a shell, but the helper itself is a bash script running as root).
func validateExecArgs(bin string, args []string) error {
	for _, a := range append([]string{bin}, args...) {
		if a == "" {
			continue
		}
		if len(a) > 512 || !execArgRe.MatchString(a) {
			return fmt.Errorf("privileged exec rejected argument: %q", a)
		}
	}
	return nil
}

// DefaultSocksPort is the local SOCKS port the custom-profile path uses.
const DefaultSocksPort = 10808

// installedHelper is the root-owned copy that `make install` puts in place and
// that the sudoers rule authorises.
const installedHelper = "/usr/local/bin/asha-net-helper"

// Version is the Linux desktop build version, surfaced by /api/vpn/status so
// users can verify they are running a build with the current fixes.
const Version = "0.8.10"

// executeHelper executes asha-net-helper with privilege elevation if needed.
func executeHelper(args ...string) error {
	helperBin := FindBinary("asha-net-helper")
	if helperBin == "" {
		helperBin = "/usr/local/bin/asha-net-helper"
	}
	if err := validateExecArgs(helperBin, args); err != nil {
		return err
	}

	// 1. Direct execution (if running as root or already privileged)
	if os.Geteuid() == 0 {
		// #nosec G204 — bin resolved via LookPath/bundled dir, args whitelisted above
		cmd := &exec.Cmd{Path: helperBin, Args: append([]string{helperBin}, args...)}
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%s failed: %w (out: %s)", args[0], err, string(out))
		}
		return nil
	}

	// Escalation must run the root-owned installed copy: the sudoers rule
	// names exactly that path, and a bundled ./bin copy may be writable by
	// the user, which would make "run it as root" mean "run anything as root".
	privBin := helperBin
	if fi, err := os.Stat(installedHelper); err == nil && !fi.IsDir() {
		privBin = installedHelper
	}

	// 2. Try passwordless sudo (succeeds instantly if sudoers rule is installed).
	// exec.Cmd.Args[0] is the program name, so the real arguments start at
	// index 1 — omitting it silently dropped "-n" (and with it the
	// non-interactive guarantee).
	if sudoPath, err := exec.LookPath("sudo"); err == nil {
		sudoArgs := append([]string{sudoPath, "-n", privBin}, args...)
		// #nosec G204 — fixed sudo path, args whitelisted above
		cmd := &exec.Cmd{Path: sudoPath, Args: sudoArgs}
		out, err := cmd.CombinedOutput()
		if err == nil {
			return nil
		}
		text := string(out)
		if !strings.Contains(text, "password is required") && !strings.Contains(text, "not allowed") &&
			!strings.Contains(text, "may not run sudo") && strings.Contains(text, "asha-net-helper:") {
			// sudo let us in and the helper itself refused: report that
			// instead of popping a polkit prompt for the same refusal.
			return fmt.Errorf("%s failed: %s", args[0], strings.TrimSpace(text))
		}
	}

	// 3. Try pkexec with GUI polkit agent
	if pkexecPath, err := exec.LookPath("pkexec"); err == nil {
		pkArgs := append([]string{pkexecPath, privBin}, args...)
		// #nosec G204 — fixed pkexec path, args whitelisted above
		cmd := &exec.Cmd{Path: pkexecPath, Args: pkArgs}
		cmd.Env = os.Environ()
		if out, err := cmd.CombinedOutput(); err == nil {
			return nil
		} else if strings.Contains(string(out), "asha-net-helper:") {
			return fmt.Errorf("%s failed: %s", args[0], strings.TrimSpace(string(out)))
		}
	}

	return fmt.Errorf("root privileges required for TUN routing")
}

// SetupTunInterface creates and brings up the TUN interface in Linux.
func SetupTunInterface(dev string, ipAddr string) error {
	user := os.Getenv("USER")
	if user == "" {
		user = os.Getenv("LOGNAME")
	}
	return executeHelper("tun-up", dev, ipAddr, user)
}

// TeardownTunInterface brings down and deletes the TUN interface.
func TeardownTunInterface(dev string) {
	_ = executeHelper("tun-down", dev)
}

// RedirectDefaultTraffic adds two /1 routes so all internet traffic routes through the TUN interface.
func RedirectDefaultTraffic(dev string, proxyServerIP string, gw *DefaultGatewayInfo) error {
	gwIp := ""
	gwDev := ""
	if gw != nil {
		gwIp = gw.Gateway
		gwDev = gw.Device
	}
	return executeHelper("route-up", dev, proxyServerIP, gwIp, gwDev)
}

// RestoreDefaultTraffic cleans up the /1 routes.
func RestoreDefaultTraffic(dev string, proxyServerIP string) {
	_ = executeHelper("route-down", dev, proxyServerIP)
}
