package vpn

import (
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

//go:embed data/geoip-iran.cidr
var embeddedIranCIDRs string

// DefaultGatewayInfo holds the physical network interface and gateway.
type DefaultGatewayInfo struct {
	Gateway string
	Device  string
}

// DetectDefaultGateway discovers the main physical network route.
func DetectDefaultGateway() (*DefaultGatewayInfo, error) {
	out, err := exec.Command("ip", "route", "show", "default").Output()
	if err != nil {
		return nil, fmt.Errorf("failed to query default route: %w", err)
	}

	// Example output: "default via 192.168.1.1 dev wlan0 proto dhcp metric 600"
	fields := strings.Fields(string(out))
	var gw, dev string
	for i := 0; i < len(fields); i++ {
		if fields[i] == "via" && i+1 < len(fields) {
			gw = fields[i+1]
		}
		if fields[i] == "dev" && i+1 < len(fields) {
			dev = fields[i+1]
		}
	}

	if gw == "" || dev == "" {
		return nil, fmt.Errorf("could not parse default gateway from: %s", string(out))
	}

	return &DefaultGatewayInfo{
		Gateway: gw,
		Device:  dev,
	}, nil
}

// writeCIDRList puts the embedded list in a fresh private temp file. The path
// used to be a fixed, world-writable /tmp name that root then read: another
// local user could pre-create it and decide which routes skip the VPN.
func writeCIDRList() (string, error) {
	f, err := os.CreateTemp("", "asha-iran-cidr-*.txt")
	if err != nil {
		return "", err
	}
	name := f.Name()
	if _, err := f.WriteString(embeddedIranCIDRs); err != nil {
		f.Close()
		os.Remove(name)
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}

// ApplyIranBypassRoutes adds explicit routes for Iranian CIDRs via the physical gateway.
func ApplyIranBypassRoutes(gw *DefaultGatewayInfo) (int, error) {
	if gw == nil {
		return 0, fmt.Errorf("gateway info is nil")
	}

	tmpFile, err := writeCIDRList()
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmpFile)

	if err := executeHelper("iran-bypass-up", gw.Gateway, gw.Device, tmpFile); err != nil {
		return 0, err
	}

	return len(strings.Split(embeddedIranCIDRs, "\n")), nil
}

// RemoveIranBypassRoutes removes all injected Iranian CIDR bypass routes.
func RemoveIranBypassRoutes() int {
	tmpFile, err := writeCIDRList()
	if err != nil {
		return 0
	}
	defer os.Remove(tmpFile)
	_ = executeHelper("iran-bypass-down", tmpFile)
	return 0
}
