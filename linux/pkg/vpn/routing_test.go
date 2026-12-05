package vpn

import "testing"

func TestExecuteHelperRejectsInjectedArgs(t *testing.T) {
	if err := executeHelper("tun-up", "asha0;rm -rf /", "10.0.0.2/24", "user"); err == nil {
		t.Fatal("expected shell metacharacter argument to be rejected")
	}
	if err := executeHelper("tun-up", "asha0", "10.0.0.2/24", "$(whoami)"); err == nil {
		t.Fatal("expected command substitution argument to be rejected")
	}
}

func TestDisconnectIsFinalForAFailingConnect(t *testing.T) {
	m := NewManager(DefaultTunnelOptions())
	m.status = StatusConnecting
	m.Disconnect()
	m.setStatus(StatusError) // a connect failing after the user's disconnect
	if st, _ := m.Status(); st != StatusDisconnected {
		t.Fatalf("disconnect must be final, got %s", st)
	}
}

func TestRoutableProxyIPStripsPort(t *testing.T) {
	if got := routableProxyIP(TunnelOptions{CleanIP: "162.159.192.1:2408"}); got != "162.159.192.1" {
		t.Fatalf("got %q", got)
	}
}

func TestIsWarpPeerEndpointHandlesAnyPort(t *testing.T) {
	if !isWarpPeerEndpoint("162.159.192.1:2408") {
		t.Fatal("expected 162.159.192.1:2408 to be valid WARP endpoint")
	}
	if !isWarpPeerEndpoint("162.159.192.1:4500") {
		t.Fatal("expected 162.159.192.1:4500 to be valid WARP endpoint")
	}
	if !isWarpPeerEndpoint("188.114.97.5:500") {
		t.Fatal("expected 188.114.97.5:500 to be valid WARP endpoint")
	}
	if isWarpPeerEndpoint("104.16.1.1:443") {
		t.Fatal("expected non-WARP Cloudflare HTTPS edge IP to be rejected")
	}
}
