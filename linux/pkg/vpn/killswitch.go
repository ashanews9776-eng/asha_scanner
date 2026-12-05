package vpn

import "sync"

// KillSwitch manages iptables firewall leak prevention. Enable runs on the
// connect goroutine and Disable on whichever goroutine disconnects, so the
// flag is guarded.
type KillSwitch struct {
	mu      sync.Mutex
	enabled bool
}

// Enable activates strict drop rules on the physical interface.
func (ks *KillSwitch) Enable(proxyServerIP string, tunDev string) error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	err := executeHelper("killswitch-on", proxyServerIP, tunDev)
	if err != nil {
		return err
	}
	ks.enabled = true
	return nil
}

// Disable restores standard iptables rules.
func (ks *KillSwitch) Disable() {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if !ks.enabled {
		return
	}
	_ = executeHelper("killswitch-off")
	ks.enabled = false
}
