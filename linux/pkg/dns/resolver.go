package dns

import (
	_ "embed"
	"encoding/binary"
	"fmt"
	"net"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed data/dns_resolvers.txt
var embeddedResolvers string

// Resolver represents an upstream DNS target.
type Resolver struct {
	Category    string `json:"category"`
	Name        string `json:"name"`
	IP          string `json:"ip"`
	SecondaryIP string `json:"secondaryIp,omitempty"`
	DoHURL      string `json:"dohUrl,omitempty"`
	Description string `json:"description,omitempty"`
	Latency     int64  `json:"latencyMs"`
	Working     bool   `json:"working"`
}

// LoadResolvers parses the embedded resolvers list.
func LoadResolvers() []Resolver {
	lines := strings.Split(embeddedResolvers, "\n")
	var list []Resolver
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		parts := strings.Split(l, "|")
		if len(parts) >= 3 {
			r := Resolver{
				Category: parts[0],
				Name:     parts[1],
				IP:       parts[2],
			}
			if len(parts) > 3 && parts[3] != "" {
				r.SecondaryIP = parts[3]
			}
			if len(parts) > 4 && parts[4] != "" {
				r.DoHURL = parts[4]
			}
			if len(parts) > 5 && parts[5] != "" {
				r.Description = parts[5]
			}
			list = append(list, r)
		}
	}
	return list
}

// TestAll probes all resolvers concurrently and returns them sorted by latency.
func TestAll() []Resolver {
	resolvers := LoadResolvers()
	var wg sync.WaitGroup
	var mu sync.Mutex
	var results []Resolver

	sem := make(chan struct{}, 15) // Max 15 parallel DNS probes

	for _, r := range resolvers {
		wg.Add(1)
		go func(res Resolver) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			lat, ok := testDnsLatency(res.IP)
			res.Latency = lat
			res.Working = ok

			mu.Lock()
			results = append(results, res)
			mu.Unlock()
		}(r)
	}

	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		if results[i].Working != results[j].Working {
			return results[i].Working
		}
		return results[i].Latency < results[j].Latency
	})

	return results
}

func testDnsLatency(dnsIP string) (int64, bool) {
	addr := net.JoinHostPort(dnsIP, "53")
	start := time.Now()

	d := net.Dialer{Timeout: 1500 * time.Millisecond}
	conn, err := d.Dial("udp", addr)
	if err != nil {
		return 0, false
	}
	defer conn.Close()

	// Simple standard DNS query for "cloudflare.com" (Type A, Class IN)
	query := []byte{
		0xaa, 0xbb, // Transaction ID
		0x01, 0x00, // Standard query
		0x00, 0x01, // Questions: 1
		0x00, 0x00, // Answer RRs: 0
		0x00, 0x00, // Authority RRs: 0
		0x00, 0x00, // Additional RRs: 0
		0x0a, 'c', 'l', 'o', 'u', 'd', 'f', 'l', 'a', 'r', 'e',
		0x03, 'c', 'o', 'm',
		0x00,       // End of name
		0x00, 0x01, // Type: A
		0x00, 0x01, // Class: IN
	}

	_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	if _, err := conn.Write(query); err != nil {
		return 0, false
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || !validateDNSResponse(buf[:n]) {
		return 0, false
	}

	elapsed := time.Since(start).Milliseconds()
	return elapsed, true
}

func skipDNSName(buf []byte, offset int) (int, bool) {
	n := len(buf)
	steps := 0
	for offset < n && steps < 128 {
		steps++
		l := int(buf[offset])
		if l == 0 {
			return offset + 1, true
		}
		if l&0xC0 == 0xC0 {
			if offset+1 >= n {
				return 0, false
			}
			return offset + 2, true
		}
		if l&0xC0 != 0 {
			return 0, false
		}
		offset += 1 + l
		if offset > n {
			return 0, false
		}
	}
	return 0, false
}

func isBogonOrHijackedIPv4(ip4 net.IP) bool {
	if len(ip4) != 4 {
		return true
	}
	a, b := ip4[0], ip4[1]
	if a == 0 || a == 10 || a == 127 {
		return true
	}
	if a == 192 && b == 168 {
		return true
	}
	if a == 172 && b >= 16 && b <= 31 {
		return true
	}
	return false
}

func validateDNSResponse(buf []byte) bool {
	if len(buf) < 12 {
		return false
	}
	if buf[0] != 0xaa || buf[1] != 0xbb {
		return false
	}
	// QR must be 1 (response) and RCODE must be 0 (NOERROR)
	if (buf[2]&0x80) == 0 || (buf[3]&0x0F) != 0 {
		return false
	}
	qdCount := int(binary.BigEndian.Uint16(buf[4:6]))
	anCount := int(binary.BigEndian.Uint16(buf[6:8]))
	if anCount == 0 {
		return false
	}

	off := 12
	for i := 0; i < qdCount; i++ {
		nextOff, ok := skipDNSName(buf, off)
		if !ok || nextOff+4 > len(buf) {
			return false
		}
		off = nextOff + 4
	}

	validARecords := 0
	for i := 0; i < anCount; i++ {
		nextOff, ok := skipDNSName(buf, off)
		if !ok || nextOff+10 > len(buf) {
			return false
		}
		rrType := binary.BigEndian.Uint16(buf[nextOff : nextOff+2])
		rrClass := binary.BigEndian.Uint16(buf[nextOff+2 : nextOff+4])
		rdLen := int(binary.BigEndian.Uint16(buf[nextOff+8 : nextOff+10]))
		rdataOff := nextOff + 10
		if rdataOff+rdLen > len(buf) {
			return false
		}
		if rrType == 1 && rrClass == 1 && rdLen == 4 {
			ip4 := net.IP(buf[rdataOff : rdataOff+4]).To4()
			if ip4 == nil || isBogonOrHijackedIPv4(ip4) {
				return false
			}
			validARecords++
		}
		off = rdataOff + rdLen
	}

	return validARecords > 0
}

// ApplyDNS configures the chosen DNS server on Linux using systemd-resolve or resolvconf.
func ApplyDNS(primaryIP, secondaryIP string) error {
	if net.ParseIP(primaryIP) == nil {
		return fmt.Errorf("invalid DNS server %q", primaryIP)
	}
	servers := []string{"dns", "asha0", primaryIP}
	if secondaryIP != "" && net.ParseIP(secondaryIP) != nil {
		servers = append(servers, secondaryIP)
	}
	// Setting the servers is the part that matters. Previously a failure here
	// fell through to `default-route`, and success of THAT was reported as
	// "applied" even though no DNS server had been set.
	out, err := exec.Command("resolvectl", servers...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("could not set DNS via resolvectl (is the VPN connected?): %s", strings.TrimSpace(string(out)))
	}
	_ = exec.Command("resolvectl", "default-route", "asha0", "true").Run()
	return nil
}
