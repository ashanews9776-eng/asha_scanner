package scanner

import "testing"

func TestEndpointFormatsPortAsDecimal(t *testing.T) {
	v4 := ScanResult{IP: "104.16.1.1", Port: 443}
	if got := v4.Endpoint(); got != "104.16.1.1:443" {
		t.Fatalf("got %q", got)
	}
	v6 := ScanResult{IP: "2606:4700::1", Port: 8443}
	if got := v6.Endpoint(); got != "[2606:4700::1]:8443" {
		t.Fatalf("got %q", got)
	}
}
