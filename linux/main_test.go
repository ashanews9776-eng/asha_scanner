package main

import (
	"testing"

	"github.com/ashanews9776-eng/asha_scanner/linux/pkg/scanner"
)

func TestVpnProtocolUsesXrayWhenALinkIsGiven(t *testing.T) {
	if got := vpnProtocol("", true); got != "custom" {
		t.Fatalf("a proxy link must select the xray backend, got %q", got)
	}
	if got := vpnProtocol("", false); got != "pow" {
		t.Fatalf("no link keeps the default backend, got %q", got)
	}
	if got := vpnProtocol(" MASQUE ", true); got != "masque" {
		t.Fatalf("an explicit protocol wins, got %q", got)
	}
}

func TestFirstNNeverPanicsOnShortResults(t *testing.T) {
	for n := 0; n < 5; n++ {
		in := make([]scanner.ScanResult, n)
		if got := firstN(in, 3); len(got) != min(n, 3) {
			t.Fatalf("len %d: got %d results", n, len(got))
		}
	}
}
