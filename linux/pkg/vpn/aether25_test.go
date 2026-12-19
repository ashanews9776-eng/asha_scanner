package vpn

import "testing"

func TestNormalizeHandshakeVia(t *testing.T) {
	cases := map[string]string{
		"":                        "",
		"off":                     "",
		"de":                      "DE",
		" DE ":                    "DE",
		"DEU":                     "",
		"socks5://127.0.0.1:1080": "socks5://127.0.0.1:1080",
		"http://u:p@h:8080":       "http://u:p@h:8080",
		"https://h:443":           "",
		"--insecure":              "",
		"socks5://a b":            "",
	}
	for in, want := range cases {
		if got := NormalizeHandshakeVia(in); got != want {
			t.Errorf("NormalizeHandshakeVia(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormalizeNat64(t *testing.T) {
	cases := map[string]string{
		"":                          "",
		"AUTO":                      "auto",
		"off":                       "off",
		"gb":                        "GB",
		"nl, gb":                    "NL,GB",
		"2a00:1098:2b::1:0:0/96":    "2a00:1098:2b::1:0:0/96",
		"NL,2a00:1098:2b::1:0:0/96": "",
		"10.0.0.0/96":               "",
		"zz:zz/96":                  "",
		"--mark":                    "",
		"DE":                        "",
		"nl,xx":                     "",
	}
	for in, want := range cases {
		if got := NormalizeNat64(in); got != want {
			t.Errorf("NormalizeNat64(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHandshakeViaProto(t *testing.T) {
	for _, p := range []string{"masque", "mim", "wom", "gool"} {
		if !handshakeViaProto(p) {
			t.Errorf("%s should accept --handshake-via", p)
		}
	}
	for _, p := range []string{"pow", "aether24", "wireguard", "wg", "psiphon", "tor", "custom"} {
		if handshakeViaProto(p) {
			t.Errorf("%s must not get --handshake-via", p)
		}
	}
}
