package dns

import "testing"

func buildTestDNSResponse(flags2, flags3 byte, anCount uint16, ip [4]byte) []byte {
	pkt := []byte{
		0xaa, 0xbb, // tx id
		flags2, flags3,
		0x00, 0x01, // QDCOUNT = 1
		byte(anCount >> 8), byte(anCount),
		0x00, 0x00, // NSCOUNT
		0x00, 0x00, // ARCOUNT
		0x0a, 'c', 'l', 'o', 'u', 'd', 'f', 'l', 'a', 'r', 'e',
		0x03, 'c', 'o', 'm', 0x00,
		0x00, 0x01, 0x00, 0x01,
	}
	if anCount > 0 {
		pkt = append(pkt,
			0xc0, 0x0c, // pointer to question name
			0x00, 0x01, // TYPE A
			0x00, 0x01, // CLASS IN
			0x00, 0x00, 0x00, 0x3c, // TTL 60s
			0x00, 0x04, // RDLENGTH 4
			ip[0], ip[1], ip[2], ip[3],
		)
	}
	return pkt
}

func TestValidateDNSResponse(t *testing.T) {
	// Valid Cloudflare IP response
	valid := buildTestDNSResponse(0x81, 0x80, 1, [4]byte{104, 16, 132, 229})
	if !validateDNSResponse(valid) {
		t.Fatal("expected valid DNS response to pass")
	}

	// Poisoned Iranian ISP censorship IP (10.10.34.34)
	poisoned := buildTestDNSResponse(0x81, 0x80, 1, [4]byte{10, 10, 34, 34})
	if validateDNSResponse(poisoned) {
		t.Fatal("expected 10.10.34.34 hijacked response to be rejected")
	}

	// Bogon IPs (127.x, 192.168.x, 172.16.x, 0.0.0.0)
	for _, ip := range [][4]byte{{127, 0, 0, 1}, {192, 168, 1, 1}, {172, 16, 0, 5}, {0, 0, 0, 0}} {
		if validateDNSResponse(buildTestDNSResponse(0x81, 0x80, 1, ip)) {
			t.Fatalf("expected bogon IP %v to be rejected", ip)
		}
	}

	// REFUSED (RCODE=5)
	if validateDNSResponse(buildTestDNSResponse(0x81, 0x85, 1, [4]byte{104, 16, 132, 229})) {
		t.Fatal("expected REFUSED RCODE to be rejected")
	}

	// ANCOUNT = 0
	if validateDNSResponse(buildTestDNSResponse(0x81, 0x80, 0, [4]byte{})) {
		t.Fatal("expected ANCOUNT=0 to be rejected")
	}

	// QR = 0 (query packet echoed back)
	if validateDNSResponse(buildTestDNSResponse(0x01, 0x00, 1, [4]byte{104, 16, 132, 229})) {
		t.Fatal("expected QR=0 to be rejected")
	}
}
