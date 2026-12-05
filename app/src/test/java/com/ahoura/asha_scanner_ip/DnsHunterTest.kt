package com.ahoura.asha_scanner_ip

import com.ahoura.asha_scanner_ip.core.dns.DnsHunter
import com.ahoura.asha_scanner_ip.core.dns.DnsProbe
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsHunterTest {

    @Test
    fun twitterTargetMatchesAuthenticCloudflareSubnets() {
        val target = DnsHunter.Target.TWITTER
        assertTrue(target.matchesPattern("104.16.123.45"))
        assertTrue(target.matchesPattern("104.20.5.6"))
        assertTrue(target.matchesPattern("172.67.12.34"))
        assertTrue(target.matchesPattern("108.162.192.1"))
        assertTrue(target.matchesPattern("162.158.0.1"))

        // False on non-Cloudflare or hijacked IPs
        assertFalse(target.matchesPattern("10.10.34.34"))
        assertFalse(target.matchesPattern("8.8.8.8"))
        assertFalse(target.matchesPattern("185.120.220.1"))
    }

    @Test
    fun youtubeTargetMatchesAuthenticGoogleSubnets() {
        val target = DnsHunter.Target.YOUTUBE
        assertTrue(target.matchesPattern("142.250.180.14"))
        assertTrue(target.matchesPattern("172.217.16.206"))
        assertTrue(target.matchesPattern("172.253.63.100"))
        assertTrue(target.matchesPattern("74.125.200.10"))
        assertTrue(target.matchesPattern("208.117.224.1"))

        // False on non-Google or hijacked IPs
        assertFalse(target.matchesPattern("10.10.34.34"))
        assertFalse(target.matchesPattern("1.1.1.1"))
    }

    @Test
    fun bogonAndHijackedIpsDetected() {
        // Iranian ISP censorship block page IP
        assertTrue(DnsProbe.isBogonOrHijacked("10.10.34.34"))
        assertTrue(DnsProbe.isBogonOrHijacked("10.0.0.1"))
        assertTrue(DnsProbe.isBogonOrHijacked("127.0.0.1"))
        assertTrue(DnsProbe.isBogonOrHijacked("192.168.1.1"))
        assertTrue(DnsProbe.isBogonOrHijacked("172.16.0.1"))
        assertTrue(DnsProbe.isBogonOrHijacked("172.31.255.254"))
        assertTrue(DnsProbe.isBogonOrHijacked("0.0.0.0"))
        assertTrue(DnsProbe.isBogonOrHijacked("100.64.0.1"))
        assertTrue(DnsProbe.isBogonOrHijacked("169.254.1.1"))

        // Public IPs are not bogons
        assertFalse(DnsProbe.isBogonOrHijacked("1.1.1.1"))
        assertFalse(DnsProbe.isBogonOrHijacked("8.8.8.8"))
        assertFalse(DnsProbe.isBogonOrHijacked("104.16.1.1"))
        assertFalse(DnsProbe.isBogonOrHijacked("178.22.122.100"))
    }

    @Test
    fun expandCidrGeneratesHostIpsWithinBounds() {
        val ips = DnsHunter.expandCidr("178.22.122.0/24", maxHosts = 32)
        assertEquals(30, ips.size)
        assertEquals("178.22.122.1", ips.first())
        assertEquals("178.22.122.30", ips.last())
        // Never includes network or broadcast
        assertFalse(ips.contains("178.22.122.0"))
        assertFalse(ips.contains("178.22.122.255"))
    }

    @Test
    fun expandCidrMasksHostBitsAndRejectsInvalidOctets() {
        val masked = DnsHunter.expandCidr("178.22.122.250/24", maxHosts = 10)
        assertEquals("178.22.122.1", masked.first())
        assertTrue(masked.all { it.startsWith("178.22.122.") })
        assertTrue(DnsHunter.expandCidr("999.1.1.1/24").isEmpty())
    }

    @Test
    fun extractARecordsFromPacket() {
        val packet = byteArrayOf(
            0xAB.toByte(), 0xCD.toByte(), // id 0xABCD
            0x81.toByte(), 0x80.toByte(), // QR=1, RCODE=0
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x02, // ANCOUNT=2
            0x00, 0x00, 0x00, 0x00,
            0x01, 0x78, 0x03, 0x63, 0x6F, 0x6D, 0x00, // x.com
            0x00, 0x01, 0x00, 0x01,
            // Record 1: 104.244.42.1
            0xC0.toByte(), 0x0C,
            0x00, 0x01, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x3C,
            0x00, 0x04,
            104, -12, 42, 1, // 104.244.42.1
            // Record 2: 104.244.42.129
            0xC0.toByte(), 0x0C,
            0x00, 0x01, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x3C,
            0x00, 0x04,
            104, -12, 42, -127, // 104.244.42.129
        )

        val extracted = DnsProbe.extractARecords(packet, 0xABCD)
        assertEquals(2, extracted.size)
        assertEquals("104.244.42.1", extracted[0])
        assertEquals("104.244.42.129", extracted[1])
    }

    @Test
    fun parseResolverLineWithDoHAndMetadata() {
        val line = "SECURE_DOH|Cloudflare Security|1.1.1.2|1.0.0.2|https://security.cloudflare-dns.com/dns-query|Fast and private|https://cloudflare.com"
        val parsed = DnsProbe.parseResolverLine(line)
        assertTrue(parsed != null)
        assertEquals("Cloudflare Security", parsed!!.name)
        assertEquals("1.1.1.2", parsed.ip)
        assertEquals(DnsProbe.ResolverCategory.SECURE_DOH, parsed.category)
        assertEquals("1.0.0.2", parsed.secondaryIp)
        assertEquals("https://security.cloudflare-dns.com/dns-query", parsed.dohUrl)
        assertEquals("Fast and private", parsed.description)
        assertEquals("https://cloudflare.com", parsed.website)
    }
}
