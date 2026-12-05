package com.ahoura.asha_scanner_ip

import com.ahoura.asha_scanner_ip.core.guard.CoreConfig
import com.ahoura.asha_scanner_ip.core.net.Tls
import com.ahoura.asha_scanner_ip.core.storm.StormAutoTune
import com.ahoura.asha_scanner_ip.ui.ScanViewModel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class SemVerAndIpUtilTest {

    @Test
    fun testSemVerComparisons() {
        assertTrue(ScanViewModel.isNewerVersion("v0.8.11", "0.8.10"))
        assertTrue(ScanViewModel.isNewerVersion("v1.0.0", "0.9.9"))
        assertTrue(ScanViewModel.isNewerVersion("0.8.10.1", "0.8.10"))
        assertFalse(ScanViewModel.isNewerVersion("v0.8.10", "0.8.10"))
        assertFalse(ScanViewModel.isNewerVersion("v0.8.9", "0.8.10"))
        assertFalse(ScanViewModel.isNewerVersion("0.8.10-beta", "0.8.10"))
    }

    @Test
    fun testIpv6HostPortExtraction() {
        val parsed1 = CoreConfig.splitHostPort("[2606:4700::1]:8443")
        assertNotNull(parsed1)
        assertEquals("2606:4700::1", parsed1?.first)
        assertEquals(8443, parsed1?.second)

        val parsed2 = CoreConfig.splitHostPort("1.1.1.1:443")
        assertNotNull(parsed2)
        assertEquals("1.1.1.1", parsed2?.first)
        assertEquals(443, parsed2?.second)

        val empty = CoreConfig.splitHostPort("")
        assertNull(empty)
        val nullVal = CoreConfig.splitHostPort(null)
        assertNull(nullVal)
    }

    @Test
    fun testIsIpLiteral() {
        assertTrue(Tls.isIpLiteral("1.1.1.1"))
        assertTrue(Tls.isIpLiteral("192.168.1.100"))
        assertTrue(Tls.isIpLiteral("2606:4700::6810:85e5"))
        assertTrue(Tls.isIpLiteral("::1"))

        // Must reject domain names that start with a digit
        assertFalse("1password.com must not be treated as IP literal", Tls.isIpLiteral("1password.com"))
        assertFalse(Tls.isIpLiteral("speed.cloudflare.com"))
        assertFalse(Tls.isIpLiteral("0-example.org"))
    }

    @Test
    fun testCgnatBoundary() {
        // 100.64.0.0/10 is CGNAT (100.64.0.0 to 100.127.255.255)
        fun isCgnat(ipStr: String): Boolean {
            val addr = InetAddress.getByName(ipStr).address
            return addr.size == 4 && (addr[0].toInt() and 0xFF) == 100 && ((addr[1].toInt() and 0xFF) and 0xC0) == 64
        }

        assertTrue(isCgnat("100.64.0.1"))
        assertTrue(isCgnat("100.100.50.25"))
        assertTrue(isCgnat("100.127.255.254"))

        assertFalse(isCgnat("100.63.255.255"))
        assertFalse(isCgnat("100.128.0.1"))
        assertFalse(isCgnat("100.200.0.1"))
        assertFalse(isCgnat("1.1.1.1"))
    }

    @Test
    fun testVpnIpv6BlackholeAddressValidity() {
        // fd00::1 is a valid RFC 4193 IPv6 ULA address and must resolve cleanly without throwing
        val addr = InetAddress.getByName("fd00::1")
        assertNotNull(addr)
        assertEquals(16, addr.address.size)

        // Invalid address with non-hex characters (like 's' and 'h' in fd00:asha::1) must fail
        val invalidHexThrows = runCatching {
            // Numeric validation check similar to VpnService.Builder.addAddress
            val parts = "fd00:asha::1".split(":")
            parts.forEach { part ->
                if (part.isNotEmpty()) part.toInt(16)
            }
        }.isFailure
        assertTrue("fd00:asha::1 contains non-hex characters 's' and 'h' and must fail hex validation", invalidHexThrows)
    }
}
