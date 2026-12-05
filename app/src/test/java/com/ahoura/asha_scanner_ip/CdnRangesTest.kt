package com.ahoura.asha_scanner_ip

import com.ahoura.asha_scanner_ip.core.ipsrc.CdnProvider
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CdnRangesTest {

    @Test
    fun testAllCdnProvidersHaveValidCidrs() {
        for (provider in CdnProvider.entries) {
            assertTrue("Provider ${provider.name} must have a non-blank displayName", provider.displayName.isNotBlank())
            assertTrue("Provider ${provider.name} must have a non-blank defaultSni", provider.defaultSni.isNotBlank())
            assertFalse("Provider ${provider.name} must have at least one CIDR block", provider.ranges.isEmpty())

            for (cidr in provider.ranges) {
                val parts = cidr.split('/')
                assertTrue("CIDR '$cidr' in ${provider.name} must have exactly one '/' separator", parts.size == 2)
                val ip = parts[0]
                val prefix = parts[1].toIntOrNull()
                assertTrue("CIDR '$cidr' in ${provider.name} must have a prefix between 8 and 32", prefix != null && prefix in 8..32)
                val octets = ip.split('.').mapNotNull { it.toIntOrNull() }
                assertTrue("CIDR '$cidr' in ${provider.name} must have 4 octets", octets.size == 4)
                for (oct in octets) {
                    assertTrue("Octet $oct in $cidr must be between 0 and 255", oct in 0..255)
                }
            }
        }
    }
}
