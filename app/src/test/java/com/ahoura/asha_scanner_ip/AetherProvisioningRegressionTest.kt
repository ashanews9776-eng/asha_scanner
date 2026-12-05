package com.ahoura.asha_scanner_ip

import com.ahoura.asha_scanner_ip.core.aether.AetherCliProcessManager
import com.ahoura.asha_scanner_ip.core.aether.AetherKeyManager
import com.ahoura.asha_scanner_ip.core.guard.CoreConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.UUID

/**
 * Regression tests for WARP API provisioning, enroll-address formatting, and
 * Aether CLI invocation flags that previously caused false network-check errors.
 */
class AetherProvisioningRegressionTest {

    @Test
    fun enrollAddressHandlesIpv4AndIpv6WithoutTruncation() {
        assertEquals("162.159.192.1:443", CoreConfig.formatEnrollAddress("162.159.192.1:2408"))
        assertEquals("162.159.192.1:443", CoreConfig.formatEnrollAddress("162.159.192.1"))
        assertEquals(
            "[2606:4700:d0::a29f:c001]:443",
            CoreConfig.formatEnrollAddress("[2606:4700:d0::a29f:c001]:443"),
        )
        assertEquals(
            "[2606:4700:d0::a29f:c001]:443",
            CoreConfig.formatEnrollAddress("2606:4700:d0::a29f:c001"),
        )
        assertEquals("162.159.192.1:443", CoreConfig.formatEnrollAddress(null))
        assertEquals("162.159.192.1:443", CoreConfig.formatEnrollAddress("   "))
    }

    @Test
    fun apiAddressParserRejectsNonWarpIpsAndStripsWgPort2408() {
        assertEquals("162.159.192.1" to false, AetherKeyManager.parseApiAddressArg("162.159.192.1:2408"))
        assertEquals("162.159.198.2" to false, AetherKeyManager.parseApiAddressArg("162.159.198.2"))
        assertEquals(
            "[2606:4700:d0::a29f:c001]" to true,
            AetherKeyManager.parseApiAddressArg("[2606:4700:d0::a29f:c001]:443"),
        )
        assertNull(AetherKeyManager.parseApiAddressArg("104.16.1.1:443"))
        assertNull(AetherKeyManager.parseApiAddressArg(""))
    }

    @Test
    fun registrationArgsPreserveMultiDomainFallbackAndValidEchScheme() {
        val ladder = AetherKeyManager.buildRegistrationLadder(
            kind = "all",
            cleanIp = "162.159.192.1:2408",
            isMci = false,
        )
        assertEquals(4, ladder.size)

        val primaryArgs = ladder[0].args
        // Must pin --api-address without locking --api-sni/--api-host so v2.4.0 fallback works
        assertTrue(primaryArgs.containsAll(listOf("--api-address", "162.159.192.1")))
        assertFalse(primaryArgs.contains("--api-sni"))
        assertFalse(primaryArgs.contains("--api-host"))
        assertTrue(primaryArgs.contains("-4"))
        assertTrue(primaryArgs.contains("--fragment"))

        // Second step drops possibly stale clean_ip
        val directArgs = ladder[1].args
        assertFalse(directArgs.contains("--api-address"))
        assertTrue(directArgs.contains("-4"))

        // Third step flips fragment polarity
        assertFalse(ladder[2].args.contains("--fragment"))

        // Fourth step uses valid udp:// scheme for --ech-dns
        val echArgs = ladder[3].args
        val echDnsIdx = echArgs.indexOf("--ech-dns")
        assertTrue(echDnsIdx >= 0)
        assertEquals("udp://1.1.1.1", echArgs[echDnsIdx + 1])
    }

    @Test
    fun registrationLadderForMciSkipsFragmentFirstThenFallsBack() {
        val ladder = AetherKeyManager.buildRegistrationLadder(
            kind = "masque",
            cleanIp = "[2606:4700:d0::a29f:c001]:443",
            isMci = true,
        )
        assertFalse(ladder[0].args.contains("--fragment"))
        assertTrue(ladder[0].args.contains("-6"))
        assertTrue(ladder[0].args.containsAll(listOf("--api-address", "[2606:4700:d0::a29f:c001]")))
        // Unpinned fallback and fragmented retry both present
        assertFalse(ladder[1].args.contains("--api-address"))
        assertTrue(ladder[2].args.contains("--fragment"))
    }

    @Test
    fun resolveEffectiveArgsRespectsIpv6AndExplicitIpFlags() {
        val v4Args = AetherCliProcessManager.resolveEffectiveArgs(
            listOf("--protocol", "masque", "--peer", "162.159.199.238:443")
        )
        assertTrue(v4Args.contains("-4"))

        val v6Args = AetherCliProcessManager.resolveEffectiveArgs(
            listOf("--protocol", "masque", "--peer", "[2606:4700:d0::a29f:c001]:443")
        )
        assertTrue(v6Args.contains("-6"))
        assertFalse(v6Args.contains("-4"))

        val explicitArgs = AetherCliProcessManager.resolveEffectiveArgs(
            listOf("--protocol", "masque", "--ip", "both", "--peer", "[2606:4700:d0::a29f:c001]:443")
        )
        assertFalse(explicitArgs.contains("-4"))
        assertFalse(explicitArgs.contains("-6"))
    }

    @Test
    fun stripInheritedAetherEnvClearsLeakedVarsWithoutTouchingSystemEnv() {
        val env = linkedMapOf(
            "PATH" to "/usr/bin",
            "AETHER_UPSTREAM" to "socks5h://127.0.0.1:10808",
            "AETHER_ENROLL_ADDRESS" to "2606:443",
            "AETHER_API_FRAGMENT" to "1",
            "AETHER_ECH" to "auto",
        )
        AetherKeyManager.stripInheritedAetherEnv(env)
        assertEquals(mapOf("PATH" to "/usr/bin"), env)
    }

    @Test
    fun parseIdentityRejectsEmptyCertMasquePlaceholder() {
        val fakeDevice = "dev-" + UUID.randomUUID().toString().take(8)
        val tmpDir = Files.createTempDirectory("aether-masque-test").toFile()
        try {
            val masquePlaceholder = File(tmpDir, AetherKeyManager.FILE_MASQUE_PRIMARY).apply {
                writeText(
                    """
                    device_id = "$fakeDevice"
                    cert_pem = ""
                    key_pem = ""
                    ipv4 = "172.16.0.2"
                    """.trimIndent()
                )
            }
            assertNull(AetherKeyManager.parseIdentity(masquePlaceholder))

            val wgIdentity = File(tmpDir, AetherKeyManager.FILE_WG_PRIMARY).apply {
                writeText(
                    """
                    device_id = "$fakeDevice"
                    cert_pem = ""
                    ipv4 = "172.16.0.2"
                    """.trimIndent()
                )
            }
            assertTrue(AetherKeyManager.parseIdentity(wgIdentity)?.isPresent == true)
        } finally {
            tmpDir.deleteRecursively()
        }
    }
}
