package com.ahoura.asha_scanner_ip

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Locks the MASQUE connect-time defaults (MSN-GUARD v3.5 Iran connectivity rules):
 *  - AETHER_SCAN turbo (first that answers) instead of balanced;
 *  - HTTP/2 as the unset default (matching MSN-GUARD v3.5 Iran rule: UDP/QUIC is
 *    heavily throttled on Iranian mobile & fixed carriers);
 *  - H2 ClientHello fragmentation OFF by default (only tried on automatic retry or
 *    explicit opt-in);
 *  - live libaether_cli.so tunnel must NEVER receive a temporary SHARD provisioning
 *    proxy as --upstream (which caused instant disconnect when SHARD stopped);
 *  - HevEngine/ZeptunEngine must receive the real kernel TUN fd directly without
 *    an AF_UNIX TunPacketFilter socketpair wrapper;
 *  - purging the gateway cache only on identity errors.
 */
class MasqueConnectSpeedRegressionTest {

    private val src = File("src/main/java/com/ahoura/asha_scanner_ip")

    private fun read(path: String) = File(src, path).readText()

    @Test
    fun nativeScanIsTurbo() {
        val guard = read("core/guard/MsnGuardVpnService.kt")
        assertTrue(guard.contains("""setenv("AETHER_SCAN", "turbo", true)"""))
        assertFalse(guard.contains("""setenv("AETHER_SCAN", "balanced", true)"""))
    }

    @Test
    fun unsetMasqueTransportDefaultsToH2WithFragmentationOff() {
        val coreConfig = read("core/guard/CoreConfig.kt")
        assertTrue(
            "CoreConfig.resolveMasqueTransport must default to h2 for Iran carriers",
            coreConfig.contains("""return "h2"""")
        )
        assertTrue(
            "CoreConfig.resolveH2Fragmentation must default to false (MSN-GUARD v3.5)",
            coreConfig.contains("""prefs.getString("h2_fragmentation", "off")""")
        )
        val vm = read("ui/ScanViewModel.kt")
        assertTrue(vm.contains("""getPrefString("default_masque_transport", "h2")"""))
    }

    @Test
    fun aetherCliLiveTunnelNeverUsesTemporaryShardUpstreamAndSkipsFilterOnHev() {
        val guard = read("core/guard/MsnGuardVpnService.kt")
        assertFalse(
            "Live Aether CLI tunnel must NOT pipe through temporary SHARD provisioning proxy",
            guard.contains("""upstreamProxy = upstreamUrl""")
        )
        assertTrue(
            "Hev/Zeptun must receive real establishedTun directly without TunPacketFilter socketpair",
            guard.contains("val targetWarpTun = if (useHev) {")
        )
    }

    @Test
    fun cachePurgedOnlyOnIdentityErrors() {
        val guard = read("core/guard/MsnGuardVpnService.kt")
        val i = guard.indexOf("CoreConfig.purgeMasqueCache(this@GuardVpnService)")
        assertTrue(i > 0)
        val before = guard.substring((i - 600).coerceAtLeast(0), i)
        assertTrue("purge must be guarded by the re-register check", before.contains("re-register"))
    }
}
