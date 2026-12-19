package com.ahoura.asha_scanner_ip

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Locks the MASQUE connect-time defaults. Each of these, flipped, made the
 * native MASQUE connect slower than v0.9.0 and earlier:
 *  - AETHER_SCAN balanced (collect several, keep the fastest) instead of
 *    turbo (first that answers);
 *  - HTTP/2 as the unset default instead of HTTP/3;
 *  - purging the gateway cache on every native exit, not just identity errors.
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
    fun unsetMasqueTransportDefaultsToH3Everywhere() {
        for (path in listOf(
            "core/guard/MsnGuardVpnService.kt",
            "core/guard/CoreConfig.kt",
            "core/vpn/AshaVpnService.kt",
            "ui/ScanViewModel.kt",
        )) {
            val text = read(path)
            assertFalse(path, Regex(""""default_masque_transport",\s*"h2"""").containsMatchIn(text))
        }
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
