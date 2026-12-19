package com.ahoura.asha_scanner_ip

import com.ahoura.asha_scanner_ip.core.aether.AetherCliConfig
import com.ahoura.asha_scanner_ip.core.aether.AetherCliProcessManager
import com.ahoura.asha_scanner_ip.core.aether.AetherCliSettings
import com.ahoura.asha_scanner_ip.core.parser.AetherFmt
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Aether v2.5.0 options. Each combination the CLI refuses (and exits on) was
 * checked against the real v2.5.0 binary: --handshake-via with WireGuard or
 * classic gool, --handshake-via with -6, and --nat64 with an unknown country.
 * These tests keep the app from ever generating those.
 */
class AetherV25OptionsTest {

    private fun valueOf(args: List<String>, flag: String): String? =
        args.indexOf(flag).takeIf { it >= 0 }?.let { args.getOrNull(it + 1) }

    @Test
    fun handshakeViaGoesOnlyToHttp3Protocols() {
        for (p in listOf("masque", "mim", "wom")) {
            val args = AetherCliConfig.buildArgs(AetherCliSettings(protocol = p, handshakeVia = "de"))
            assertEquals("protocol $p", "DE", valueOf(args, "--handshake-via"))
        }
        // wireguard and classic gool (WireGuard-in-WireGuard) have no HTTP/3 handshake.
        for (p in listOf("wireguard", "wg", "gool")) {
            val args = AetherCliConfig.buildArgs(AetherCliSettings(protocol = p, handshakeVia = "DE"))
            assertFalse("protocol $p", "--handshake-via" in args)
        }
    }

    @Test
    fun handshakeViaValidation() {
        assertEquals("DE", AetherCliConfig.normalizeHandshakeVia(" de "))
        assertEquals("socks5://127.0.0.1:1080", AetherCliConfig.normalizeHandshakeVia("socks5://127.0.0.1:1080"))
        assertEquals("http://h:8080", AetherCliConfig.normalizeHandshakeVia("http://h:8080"))
        assertNull(AetherCliConfig.normalizeHandshakeVia(""))
        assertNull(AetherCliConfig.normalizeHandshakeVia("off"))
        assertNull(AetherCliConfig.normalizeHandshakeVia("DEU"))
        assertNull(AetherCliConfig.normalizeHandshakeVia("https://h"))
        assertNull(AetherCliConfig.normalizeHandshakeVia("--insecure"))
    }

    @Test
    fun nat64OnlyForWomAndOnlyKnownCountries() {
        val wom = AetherCliConfig.buildArgs(AetherCliSettings(protocol = "wom", nat64 = "gb"))
        assertEquals("GB", valueOf(wom, "--nat64"))
        // "auto" is Aether's default: no flag needed.
        assertFalse("--nat64" in AetherCliConfig.buildArgs(AetherCliSettings(protocol = "wom", nat64 = "auto")))
        assertEquals("off", valueOf(AetherCliConfig.buildArgs(AetherCliSettings(protocol = "wom", nat64 = "OFF")), "--nat64"))
        assertFalse("--nat64" in AetherCliConfig.buildArgs(AetherCliSettings(protocol = "masque", nat64 = "GB")))
        assertFalse("--nat64" in AetherCliConfig.buildArgs(AetherCliSettings(protocol = "wom", nat64 = "DE")))

        assertEquals("NL,GB", AetherCliConfig.normalizeNat64("nl, gb"))
        assertEquals("2a00:1098:2b::1:0:0/96", AetherCliConfig.normalizeNat64("2a00:1098:2b::1:0:0/96"))
        assertNull(AetherCliConfig.normalizeNat64("NL,xx"))
        assertNull(AetherCliConfig.normalizeNat64("NL,2a00:1098:2b::1:0:0/96"))
    }

    @Test
    fun openerAndInsecure() {
        val args = AetherCliConfig.buildArgs(AetherCliSettings(protocol = "masque", opener = "stun", insecure = true))
        assertEquals("stun", valueOf(args, "--opener"))
        assertTrue("--insecure" in args)
        // auto is the default; unknown values are dropped; WireGuard has no opener.
        assertFalse("--opener" in AetherCliConfig.buildArgs(AetherCliSettings(protocol = "masque", opener = "auto")))
        assertFalse("--opener" in AetherCliConfig.buildArgs(AetherCliSettings(protocol = "masque", opener = "bogus")))
        assertFalse("--opener" in AetherCliConfig.buildArgs(AetherCliSettings(protocol = "wireguard", opener = "stun")))
        assertFalse("--insecure" in AetherCliConfig.buildArgs(AetherCliSettings(protocol = "masque")))
    }

    @Test
    fun multiSniPassesThroughAndBlankLeavesRotationOn() {
        val args = AetherCliConfig.buildArgs(AetherCliSettings(protocol = "masque", masqueSni = "a.com,b.com"))
        assertEquals("a.com,b.com", valueOf(args, "--masque-sni"))
        assertFalse("--masque-sni" in AetherCliConfig.buildArgs(AetherCliSettings(protocol = "masque")))
    }

    @Test
    fun jsonRoundTripKeepsV25Fields() {
        val s = AetherCliSettings(protocol = "wom", handshakeVia = "DE", nat64 = "FI", opener = "quic-v2", insecure = true)
        val back = AetherCliConfig.fromJson(AetherCliConfig.toJson(s))
        assertEquals("DE", back.handshakeVia)
        assertEquals("FI", back.nat64)
        assertEquals("quic-v2", back.opener)
        assertTrue(back.insecure)
        // Settings saved by the v2.4 build have none of these keys.
        val old = AetherCliConfig.fromJson("""{"protocol":"masque"}""")
        assertEquals("", old.handshakeVia)
        assertFalse(old.insecure)
    }

    @Test
    fun ipv6OnlyPeerDropsHandshakeVia() {
        val args = AetherCliConfig.buildArgs(
            AetherCliSettings(protocol = "masque", peer = "[2606:4700:103::1]:443", handshakeVia = "DE")
        )
        val effective = AetherCliProcessManager.resolveEffectiveArgs(args)
        assertTrue("-6" in effective)
        assertFalse("--handshake-via" in effective)
        assertFalse("DE" in effective)

        val v4 = AetherCliProcessManager.resolveEffectiveArgs(
            AetherCliConfig.buildArgs(AetherCliSettings(protocol = "masque", peer = "162.159.198.1:443", handshakeVia = "DE"))
        )
        assertTrue("-4" in v4)
        assertEquals("DE", valueOf(v4, "--handshake-via"))
    }

    @Test
    fun aetherLinkCarriesViaAndNat64() {
        val uri = AetherFmt.toUri(name = "x", protocol = "wom", handshakeVia = "DE", nat64 = "GB")
        assertEquals("DE", AetherFmt.queryParam(uri, "via"))
        assertEquals("GB", AetherFmt.queryParam(uri, "nat64"))
        // nat64 is WOM-only; sni is only read when stated.
        val masque = AetherFmt.toUri(name = "x", protocol = "masque", nat64 = "GB")
        assertEquals("", AetherFmt.queryParam(masque, "nat64"))
        assertEquals("", AetherFmt.queryParam(masque, "sni"))
        assertEquals("a.com,b.com", AetherFmt.queryParam("aether://?protocol=masque&sni=a.com%2Cb.com#n", "sni"))
    }
}
