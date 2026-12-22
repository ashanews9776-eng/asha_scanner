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

    @Test
    fun velocePeerFlagsClassicGoolAndTransportOptions() {
        val masqueH2 = AetherCliConfig.buildArgs(
            AetherCliSettings(
                protocol = "masque",
                transport = "h2",
                scanMode = "turbo",
                ip = "v4",
                peer = "162.159.198.1:443",
                ech = true,
                exitLoc = "de,se",
                dns = "1.1.1.1,1.0.0.1",
                keepalive = 10,
                handshakeVia = "DE",
                opener = "stun",
            )
        )
        assertEquals("masque", valueOf(masqueH2, "--protocol"))
        assertTrue("--h2" in masqueH2)
        assertFalse("--h3" in masqueH2)
        assertEquals("turbo", valueOf(masqueH2, "--scan"))
        assertEquals("v4", valueOf(masqueH2, "--ip"))
        assertEquals("162.159.198.1:443", valueOf(masqueH2, "--peer"))
        assertEquals("auto", valueOf(masqueH2, "--ech"))
        assertEquals("DE,SE", valueOf(masqueH2, "--exit-loc"))
        assertEquals("1.1.1.1,1.0.0.1", valueOf(masqueH2, "--dns"))
        assertEquals("10", valueOf(masqueH2, "--keepalive"))
        // H2 must never emit HTTP/3-only flags.
        assertFalse("--handshake-via" in masqueH2)
        assertFalse("--opener" in masqueH2)

        // Classic GOOL uses --gool-classic (never --protocol gool) + --wiw-peers.
        val classic = AetherCliConfig.buildArgs(
            AetherCliSettings(protocol = "gool", peer = "162.159.192.1:2408,162.159.193.1:2408", noize = "gfw")
        )
        assertTrue("--gool-classic" in classic)
        assertFalse("--protocol" in classic)
        assertEquals("162.159.192.1:2408,162.159.193.1:2408", valueOf(classic, "--wiw-peers"))
        assertEquals("gfw", valueOf(classic, "--noize"))

        // WOM uses --protocol gool + --gool-peer.
        val wom = AetherCliConfig.buildArgs(
            AetherCliSettings(protocol = "wom", transport = "h3", peer = "162.159.199.238:443")
        )
        assertEquals("gool", valueOf(wom, "--protocol"))
        assertTrue("--h3" in wom)
        assertEquals("162.159.199.238:443", valueOf(wom, "--gool-peer"))

        // MIM uses --protocol mim + --mim-peers.
        val mim = AetherCliConfig.buildArgs(
            AetherCliSettings(protocol = "mim", peer = "162.159.198.1:443,162.159.199.1:443")
        )
        assertEquals("mim", valueOf(mim, "--protocol"))
        assertEquals("162.159.198.1:443,162.159.199.1:443", valueOf(mim, "--mim-peers"))
    }

    @Test
    fun scannedEndpointParsesAllFiveProtocols() {
        assertEquals(
            "162.159.198.2:443",
            AetherCliConfig.scannedEndpoint(
                "masque",
                listOf(
                    "INFO selected MASQUE gateway 162.159.198.1:443 (120ms)",
                    "INFO selected MASQUE gateway 162.159.198.2:443 (42ms)",
                ),
            ),
        )
        assertEquals(
            "162.159.192.5:2408",
            AetherCliConfig.scannedEndpoint(
                "wireguard",
                listOf("INFO selected WireGuard endpoint 162.159.192.5:2408"),
            ),
        )
        assertEquals(
            "162.159.195.8:2408",
            AetherCliConfig.scannedEndpoint(
                "wom",
                listOf("INFO gool ready: masque 162.159.198.1:443 carries wireguard 162.159.195.8:2408"),
            ),
        )
        assertEquals(
            "162.159.192.1:2408,162.159.193.2:2408",
            AetherCliConfig.scannedEndpoint(
                "gool",
                listOf("INFO using cloudflare edge 162.159.192.1:2408 (outer) and 162.159.193.2:2408 (inner)"),
            ),
        )
        assertEquals(
            "162.159.198.1:443,162.159.199.2:443",
            AetherCliConfig.scannedEndpoint(
                "mim",
                listOf("INFO masque-in-masque ready: 162.159.198.1:443 (outer) and 162.159.199.2:443 (inner)"),
            ),
        )
    }

    @Test
    fun stripInheritedAetherEnvClearsProxyAndAetherVars() {
        val env = mutableMapOf(
            "PATH" to "/system/bin",
            "AETHER_PEER" to "1.2.3.4:443",
            "http_proxy" to "http://127.0.0.1:8080",
            "HTTPS_PROXY" to "http://127.0.0.1:8080",
            "ALL_PROXY" to "socks5://127.0.0.1:1080",
            "SOCKS_PROXY" to "socks5://127.0.0.1:1080",
            "NO_PROXY" to "localhost",
            "RUST_LOG" to "trace",
        )
        com.ahoura.asha_scanner_ip.core.aether.AetherKeyManager.stripInheritedAetherEnv(env)
        assertEquals(mapOf("PATH" to "/system/bin"), env)
    }

    @Test
    fun explicitIpv6FlagStripsHandshakeVia() {
        val args = AetherCliConfig.buildArgs(
            AetherCliSettings(protocol = "masque", ip = "v6", handshakeVia = "DE")
        )
        val effective = AetherCliProcessManager.resolveEffectiveArgs(args)
        assertEquals("v6", valueOf(effective, "--ip"))
        assertFalse("--handshake-via" in effective)
        assertFalse("DE" in effective)
    }

    @Test
    fun verifySocksDataFlowDistinguishesWorkingAndZombieTunnels() {
        // Working mock SOCKS5 server returning HTTP/1.1 204
        java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { working ->
            val t = Thread {
                working.accept().use { client ->
                    val inp = client.getInputStream()
                    val out = client.getOutputStream()
                    // Greeting
                    val g = ByteArray(3)
                    inp.read(g)
                    out.write(byteArrayOf(0x05, 0x00))
                    out.flush()
                    // CONNECT request (ATYP=DOMAIN)
                    val hdr = ByteArray(5)
                    inp.read(hdr)
                    val hostLen = hdr[4].toInt() and 0xFF
                    inp.read(ByteArray(hostLen + 2))
                    // Reply success (IPv4 0.0.0.0:0)
                    out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                    out.flush()
                    // Read HTTP request and reply 204
                    inp.read(ByteArray(128))
                    out.write("HTTP/1.1 204 No Content\r\n\r\n".toByteArray(Charsets.US_ASCII))
                    out.flush()
                }
            }.apply { isDaemon = true; start() }
            assertTrue(
                AetherCliProcessManager.verifySocksDataFlow(
                    port = working.localPort,
                    timeoutMs = 2_000,
                    probes = listOf("cp.cloudflare.com" to 80),
                )
            )
            t.join(1_000)
        }

        // Zombie mock SOCKS5 server: answers greeting 05 00 + CONNECT 00, then closes with 0 bytes
        java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { zombie ->
            val t = Thread {
                zombie.accept().use { client ->
                    val inp = client.getInputStream()
                    val out = client.getOutputStream()
                    inp.read(ByteArray(3))
                    out.write(byteArrayOf(0x05, 0x00))
                    out.flush()
                    val hdr = ByteArray(5)
                    inp.read(hdr)
                    val hostLen = hdr[4].toInt() and 0xFF
                    inp.read(ByteArray(hostLen + 2))
                    out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                    out.flush()
                    // Blackhole: close without any HTTP data
                }
            }.apply { isDaemon = true; start() }
            assertFalse(
                AetherCliProcessManager.verifySocksDataFlow(
                    port = zombie.localPort,
                    timeoutMs = 1_500,
                    probes = listOf("cp.cloudflare.com" to 80),
                )
            )
            t.join(1_000)
        }
    }
}
