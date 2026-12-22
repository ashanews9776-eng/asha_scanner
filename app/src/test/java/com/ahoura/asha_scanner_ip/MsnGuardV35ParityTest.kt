package com.ahoura.asha_scanner_ip

import com.ahoura.asha_scanner_ip.core.guard.AetherWarpArgsBuilder
import com.ahoura.asha_scanner_ip.core.guard.CoreConfig
import com.ahoura.asha_scanner_ip.core.guard.HevEngine
import com.ahoura.asha_scanner_ip.core.guard.IranBypassHelper
import com.ahoura.asha_scanner_ip.core.guard.LanternEngine
import com.ahoura.asha_scanner_ip.core.guard.MasqueSniProbe
import com.ahoura.asha_scanner_ip.core.guard.MtuConfig
import com.ahoura.asha_scanner_ip.core.guard.SmartSplitSub
import com.ahoura.asha_scanner_ip.core.guard.TorManager
import com.ahoura.asha_scanner_ip.core.guard.TunnelDnsHealth
import com.ahoura.asha_scanner_ip.core.guard.ZeptunEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class MsnGuardV35ParityTest {

    @Test
    fun masqueSniPresetsAndValidationMatchMsnGuardV35() {
        assertEquals("android.chat.openai.com", CoreConfig.MASQUE_SNI_DEFAULT)
        assertTrue(CoreConfig.MASQUE_SNI_PRESETS.size >= 30)
        assertEquals(CoreConfig.MASQUE_SNI_DEFAULT, CoreConfig.MASQUE_SNI_PRESETS.first())
        assertEquals("www.cloudflare.com", CoreConfig.MASQUE_SNI_PRESETS.last())
        assertEquals(CoreConfig.MASQUE_SNI_PRESETS.size, CoreConfig.MASQUE_SNI_PRESETS.distinct().size)
        for (preset in CoreConfig.MASQUE_SNI_PRESETS) {
            assertEquals(preset, CoreConfig.masqueSniOf(preset))
        }

        // Trailing dot normalization
        assertEquals("chatgpt.com", CoreConfig.masqueSniOf("  chatgpt.com.  "))
        // Reject invalid inputs: empty, double dot, IPv4, IPv6, spaces, slash
        assertNull(CoreConfig.masqueSniOf(""))
        assertNull(CoreConfig.masqueSniOf("   "))
        assertNull(CoreConfig.masqueSniOf("chatgpt.com.."))
        assertNull(CoreConfig.masqueSniOf("162.159.192.1"))
        assertNull(CoreConfig.masqueSniOf("2606:4700::1"))
        assertNull(CoreConfig.masqueSniOf("chat gpt.com"))
        assertNull(CoreConfig.masqueSniOf("https://chatgpt.com"))
    }

    @Test
    fun masqueSniProbeRingAndThreeVerdictJudge() {
        val toml = """
            carrier = "masque-h2"
            peer = "162.159.199.238:443"
            recent = [
                "162.159.199.238:443",
                "162.159.197.250:443",
                "[2606:4700:d0::1]:443"
            ]
        """.trimIndent()
        val ring = MasqueSniProbe.ringOf(toml)
        assertEquals(4, ring.size) // 3 unique from toml + fallback edge
        assertEquals(MasqueSniProbe.Target("162.159.199.238", 443), ring[0])
        assertEquals(MasqueSniProbe.Target("162.159.197.250", 443), ring[1])
        assertEquals(MasqueSniProbe.Target("2606:4700:d0::1", 443), ring[2])
        assertEquals(MasqueSniProbe.Target(MasqueSniProbe.FALLBACK_EDGE, 443), ring[3])

        // WireGuard record is ignored, leaving only fallback edge
        val wgRing = MasqueSniProbe.ringOf("""carrier = "wireguard"
peer = "162.159.192.1:2408"""")
        assertEquals(listOf(MasqueSniProbe.Target(MasqueSniProbe.FALLBACK_EDGE, 443)), wgRing)

        // Verdict HEALTHY
        val healthy = MasqueSniProbe.judge("grok.com", ring) { sni, target ->
            sni == "grok.com" && target.host == "162.159.197.250"
        }
        assertEquals(MasqueSniProbe.Verdict.HEALTHY, healthy.verdict)
        assertEquals("162.159.197.250", healthy.witness?.host)
        assertEquals(2, healthy.tried)

        // Verdict BLOCKED (candidate fails, default chatgpt.com succeeds on control)
        val blocked = MasqueSniProbe.judge("www.cloudflare.com", ring) { sni, target ->
            sni == CoreConfig.MASQUE_SNI_DEFAULT && target.host == "162.159.199.238"
        }
        assertEquals(MasqueSniProbe.Verdict.BLOCKED, blocked.verdict)
        assertEquals("162.159.199.238", blocked.witness?.host)

        // Verdict NO_GATEWAY (both candidate and default fail)
        val noGw = MasqueSniProbe.judge("www.cloudflare.com", ring) { _, _ -> false }
        assertEquals(MasqueSniProbe.Verdict.NO_GATEWAY, noGw.verdict)
        assertNull(noGw.witness)
    }

    @Test
    fun aetherWarpArgsBuilderCoversAllWarpProtocols() {
        // 1. MASQUE HTTP/2 with Floating SNI + custom MTU
        val masqueH2 = AetherWarpArgsBuilder.build(
            AetherWarpArgsBuilder.Spec(
                protocol = "masque",
                configPath = "/data/aether.toml",
                bindAddress = "127.0.0.1:1819",
                masqueTransport = "h2",
                masqueSni = "chatgpt.com,chess.com,www.cloudflare.com",
                h2Fragment = true,
                fragmentSize = "8-16",
                fragmentDelay = "2-10",
                mtu = 1280,
                customMtu = true,
            )
        )
        assertTrue(masqueH2.args.containsAll(listOf("--protocol", "masque", "--h2", "-4", "--masque-sni", "chatgpt.com,chess.com,www.cloudflare.com", "--fragment")))
        assertFalse(masqueH2.args.contains("--no-data-check"))
        assertFalse(masqueH2.args.contains("--noize"))
        assertEquals("1", masqueH2.env["AETHER_MASQUE_HTTP2"])
        assertEquals("chatgpt.com,chess.com,www.cloudflare.com", masqueH2.env["AETHER_MASQUE_SNI"])
        assertEquals("1280", masqueH2.env["AETHER_MASQUE_MTU"])
        assertEquals("1", masqueH2.env["AETHER_STATS"])

        // Default (non-custom) MTU leaves AETHER_MASQUE_MTU unset so Aether keeps optimal inner MTU (1500)
        val masqueDefaultMtu = AetherWarpArgsBuilder.build(
            AetherWarpArgsBuilder.Spec(
                protocol = "masque",
                configPath = "/data/aether.toml",
                bindAddress = "127.0.0.1:1819",
                masqueTransport = "h2",
                masqueSni = "chatgpt.com",
                customMtu = false,
            )
        )
        assertNull(masqueDefaultMtu.env["AETHER_MASQUE_MTU"])

        // 2. MASQUE HTTP/3 with STUN + QUIC v2 opener
        val masqueH3 = AetherWarpArgsBuilder.build(
            AetherWarpArgsBuilder.Spec(
                protocol = "masque",
                configPath = "/data/aether.toml",
                bindAddress = "127.0.0.1:1819",
                masqueTransport = "h3",
                masqueSni = "grok.com",
                opener = "auto",
            )
        )
        assertTrue(masqueH3.args.containsAll(listOf("--h3", "--opener", "auto", "--masque-sni", "grok.com")))
        assertEquals("0", masqueH3.env["AETHER_MASQUE_HTTP2"])
        assertEquals("auto", masqueH3.env["AETHER_OPENER"])

        // 3. WireGuard defaults to aggressive obfuscation
        val wg = AetherWarpArgsBuilder.build(
            AetherWarpArgsBuilder.Spec(
                protocol = "wireguard",
                configPath = "/data/aether.toml",
                bindAddress = "127.0.0.1:1819",
                mtu = 1280,
                customMtu = true,
            )
        )
        assertTrue(wg.args.containsAll(listOf("--protocol", "wg", "--noize", "aggressive")))
        assertFalse(wg.args.contains("--masque-sni"))
        assertEquals("aggressive", wg.env["AETHER_NOIZE"])
        assertEquals("1280", wg.env["AETHER_WG_MTU"])

        // 4. Classic WoW (gool) uses --gool-classic + aggressive noize
        val wow = AetherWarpArgsBuilder.build(
            AetherWarpArgsBuilder.Spec(
                protocol = "gool",
                configPath = "/data/aether.toml",
                bindAddress = "127.0.0.1:1819",
            )
        )
        assertTrue(wow.args.containsAll(listOf("--protocol", "gool", "--gool-classic", "--noize", "aggressive")))
        assertEquals("classic", wow.env["AETHER_GOOL_MODE"])

        // 5. WOM (WG over MASQUE — foreign exit) uses --protocol gool WITHOUT --gool-classic + Floating SNI
        val wom = AetherWarpArgsBuilder.build(
            AetherWarpArgsBuilder.Spec(
                protocol = "wom",
                configPath = "/data/aether.toml",
                bindAddress = "127.0.0.1:1819",
                masqueTransport = "h2",
                masqueSni = "chatgpt.com",
            )
        )
        assertTrue(wom.args.containsAll(listOf("--protocol", "gool", "--h2", "--masque-sni", "chatgpt.com")))
        assertFalse(wom.args.contains("--gool-classic"))
        assertNull(wom.env["AETHER_GOOL_MODE"])

        // 6. MIM uses --protocol mim + H2 + Floating SNI
        val mim = AetherWarpArgsBuilder.build(
            AetherWarpArgsBuilder.Spec(
                protocol = "mim",
                configPath = "/data/aether.toml",
                bindAddress = "127.0.0.1:1819",
                masqueTransport = "h2",
                masqueSni = "chess.com",
            )
        )
        assertTrue(mim.args.containsAll(listOf("--protocol", "mim", "--h2", "-4", "--masque-sni", "chess.com")))
    }

    @Test
    fun hevEngineYamlConfigContainsMapDnsAndUdpMode() {
        val normal = HevEngine.buildYaml(socksPort = 1819, mtu = 1280, dnsOnly = false)
        assertTrue(normal.contains("mtu: 1280"))
        assertTrue(normal.contains("port: 1819"))
        assertTrue(normal.contains("udp: udp"))
        assertTrue(normal.contains("address: 198.18.0.2"))
        assertTrue(normal.contains("network: 100.64.0.0"))

        val tor = HevEngine.buildYaml(socksPort = 1821, mtu = 1500, dnsOnly = true)
        assertTrue(tor.contains("udp: tcp"))
        assertTrue(tor.contains("port: 1821"))
    }

    @Test
    fun iranBypassHelperGuardsPrivateAndAllowsPublicIranRanges() {
        // Must NEVER exclude private/loopback/CGNAT/mapdns/ULA/broad prefixes
        val forbidden = listOf(
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "198.18.0.0/15",
            "2.0.0.0/7",
            "fc00::/7",
            "fe80::/10",
            "::1/128",
        )
        for (cidr in forbidden) {
            val parsed = IranBypassHelper.parseCidr(cidr)
            assertNotNull("Expected valid parse for $cidr", parsed)
            assertTrue("Must block $cidr", IranBypassHelper.isNeverExcluded(parsed!!.address.address, parsed.prefixLength))
        }

        // Must ALLOW legitimate Iranian public IPv4 & IPv6 ranges
        val allowed = listOf("2.144.0.0/14", "5.57.32.0/21", "185.4.28.0/22", "2a00:10c0::/32")
        for (cidr in allowed) {
            val parsed = IranBypassHelper.parseCidr(cidr)
            assertNotNull("Expected valid parse for $cidr", parsed)
            assertFalse("Must allow $cidr", IranBypassHelper.isNeverExcluded(parsed!!.address.address, parsed.prefixLength))
        }

        // Comments and malformed lines ignored safely
        assertNull(IranBypassHelper.parseCidr("# comment"))
        assertNull(IranBypassHelper.parseCidr("   "))
        assertNull(IranBypassHelper.parseCidr("not-a-cidr"))
    }

    @Test
    fun tunnelDnsHealthQueryAndTxIdMatch() {
        val q = TunnelDnsHealth.buildQuery("irnic.ir")
        assertTrue(q.size > 16)
        assertTrue(TunnelDnsHealth.matchesTransactionId(q, q.copyOf()))
        val different = q.copyOf().also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
        assertFalse(TunnelDnsHealth.matchesTransactionId(q, different))
    }

    @Test
    fun mtuConfigMapsAllProtocols() {
        assertEquals(MtuConfig.Method.MASQUE, MtuConfig.methodForProtocol("MASQUE"))
        assertEquals(MtuConfig.Method.MASQUE, MtuConfig.methodForProtocol("MIM"))
        assertEquals(MtuConfig.Method.WOM, MtuConfig.methodForProtocol("WOM"))
        assertEquals(MtuConfig.Method.WIREGUARD, MtuConfig.methodForProtocol("WIREGUARD"))
        assertEquals(MtuConfig.Method.WOW, MtuConfig.methodForProtocol("GOOL"))
        assertEquals(MtuConfig.Method.PSIPHON, MtuConfig.methodForProtocol("PSIPHON"))
        assertEquals(MtuConfig.Method.TOR, MtuConfig.methodForProtocol("TOR"))
        assertEquals(MtuConfig.Method.SHARD, MtuConfig.methodForProtocol("SHARD"))
    }

    @Test
    fun psiphonCdnFrontingParsersAndDefaults() {
        assertTrue(CoreConfig.CDN_EDGE_IPS.size >= 9)
        assertTrue(CoreConfig.CDN_DEFAULT_VERIFY_NAMES.contains("a248.e.akamai.net"))
        assertEquals(
            listOf("23.215.0.206", "104.18.0.0/24"),
            CoreConfig.parseCdnIpList("23.215.0.206, invalid-ip, 104.18.0.0/24; 23.215.0.206 999.1.1.1"),
        )
        assertEquals(
            listOf("pypi.org", "cdn.example.com"),
            CoreConfig.parseCdnSniList("PyPI.org, 1.2.3.4, cdn.example.com, pypi.org, bad host"),
        )
    }

    @Test
    fun zeptunEngineTomlNormalAndPsiphonStrictSocks() {
        val normal = ZeptunEngine.buildToml(rawFd = 42, socksPort = 1819, mtu = 1280, upstreamDns = "1.1.1.1", strictSocks = false)
        assertTrue(normal.contains("fd = 42"))
        assertTrue(normal.contains("mtu = 1280"))
        assertTrue(normal.contains("fake_ip = true"))
        assertTrue(normal.contains("udp_mode = \"udp\""))
        assertFalse(normal.contains("pipeline = false"))

        val psiphon = ZeptunEngine.buildToml(rawFd = 43, socksPort = 1819, mtu = 1500, strictSocks = true)
        assertTrue(psiphon.contains("udp_mode = \"tcp\""))
        assertTrue(psiphon.contains("pipeline = false"))
    }

    @Test
    fun torDefaultsToChainedOverWarpAndSmartSplitValidatesJson() {
        assertTrue(TorManager.CHAIN_ARMED_DEFAULT)
        assertTrue(SmartSplitSub.isValidPayload("""{"profiles":[{"name":"p1"}]}"""))
        assertFalse(SmartSplitSub.isValidPayload("""{"profiles":[]}"""))
        assertFalse(SmartSplitSub.isValidPayload("not-json"))
    }

    @Test
    fun lanternTunRequestParsesPrefixesAndDns() {
        val req = LanternEngine.TunRequest(
            """{
                "mtu": 1400,
                "auto_route": true,
                "inet4_address": ["10.10.1.1/30"],
                "inet6_address": ["fdfe:dcba:9876::1/126"],
                "dns_servers": ["172.19.0.2"],
                "routes4": ["0.0.0.0/0"],
                "excludes4": ["192.168.0.0/16"]
            }"""
        )
        assertEquals(1400, req.mtu)
        assertTrue(req.autoRoute)
        assertEquals(listOf("10.10.1.1" to 30), req.inet4)
        assertEquals(listOf("fdfe:dcba:9876::1" to 126), req.inet6)
        assertEquals(listOf("172.19.0.2"), req.dnsServers)
        assertEquals(listOf("0.0.0.0" to 0), req.routes4)
        assertEquals(listOf("192.168.0.0" to 16), req.excludes4)
    }

    @Test
    fun shardConfigsRejectsLoopbackAndSanitizesCorruptedXhttpExtra() {
        val sample = """
            vless://b1671405-ffaa-4aed-811b-40855d3be66a@188.114.98.0:443?encryption=none&security=tls&type=xhttp&host=usa.fortunate.de5.net&path=%2F&mode=packet-up&sni=usa.fortunate.de5.net&alpn=h2&fp=unsafe#F%26F
            vless://b1671405-ffaa-4aed-811b-40855d3be66a@127.0.0.1:40443?encryption=none&security=tls&type=xhttp&host=usa.fortunate.de5.net&path=%2F&mode=packet-up&sni=usa.fortunate.de5.net&alpn=h2&fp=chrome#Sni-Spoofing
            vless://e4e408d6-0040-4a8f-81a7-ac4297c73a78@188.114.98.0:443?security=tls&type=ws&host=example.trycloudflare.com&path=%2Fws&sni=example.trycloudflare.com&fp=unsafe#WS
        """.trimIndent()
        val parsed = com.ahoura.asha_scanner_ip.core.guard.ShardConfigs.parse(sample)
        assertEquals(2, parsed.size)
        assertTrue(parsed.none { it.address.startsWith("127.") })
        assertEquals("packet-up", parsed.first { it.network == "xhttp" }.xhttpMode)

        // Corrupted upstream extra with leading '+' or escaped quotes must be dropped safely
        assertNull(
            com.ahoura.asha_scanner_ip.core.guard.ShardConfigs.sanitizeXhttpExtra(
                """{"scMaxEachPostBytes":"+1000000","+\"scMaxConcurrentPosts\"":"+100"}"""
            )
        )
        // Clean extra JSON is preserved
        assertNotNull(
            com.ahoura.asha_scanner_ip.core.guard.ShardConfigs.sanitizeXhttpExtra(
                """{"xmux":{"maxConnections":1,"maxReuseTimes":0}}"""
            )
        )

        // Bundled shard-seed.txt must parse cleanly with >= 14 unique live non-loopback nodes
        // (keeping h2/h3 ALPN variants distinct so h2 TCP nodes are never deduped away).
        val seedFile = java.io.File("src/main/assets/shard-seed.txt")
        val seedNodes = com.ahoura.asha_scanner_ip.core.guard.ShardConfigs.parse(seedFile.readText())
        assertTrue("Expected >= 14 unique valid seed nodes, got ${seedNodes.size}", seedNodes.size >= 14)
        assertTrue(seedNodes.none { it.address.startsWith("127.") })
        assertTrue(seedNodes.any { it.network == "xhttp" && it.alpn.contains("h2") })
    }

    @Test
    fun shardAndPowRegressionGuardsInSource() {
        // 1. ShardConfigs must NEVER emit an invalid URL in a protocol:"dns" outbound
        val shardConfigsSrc = java.io.File(
            "src/main/java/com/ahoura/asha_scanner_ip/core/guard/ShardConfigs.kt"
        ).readText()
        assertFalse(
            "ShardConfigs must not inject broken doh-resolver dns outbound with https:// URL",
            shardConfigsSrc.contains("DOH_OUTBOUND_TAG"),
        )

        // 2. MsnGuardVpnService must NEVER force legacy SSL_CERT_DIR=/system/etc/security/cacerts
        //    (empty stub on Android 14+, breaking Go crypto/x509 TLS in Psiphon & PoW)
        val vpnServiceSrc = java.io.File(
            "src/main/java/com/ahoura/asha_scanner_ip/core/guard/MsnGuardVpnService.kt"
        ).readText()
        assertFalse(
            "MsnGuardVpnService must unset SSL_CERT_DIR instead of setting legacy /system/etc/security/cacerts",
            vpnServiceSrc.contains("""Os.setenv("SSL_CERT_DIR""""),
        )

        // 3. ShardSocksFront must forward CMD_UDP_ASSOCIATE for HevEngine / ZeptunEngine
        val shardFrontSrc = java.io.File(
            "src/main/java/com/ahoura/asha_scanner_ip/core/guard/ShardSocksFront.kt"
        ).readText()
        assertTrue(
            "ShardSocksFront must implement relayUdpAssociateThroughNode for Hev/Zeptun",
            shardFrontSrc.contains("private fun relayUdpAssociateThroughNode("),
        )

        // 4. AndroidCaCerts must prefer readable non-empty dirs (e.g. APEX Conscrypt) and skip empty/missing dirs
        val tmpRoot = java.nio.file.Files.createTempDirectory("ca-test").toFile()
        try {
            val emptyLegacy = java.io.File(tmpRoot, "empty_legacy").apply { mkdirs() }
            val apexDir = java.io.File(tmpRoot, "apex_cacerts").apply { mkdirs() }
            java.io.File(apexDir, "root.0").writeText("dummy")
            val missingDir = java.io.File(tmpRoot, "does_not_exist")
            val resolved = com.ahoura.asha_scanner_ip.core.guard.AndroidCaCerts.resolveCertDir(
                listOf(apexDir.absolutePath, emptyLegacy.absolutePath, missingDir.absolutePath)
            )
            assertEquals(apexDir.absolutePath, resolved)
        } finally {
            tmpRoot.deleteRecursively()
        }
    }

    @Test
    fun warpTacticMemoryOrdersLightestFirstAndPromotesWinner() {
        assertEquals("android.chat.openai.com", CoreConfig.MASQUE_SNI_DEFAULT)
        assertEquals("android.chat.openai.com", CoreConfig.MASQUE_SNI_FALLBACK_ROTATION.first())

        val fresh = com.ahoura.asha_scanner_ip.core.guard.WarpTacticMemory.orderedTactics(
            preferredTransport = "h2",
            preferredH2Fragment = false,
            allowH3Fallback = true,
            rememberedTactic = null,
        )
        assertEquals(
            listOf(
                com.ahoura.asha_scanner_ip.core.guard.WarpTacticMemory.Tactic.SNI,
                com.ahoura.asha_scanner_ip.core.guard.WarpTacticMemory.Tactic.FRAGMENT_SNI,
                com.ahoura.asha_scanner_ip.core.guard.WarpTacticMemory.Tactic.FRAGMENT_FINE,
                com.ahoura.asha_scanner_ip.core.guard.WarpTacticMemory.Tactic.H3,
            ),
            fresh,
        )

        val promoted = com.ahoura.asha_scanner_ip.core.guard.WarpTacticMemory.orderedTactics(
            preferredTransport = "h2",
            preferredH2Fragment = false,
            allowH3Fallback = true,
            rememberedTactic = com.ahoura.asha_scanner_ip.core.guard.WarpTacticMemory.Tactic.FRAGMENT_SNI,
        )
        assertEquals(
            com.ahoura.asha_scanner_ip.core.guard.WarpTacticMemory.Tactic.FRAGMENT_SNI,
            promoted.first(),
        )

        val dualHop = com.ahoura.asha_scanner_ip.core.guard.WarpTacticMemory.orderedTactics(
            preferredTransport = "h2",
            preferredH2Fragment = false,
            allowH3Fallback = false,
            rememberedTactic = null,
        )
        assertFalse(dualHop.contains(com.ahoura.asha_scanner_ip.core.guard.WarpTacticMemory.Tactic.H3))
    }

    @Test
    fun ashaPowChainInvariantsAndFallbackGuards() {
        val src = java.io.File(
            "src/main/java/com/ahoura/asha_scanner_ip/core/guard/MsnGuardVpnService.kt"
        ).readText()
        // 1. PROTOCOLS_CHAINABLE must NOT contain QUIC (UDP cannot ride SOCKS5 UpstreamProxyURL)
        val chainableBlock = src
            .substringAfter("private val PROTOCOLS_CHAINABLE = listOf(")
            .substringBefore("\n)")
        assertFalse("PROTOCOLS_CHAINABLE must not include QUIC protocols", chainableBlock.contains("QUIC"))
        assertTrue(
            "PROTOCOLS_CHAINABLE must prioritize direct-IP OSSH first",
            chainableBlock.indexOf("\"OSSH\"") in 0 until chainableBlock.indexOf("\"FRONTED-MEEK-OSSH\""),
        )

        // 2. raiseOuterLeg must honor remembered chainMemory & live-probe the SOCKS outer leg
        assertTrue("raiseOuterLeg must use chainMemory", src.contains("chainMemory in ladder.indices -> chainMemory"))
        assertTrue("raiseOuterLeg must verify live traffic via ShardProbe.check", src.contains("ShardProbe.check(CoreConfig.CHAIN_SOCKS_PORT"))
        assertTrue("raiseOuterLeg must support SHARD outer leg fallback", src.contains("chainOuterIsShard = true"))
        assertTrue("startChainTunnel must fall back to Direct Psiphon if all outer legs blocked", src.contains("falling back to Direct Psiphon"))
    }
}
