package com.ahoura.asha_scanner_ip

import com.ahoura.asha_scanner_ip.core.model.Protocol
import com.ahoura.asha_scanner_ip.core.model.RoutingAction
import com.ahoura.asha_scanner_ip.core.model.RoutingConfig
import com.ahoura.asha_scanner_ip.core.model.RoutingRule
import com.ahoura.asha_scanner_ip.core.model.RuleValidation
import com.ahoura.asha_scanner_ip.core.parser.ProxyParser
import com.ahoura.asha_scanner_ip.core.validator.XrayConfigBuilder
import com.ahoura.asha_scanner_ip.core.vpn.Subscription
import com.ahoura.asha_scanner_ip.core.vpn.SubscriptionHeaders
import com.ahoura.asha_scanner_ip.core.vpn.VpnProfile
import com.ahoura.asha_scanner_ip.data.AppBackupManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class ZedSecureFeaturesTest {

    @Test
    fun parseVmessBase64JsonAndBuildXray() {
        val json = """
            {"v":"2","ps":"Frankfurt VMess","add":"1.2.3.4","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"ws","type":"none","host":"cdn.example.com","path":"/ws","tls":"tls","sni":"cdn.example.com","fp":"chrome"}
        """.trimIndent()
        val link = "vmess://" + Base64.getEncoder().encodeToString(json.toByteArray(Charsets.UTF_8))

        val parsed = ProxyParser.parse(link)
        assertEquals(Protocol.VMESS, parsed.protocol)
        assertEquals("1.2.3.4", parsed.address)
        assertEquals(443, parsed.port)
        assertEquals("11111111-2222-3333-4444-555555555555", parsed.uuid)
        assertEquals("ws", parsed.network)
        assertEquals("tls", parsed.security)
        assertEquals("Frankfurt VMess", parsed.remark)

        val xray = XrayConfigBuilder.buildClientVpnConfig(parsed)
        val ob = xray.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("vmess", ob.getString("protocol"))
        assertEquals(
            "11111111-2222-3333-4444-555555555555",
            ob.getJSONObject("settings").getJSONArray("vnext").getJSONObject(0).getJSONArray("users").getJSONObject(0).getString("id")
        )
    }

    @Test
    fun parseShadowsocksSip002AndSip003Plugin() {
        val creds = Base64.getUrlEncoder().withoutPadding().encodeToString("aes-256-gcm:secret-pass".toByteArray())
        val link = "ss://$creds@9.9.9.9:8388?plugin=v2ray-plugin%3Btls%3Bhost%3Dcdn.test%3Bpath%3D%2Fss#SS%20WS"

        val parsed = ProxyParser.parse(link)
        assertEquals(Protocol.SHADOWSOCKS, parsed.protocol)
        assertEquals("aes-256-gcm", parsed.method)
        assertEquals("secret-pass", parsed.password)
        assertEquals("9.9.9.9", parsed.address)
        assertEquals(8388, parsed.port)
        assertEquals("ws", parsed.network)
        assertEquals("tls", parsed.security)
        assertEquals("cdn.test", parsed.hostHeader)
        assertEquals("/ss", parsed.path)

        val xray = XrayConfigBuilder.buildClientVpnConfig(parsed)
        val ob = xray.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("shadowsocks", ob.getString("protocol"))
        assertEquals("aes-256-gcm", ob.getJSONObject("settings").getJSONArray("servers").getJSONObject(0).getString("method"))
    }

    @Test(expected = ProxyParser.ParseException::class)
    fun rejectUnsupportedShadowsocksNoneCipher() {
        val creds = Base64.getUrlEncoder().withoutPadding().encodeToString("none:pass".toByteArray())
        ProxyParser.parse("ss://$creds@1.2.3.4:443#bad")
    }

    @Test
    fun parseHysteria2WithObfsAndPortHopping() {
        val link = "hy2://myAuthPass@hy.example.com:443?sni=cdn.example.com&obfs=salamander&obfs-password=salam123&mport=20000-30000&hopInterval=25s#HY2%20Fast"
        val parsed = ProxyParser.parse(link)
        assertEquals(Protocol.HYSTERIA2, parsed.protocol)
        assertEquals("hy.example.com", parsed.address)
        assertEquals(443, parsed.port)
        assertEquals("myAuthPass", parsed.password)
        assertEquals("salam123", parsed.obfsPassword)
        assertEquals("20000-30000", parsed.portHopping)
        assertEquals("25", parsed.hopInterval)

        val xray = XrayConfigBuilder.buildClientVpnConfig(parsed)
        val ob = xray.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("hysteria", ob.getString("protocol"))
        val ss = ob.getJSONObject("streamSettings")
        assertEquals("hysteria", ss.getString("network"))
        assertEquals("myAuthPass", ss.getJSONObject("hysteriaSettings").getString("auth"))
        assertEquals(2, ss.getJSONObject("finalmask").getJSONArray("udp").length())
    }

    @Test
    fun parseWireguardConfAndBuildXray() {
        val conf = """
            # Name = Germany WG
            [Interface]
            PrivateKey = PRIVKEY123=
            Address = 10.66.66.2/32, fd42::2/128
            MTU = 1380

            [Peer]
            PublicKey = PUBKEY456=
            Endpoint = 5.6.7.8:51820
            PersistentKeepalive = 25
        """.trimIndent()

        assertTrue(ProxyParser.looksLikeWireguardConf(conf))
        val parsed = ProxyParser.parse(conf)
        assertEquals(Protocol.WIREGUARD, parsed.protocol)
        assertEquals("Germany WG", parsed.remark)
        assertEquals("5.6.7.8", parsed.address)
        assertEquals(51820, parsed.port)
        assertEquals("PRIVKEY123=", parsed.wgPrivateKey)
        assertEquals("PUBKEY456=", parsed.wgPublicKey)
        assertEquals(1380, parsed.wgMtu)

        val xray = XrayConfigBuilder.buildClientVpnConfig(parsed)
        val ob = xray.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("wireguard", ob.getString("protocol"))
        assertEquals("5.6.7.8:51820", ob.getJSONObject("settings").getJSONArray("peers").getJSONObject(0).getString("endpoint"))
    }

    @Test
    fun parseRawXrayJsonAndPatchPortsAndGeo() {
        val raw = """
            {
              "remarks": "My Custom Raw",
              "inbounds": [{"port": 9999, "protocol": "socks"}],
              "outbounds": [
                {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "edge.test", "port": 443, "users": [{"id": "abc"}]}]}}
              ],
              "routing": {
                "rules": [
                  {"type": "field", "domain": ["geosite:nonexistent-tag"], "outboundTag": "block"},
                  {"type": "field", "domain": ["domain:example.com"], "outboundTag": "direct"}
                ]
              }
            }
        """.trimIndent()

        val parsed = ProxyParser.parse(raw)
        assertEquals(Protocol.RAW_JSON, parsed.protocol)
        assertEquals("edge.test", parsed.address)
        assertEquals("My Custom Raw", parsed.remark)

        val built = XrayConfigBuilder.buildClientVpnConfig(parsed, socksPort = 10808, httpPort = 10809)
        assertEquals(10808, built.getJSONArray("inbounds").getJSONObject(0).getInt("port"))
        // Unsupported geosite rule must be safely dropped, keeping only the valid domain rule
        val rules = built.getJSONObject("routing").getJSONArray("rules")
        assertEquals(1, rules.length())
        assertEquals("domain:example.com", rules.getJSONObject(0).getJSONArray("domain").getString(0))
    }

    @Test
    fun buildTwoHopProxyChainUsesDialerProxy() {
        val relay = ProxyParser.parse("vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?security=tls&type=ws&sni=relay.ir#Relay")
        val exit = ProxyParser.parse("trojan://pass123@2.2.2.2:443?security=tls&sni=exit.de#Exit")

        val xray = XrayConfigBuilder.buildClientVpnConfig(
            proxy = exit,
            relayProxy = relay,
        )
        val outbounds = xray.getJSONArray("outbounds")
        val mainOb = outbounds.getJSONObject(0)
        val relayOb = outbounds.getJSONObject(1)

        assertEquals("proxy", mainOb.getString("tag"))
        assertEquals("relay", mainOb.getJSONObject("streamSettings").getJSONObject("sockopt").getString("dialerProxy"))
        assertEquals("relay", relayOb.getString("tag"))
        assertEquals("vless", relayOb.getString("protocol"))
    }

    @Test
    fun routingRulesAndPresetsInjectedSafely() {
        val proxy = ProxyParser.parse("vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?security=tls&sni=test.com#Test")
        val routingCfg = RoutingConfig(
            bypassLan = true,
            blockAds = true,
            blockBitTorrent = true,
            blockQuic = true,
            customRules = listOf(
                RoutingRule(
                    label = "Allow Telegram Direct",
                    enabled = true,
                    action = RoutingAction.DIRECT,
                    domains = listOf("geosite:telegram", "geosite:unsupported-tag"),
                ),
            ),
        )
        val xray = XrayConfigBuilder.buildClientVpnConfig(proxy, bypassIran = false, routingConfig = routingCfg)
        val rules = xray.getJSONObject("routing").getJSONArray("rules")
        // First rule is custom rule with only valid geosite:telegram kept
        val firstRule = rules.getJSONObject(0)
        assertEquals("direct", firstRule.getString("outboundTag"))
        assertEquals(1, firstRule.getJSONArray("domain").length())
        assertEquals("geosite:telegram", firstRule.getJSONArray("domain").getString(0))
        // Includes BitTorrent block, QUIC block, Ads block, LAN bypass, and catch-all proxy
        assertTrue(rules.length() >= 6)
    }

    @Test
    fun subscriptionHeadersParseQuotaAndBase64Title() {
        val titleB64 = Base64.getEncoder().encodeToString("آشا اشتراک VIP".toByteArray(Charsets.UTF_8))
        val parsed = SubscriptionHeaders.parse(
            mapOf(
                "Subscription-Userinfo" to listOf("upload=1073741824; download=4294967296; total=53687091200; expire=1900000000"),
                "Profile-Title" to listOf("base64:$titleB64"),
                "Profile-Update-Interval" to listOf("12"),
            )
        )
        assertEquals(1_073_741_824L, parsed.upload)
        assertEquals(4_294_967_296L, parsed.download)
        assertEquals(53_687_091_200L, parsed.total)
        assertEquals(1_900_000_000L, parsed.expireAt)
        assertEquals("آشا اشتراک VIP", parsed.title)
        assertEquals(12, parsed.updateIntervalHours)
        assertEquals("5.0 GB", SubscriptionHeaders.formatBytes((parsed.upload ?: 0L) + (parsed.download ?: 0L)))
    }

    @Test
    fun extractImportableConfigsFromBase64Subscription() {
        val rawLinks = listOf(
            "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?security=tls#S1",
            "trojan://pass@2.2.2.2:443?security=tls#S2",
        ).joinToString("\n")
        val encoded = Base64.getEncoder().encodeToString(rawLinks.toByteArray(Charsets.UTF_8))
        val extracted = ProxyParser.extractImportableConfigs(encoded)
        assertEquals(2, extracted.size)
        assertTrue(ProxyParser.looksLikeSubscriptionUrl("https://sub.example.com/api/v1/client/subscribe?token=abc"))
        assertFalse(ProxyParser.looksLikeSubscriptionUrl("http://user:pass@1.2.3.4:8080"))
    }

    @Test
    fun ruleValidationCatchesCommonMistakes() {
        assertNull(RuleValidation.checkDomainEntry("domain:example.com"))
        assertNull(RuleValidation.checkDomainEntry("geosite:category-ir"))
        assertEquals(RuleValidation.Problem.UnsupportedGeoTag, RuleValidation.checkDomainEntry("geosite:unknown-set"))
        assertEquals(RuleValidation.Problem.GeoIpInDomainField, RuleValidation.checkDomainEntry("geoip:ir"))
        assertNull(RuleValidation.checkIpEntry("192.168.1.0/24"))
        assertNull(RuleValidation.checkIpEntry("geoip:ir"))
        assertEquals(RuleValidation.Problem.NotAnAddress, RuleValidation.checkIpEntry("not-an-ip"))
        assertTrue(RuleValidation.isValidPort("443,8080-8090"))
        assertFalse(RuleValidation.isValidPort("99999"))
    }

    @Test
    fun appBackupRoundTripPreservesAllData() {
        val raw = "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?security=tls#Server1"
        val profile = VpnProfile(
            id = "p1",
            name = "Server1",
            raw = raw,
            proxy = ProxyParser.parse(raw),
            chainViaProfileId = "p2",
        )
        val sub = Subscription(
            id = "s1",
            name = "MySub",
            url = "https://sub.example.com/feed",
            serverCount = 3,
            upload = 100L,
            download = 200L,
            total = 1000L,
        )
        val routing = RoutingConfig(
            bypassLan = true,
            blockAds = true,
            customRules = listOf(
                RoutingRule(id = "r1", label = "Direct Bank", action = RoutingAction.DIRECT, domains = listOf("domain:bank.ir"))
            ),
        )
        val snap = AppBackupManager.BackupSnapshot(
            preferences = AppBackupManager.PreferencesSnapshot(language = "fa", theme = "light_clean", vpnBypassIr = true),
            profiles = listOf(profile),
            subscriptions = listOf(sub),
            activeProfileId = "p1",
            routingConfig = routing,
        )

        val exported = AppBackupManager.exportToJson(snap)
        val restored = AppBackupManager.parseFromJson(exported)
        assertNotNull(restored)
        assertEquals("fa", restored!!.preferences.language)
        assertEquals("light_clean", restored.preferences.theme)
        assertEquals(1, restored.profiles.size)
        assertEquals("p2", restored.profiles[0].chainViaProfileId)
        assertEquals(1, restored.subscriptions.size)
        assertEquals("MySub", restored.subscriptions[0].name)
        assertTrue(restored.routingConfig.blockAds)
        assertEquals(1, restored.routingConfig.customRules.size)
        assertEquals("Direct Bank", restored.routingConfig.customRules[0].label)
    }

    @Test
    fun realityConfigSanitizesUnsafeFingerprintAndPreservesLinkFingerprint() {
        val legacyAntiDpi = com.ahoura.asha_scanner_ip.core.model.AntiDpiConfig(
            enabled = true,
            fingerprint = "unsafe",
        )
        // 1. Link with explicit fp=firefox must keep firefox even when AntiDpi has legacy "unsafe"
        val linkWithFp = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality&sni=www.google.com&fp=firefox&pbk=PUBKEY&sid=abcd&flow=xtls-rprx-vision#R1"
        val xray1 = XrayConfigBuilder.buildClientVpnConfig(ProxyParser.parse(linkWithFp), antiDpi = legacyAntiDpi)
        val reality1 = xray1.getJSONArray("outbounds").getJSONObject(0)
            .getJSONObject("streamSettings").getJSONObject("realitySettings")
        assertEquals("firefox", reality1.getString("fingerprint"))

        // 2. Link with fp=unsafe or blank fp must fall back to valid "chrome" for REALITY
        val linkUnsafeFp = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality&sni=www.google.com&fp=unsafe&pbk=PUBKEY&flow=none#R2"
        val xray2 = XrayConfigBuilder.buildClientVpnConfig(ProxyParser.parse(linkUnsafeFp), antiDpi = legacyAntiDpi)
        val ob2 = xray2.getJSONArray("outbounds").getJSONObject(0)
        val reality2 = ob2.getJSONObject("streamSettings").getJSONObject("realitySettings")
        assertEquals("chrome", reality2.getString("fingerprint"))
        // flow=none must NOT be emitted into VLESS user object
        val user2 = ob2.getJSONObject("settings").getJSONArray("vnext").getJSONObject(0).getJSONArray("users").getJSONObject(0)
        assertFalse(user2.has("flow"))
    }

    @Test
    fun warpEndpointKeeps188WireGuardOnly() {
        val cc = com.ahoura.asha_scanner_ip.core.guard.CoreConfig
        // 188.114.96-99 are WARP WireGuard endpoints AND common CDN scan
        // results; they must never become MASQUE peers.
        assertTrue(cc.isWarpEndpoint("188.114.97.6:2408", "wireguard"))
        assertTrue(cc.isWarpEndpoint("188.114.96.1", "wg"))
        assertFalse(cc.isWarpEndpoint("188.114.97.6:443"))
        assertFalse(cc.isWarpEndpoint("188.114.96.1:443", "masque"))
        assertTrue(cc.isWarpEndpoint("162.159.192.1:2408"))
        assertTrue(cc.isWarpEndpoint("162.159.204.2:443"))
        assertFalse(cc.isWarpEndpoint("104.16.132.229:443"))
        // Not WARP ranges (162.159.200.1 is Cloudflare's NTP), but in the CDN scan list.
        assertFalse(cc.isWarpEndpoint("162.159.200.1:443", "wireguard"))
        assertFalse(cc.isWarpEndpoint("162.159.194.5:443"))
    }

    @Test
    fun defaultCleanH2PeersAreAllMasqueEligible() {
        val cc = com.ahoura.asha_scanner_ip.core.guard.CoreConfig
        assertTrue(cc.DEFAULT_CLEAN_H2_PEERS.all { cc.isWarpEndpoint(it, "masque") })
    }

    @Test
    fun xray26DirectAndWebsocketAndFragmentFields() {
        val wsLink = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=tls&type=ws&host=cdn.example.com&path=%2Fws&sni=cdn.example.com&ech=AEX+testECH#WS26"
        val antiDpi = com.ahoura.asha_scanner_ip.core.model.AntiDpiConfig(enabled = true)
        val xray = XrayConfigBuilder.buildClientVpnConfig(ProxyParser.parse(wsLink), antiDpi = antiDpi)

        // Xray 26 logLevel + access=none
        val log = xray.getJSONObject("log")
        assertEquals("warning", log.getString("logLevel"))
        assertEquals("none", log.getString("access"))

        // Proxy outbound wsSettings uses top-level host (Xray 26) and tlsSettings emits echConfigList
        val proxyOb = xray.getJSONArray("outbounds").getJSONObject(0)
        val ss = proxyOb.getJSONObject("streamSettings")
        assertEquals("cdn.example.com", ss.getJSONObject("wsSettings").getString("host"))
        assertFalse(ss.getJSONObject("wsSettings").has("headers"))
        assertEquals("AEX+testECH", ss.getJSONObject("tlsSettings").getString("echConfigList"))

        // Fragment outbound wires AntiDpiConfig recipe
        val outbounds = xray.getJSONArray("outbounds")
        val fragOb = (0 until outbounds.length()).map { outbounds.getJSONObject(it) }.first { it.getString("tag") == "fragment" }
        val fragSettings = fragOb.getJSONObject("settings").getJSONObject("fragment")
        assertEquals("tlshello", fragSettings.getString("packets"))
        assertEquals("104-114", fragSettings.getString("length"))
        assertEquals("11", fragSettings.getString("maxSplit"))

        // Direct outbound moved domainStrategy into streamSettings.sockopt (no deprecated settings.domainStrategy)
        val directOb = (0 until outbounds.length()).map { outbounds.getJSONObject(it) }.first { it.getString("tag") == "direct" }
        assertFalse(directOb.has("settings"))
        assertEquals("UseIP", directOb.getJSONObject("streamSettings").getJSONObject("sockopt").getString("domainStrategy"))
    }

    @Test
    fun realityPostQuantumAndXhttpExtraSupported() {
        val extra = java.net.URLEncoder.encode("""{"scMaxEachPostBytes":1000000}""", "UTF-8")
        val link = "vless://11111111-1111-1111-1111-111111111111@5.6.7.8:443?security=reality&type=xhttp&sni=www.cloudflare.com&fp=chrome&pbk=PUBKEY&sid=aa11&pqv=MLDSA65KEY&mode=packet-up&extra=$extra#PQ"
        val parsed = ProxyParser.parse(link)
        assertEquals("MLDSA65KEY", parsed.mldsa65Verify)
        val xray = XrayConfigBuilder.buildClientVpnConfig(parsed)
        val ss = xray.getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings")
        assertEquals("MLDSA65KEY", ss.getJSONObject("realitySettings").getString("mldsa65Verify"))
        assertEquals(1000000, ss.getJSONObject("xhttpSettings").getJSONObject("extra").getInt("scMaxEachPostBytes"))
    }

    @Test
    fun nestedWireguardLowersMtuInsideProxyChain() {
        val wg = ProxyParser.parse("wireguard://PRIVKEY@5.6.7.8:51820?publickey=PUBKEY&mtu=1420#WG")
        val relay = ProxyParser.parse("vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=tls&sni=relay.ir#Relay")

        val standalone = XrayConfigBuilder.buildClientVpnConfig(wg)
        assertEquals(1420, standalone.getJSONArray("outbounds").getJSONObject(0).getJSONObject("settings").getInt("mtu"))

        val chained = XrayConfigBuilder.buildClientVpnConfig(proxy = wg, relayProxy = relay)
        assertEquals(1280, chained.getJSONArray("outbounds").getJSONObject(0).getJSONObject("settings").getInt("mtu"))
    }

    @Test
    fun rawJsonStripsCommentsAndClampsListenersToLoopback() {
        val rawJsonc = """
            {
              // exported from Iranian panel
              "remarks": "Commented Raw",
              "log": {"logLevel": "warning"},
              "api": {"listen": "0.0.0.0:10085"},
              "env": {"XRAY_BROWSER_DIALER": "0.0.0.0:8080"},
              "inbounds": [{"listen": "0.0.0.0", "port": 1080, "protocol": "socks"}],
              "outbounds": [
                {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "edge.ir", "port": 443, "users": [{"id": "abc"}]}]}}
              ]
            }
        """.trimIndent()

        val parsed = ProxyParser.parse(rawJsonc)
        assertEquals(Protocol.RAW_JSON, parsed.protocol)
        val built = XrayConfigBuilder.buildClientVpnConfig(parsed, listenHost = "127.0.0.1")
        assertEquals("127.0.0.1:10085", built.getJSONObject("api").getString("listen"))
        assertEquals("127.0.0.1:8080", built.getJSONObject("env").getString("XRAY_BROWSER_DIALER"))
        assertEquals("none", built.getJSONObject("log").getString("access"))
    }

    @Test
    fun clashYamlImportsBlockAndFlowProxiesAndIgnoresLinkLists() {
        val yaml = """
            proxies:
              - name: Iran Relay VLESS
                type: vless
                server: 1.2.3.4
                port: 443
                uuid: 11111111-2222-3333-4444-555555555555
                tls: true
                servername: www.example.com
                client-fingerprint: chrome
                reality-opts:
                  public-key: PUBKEY123
                  short-id: ab12
              - {name: Fast HY2, type: hysteria2, server: hy.example.com, port: 8443, password: secret, sni: cdn.example.com, obfs: salamander, obfs-password: salam}
        """.trimIndent()

        assertTrue(com.ahoura.asha_scanner_ip.core.parser.ClashYamlParser.looksLike(yaml))
        val extracted = ProxyParser.extractImportableConfigs(yaml)
        assertEquals(2, extracted.size)

        val p1 = ProxyParser.parse(extracted[0])
        assertEquals(Protocol.VLESS, p1.protocol)
        assertEquals("reality", p1.security)
        assertEquals("PUBKEY123", p1.publicKey)
        assertEquals("ab12", p1.shortId)

        val p2 = ProxyParser.parse(extracted[1])
        assertEquals(Protocol.HYSTERIA2, p2.protocol)
        assertEquals("salam", p2.obfsPassword)

        // Guard (ZedSecure 8f7583b): plain share-link list containing `proxies:` text must NOT be misread as YAML
        val plainList = "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?security=tls#proxies:test"
        assertFalse(com.ahoura.asha_scanner_ip.core.parser.ClashYamlParser.looksLike(plainList))
    }

    @Test
    fun serverIdentityDeduplicatesBySettingsNotName() {
        val a = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=tls&type=tcp&sni=a.com#Server%20One"
        val b = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?sni=a.com&security=tls#Renamed%20Copy"
        assertEquals(
            com.ahoura.asha_scanner_ip.core.parser.ServerIdentity.ofRaw(a),
            com.ahoura.asha_scanner_ip.core.parser.ServerIdentity.ofRaw(b),
        )
        val extracted = ProxyParser.extractImportableConfigs("$a\n$b")
        assertEquals(1, extracted.size)
    }

    @Test
    fun configStoreSalvagesValidProfilesWhenOneIsCorrupt() {
        val brokenArray = """
            [
              {"id": "bad1", "name": "Broken", "raw": "not-a-valid-protocol://???"},
              {"bad_entry_without_raw": true},
              {"id": "ok1", "name": "Survivor", "raw": "trojan://pass123@2.2.2.2:443?security=tls#Survivor"}
            ]
        """.trimIndent()
        val loaded = com.ahoura.asha_scanner_ip.core.config.ConfigStore.deserializeProfiles(brokenArray)
        assertEquals(1, loaded.size)
        assertEquals("ok1", loaded[0].id)
        assertEquals(Protocol.TROJAN, loaded[0].proxy.protocol)
    }

    @Test(expected = java.io.IOException::class)
    fun subscriptionCappedReaderRejectsOversizedPayload() {
        val oversized = ByteArray(2048) { 'A'.code.toByte() }
        com.ahoura.asha_scanner_ip.core.vpn.SubscriptionFetcher.readCappedText(
            java.io.ByteArrayInputStream(oversized),
            maxBytes = 1024,
        )
    }

    @Test
    fun subscriptionDueCheckAndUserAgentPersist() {
        val now = 1_700_000_000_000L
        val freshSub = Subscription(
            id = "s1",
            name = "Panel",
            url = "https://sub.example.com/feed",
            lastUpdated = now - 3_600_000L, // 1 hour ago
            updateIntervalHours = 12,
            userAgent = "clash-verge/v2.2.0",
        )
        assertFalse(freshSub.isDueForRefresh(now))
        assertTrue(freshSub.copy(lastUpdated = now - 13 * 3_600_000L).isDueForRefresh(now))

        val json = com.ahoura.asha_scanner_ip.core.config.ConfigStore.serializeSubscriptions(listOf(freshSub))
        val restored = com.ahoura.asha_scanner_ip.core.config.ConfigStore.deserializeSubscriptions(json)
        assertEquals(1, restored.size)
        assertEquals("clash-verge/v2.2.0", restored[0].userAgent)
    }

    @Test
    fun torIranBridgesAndWebTunnelKeepIpv6DisabledForPlaceholders() {
        assertTrue(com.ahoura.asha_scanner_ip.core.guard.TorBridges.OBFS4.size >= 16)
        assertTrue(com.ahoura.asha_scanner_ip.core.guard.TorBridges.WEBTUNNEL.size >= 3)
        assertTrue(com.ahoura.asha_scanner_ip.core.guard.TorBridges.MEEK.any { it.contains("cdn.zk.mk") })
        // RFC 3849 placeholder IPv6 on webtunnel lines must NOT enable ClientUseIPv6 on IPv4-only SIMs
        assertFalse(
            com.ahoura.asha_scanner_ip.core.guard.TorManager.shouldUseIpv6(
                com.ahoura.asha_scanner_ip.core.guard.TorBridges.WEBTUNNEL
            )
        )
        // Real IPv6 obfs4 bridge SHOULD enable IPv6
        assertTrue(
            com.ahoura.asha_scanner_ip.core.guard.TorManager.shouldUseIpv6(
                listOf("obfs4 [2606:4700::1]:443 5EDAC3B810E12B01F6FD8050D2FD3E277B289A08 cert=abc iat-mode=0")
            )
        )
        // Manual bridge parser accepts more than 8 bridge lines now (up to 32)
        val twelveBridges = (1..12).joinToString("\n") { i ->
            "obfs4 185.177.207.$i:443 627D34BFF60081758EEFFB985E8F052326C0F816 cert=p9L6+25s8bnfkye1ZxFeAE4mAGY7DH4Gaj7dxngIIzP9BtqrHHwZXdjMK0RVIQ34C7aqZw iat-mode=0"
        }
        assertEquals(12, com.ahoura.asha_scanner_ip.core.guard.TorManualBridges.parse(twelveBridges).size)
    }

    @Test
    fun masqueMciDataPlaneAndIpv6BlackholeGuardsLocked() {
        val guard = java.io.File("src/main/java/com/ahoura/asha_scanner_ip/core/guard/MsnGuardVpnService.kt").readText()
        val asha = java.io.File("src/main/java/com/ahoura/asha_scanner_ip/core/vpn/AshaVpnService.kt").readText()
        val coreCfg = java.io.File("src/main/java/com/ahoura/asha_scanner_ip/core/guard/CoreConfig.kt").readText()

        // 1. End-to-end MASQUE data-plane validation enabled (prevents fake CONNECTED on MCI)
        assertTrue(guard.contains("""setenv("AETHER_MASQUE_DATA_CHECK", "1", true)"""))
        assertTrue(asha.contains("""setenv("AETHER_MASQUE_DATA_CHECK", "1", true)"""))

        // 2. IPv6 route & DNS must be gated by allowIpv6 = !ipv6Block (prevents silent IPv6 DNS blackhole)
        assertTrue(guard.contains(".applyTunnelAddresses(addresses, warpMtu, allowIpv6 = allowIpv6)"))
        assertTrue(guard.contains(".applyDns(effectiveConfig, addresses, warpMtu, allowIpv6 = allowIpv6)"))

        // 3. No hardcoded fallback 162.159.199.238:443 pin in chain outer leg
        assertFalse(guard.contains("162.159.199.238:443"))

        // 4. Unified carrier-aware MASQUE transport & H2 fragmentation helpers in CoreConfig
        assertTrue(coreCfg.contains("fun resolveMasqueTransport("))
        assertTrue(coreCfg.contains("fun resolveH2Fragmentation("))

        // 5. Safe mobile MTU defaults (prevent cellular GTP-U/PPPoE fragmentation blackhole)
        assertEquals(1280, com.ahoura.asha_scanner_ip.core.guard.MtuConfig.DEFAULT_WIREGUARD)
        assertEquals(1280, com.ahoura.asha_scanner_ip.core.guard.MtuConfig.DEFAULT_MASQUE)
    }
}
