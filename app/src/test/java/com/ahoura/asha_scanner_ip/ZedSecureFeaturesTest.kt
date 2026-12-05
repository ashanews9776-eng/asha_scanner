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
}
