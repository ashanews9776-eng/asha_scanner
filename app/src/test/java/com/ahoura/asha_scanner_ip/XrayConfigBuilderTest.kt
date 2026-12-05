package com.ahoura.asha_scanner_ip

import com.ahoura.asha_scanner_ip.core.model.AntiDpiConfig
import com.ahoura.asha_scanner_ip.core.model.ProxyConfig
import com.ahoura.asha_scanner_ip.core.parser.ProxyParser
import com.ahoura.asha_scanner_ip.core.validator.XrayConfigBuilder
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class XrayConfigBuilderTest {

    @Test
    fun testVlessTcpVisionKeepsFlow() {
        val link = "vless://11111111-2222-3333-4444-555555555555@server.com:443" +
            "?security=tls&type=tcp&flow=xtls-rprx-vision&sni=server.com#Vision"
        val proxy = ProxyParser.parse(link)
        val json = XrayConfigBuilder.buildClientVpnConfig(proxy)

        val outbounds = json.getJSONArray("outbounds")
        val proxyOutbound = outbounds.getJSONObject(0)
        val vnext = proxyOutbound.getJSONObject("settings").getJSONArray("vnext").getJSONObject(0)
        val user = vnext.getJSONArray("users").getJSONObject(0)
        assertEquals("xtls-rprx-vision", user.optString("flow"))
    }

    @Test
    fun testVlessWsTlsStripsFlow() {
        val link = "vless://11111111-2222-3333-4444-555555555555@server.com:443" +
            "?security=tls&type=ws&flow=xtls-rprx-vision&path=%2Fws#WsFlow"
        val proxy = ProxyParser.parse(link)
        val json = XrayConfigBuilder.buildClientVpnConfig(proxy)

        val outbounds = json.getJSONArray("outbounds")
        val proxyOutbound = outbounds.getJSONObject(0)
        val vnext = proxyOutbound.getJSONObject("settings").getJSONArray("vnext").getJSONObject(0)
        val user = vnext.getJSONArray("users").getJSONObject(0)
        // flow should NOT be xtls-rprx-vision on ws transport
        assertFalse("flow must not be present on WebSocket transport", user.has("flow"))
    }

    @Test
    fun testHttpUpgradeTransportSettings() {
        val link = "vless://11111111-2222-3333-4444-555555555555@server.com:443" +
            "?security=tls&type=httpupgrade&path=%2Fupgrade&host=server.com#HttpUpgrade"
        val proxy = ProxyParser.parse(link)
        val json = XrayConfigBuilder.buildClientVpnConfig(proxy)

        val outbounds = json.getJSONArray("outbounds")
        val proxyOutbound = outbounds.getJSONObject(0)
        val stream = proxyOutbound.getJSONObject("streamSettings")
        assertEquals("httpupgrade", stream.getString("network"))
        val httpupgradeSettings = stream.getJSONObject("httpupgradeSettings")
        assertEquals("/upgrade", httpupgradeSettings.getString("path"))
        assertEquals("server.com", httpupgradeSettings.getString("host"))
    }

    @Test
    fun testAntiDpiFragmentDialerProxy() {
        val link = "vless://11111111-2222-3333-4444-555555555555@server.com:443?security=tls&type=tcp#Node"
        val proxy = ProxyParser.parse(link)
        val antiDpi = AntiDpiConfig(
            enabled = true,
            finalmask = AntiDpiConfig.DEFAULT_FINALMASK,
            fingerprint = "chrome",
            alpn = "h2,http/1.1",
        )
        val json = XrayConfigBuilder.buildClientVpnConfig(proxy = proxy, antiDpi = antiDpi)

        val outbounds = json.getJSONArray("outbounds")
        var fragmentFound = false
        for (i in 0 until outbounds.length()) {
            val ob = outbounds.getJSONObject(i)
            if (ob.optString("tag") == "fragment" && ob.optString("protocol") == "freedom") {
                fragmentFound = true
                val settings = ob.getJSONObject("settings")
                assertTrue("fragment settings must be present", settings.has("fragment"))
            }
        }
        assertTrue("freedom fragment outbound must be generated when antiDpi is enabled", fragmentFound)

        val proxyOutbound = outbounds.getJSONObject(0)
        val sockopt = proxyOutbound.getJSONObject("streamSettings").getJSONObject("sockopt")
        assertEquals("fragment", sockopt.getString("dialerProxy"))
    }

    @Test
    fun testRealitySettingsIncludesSpiderXAndOmitsCipherSuites() {
        val link = "vless://11111111-2222-3333-4444-555555555555@server.com:443" +
            "?security=reality&encryption=none&pbk=pubKey&sid=shortId&spx=%2Ftest#RealityTest"
        val proxy = ProxyParser.parse(link)
        val json = XrayConfigBuilder.buildClientVpnConfig(proxy)

        val outbounds = json.getJSONArray("outbounds")
        val proxyOutbound = outbounds.getJSONObject(0)
        val stream = proxyOutbound.getJSONObject("streamSettings")
        assertEquals("reality", stream.getString("security"))
        val realitySettings = stream.getJSONObject("realitySettings")
        assertEquals("/test", realitySettings.getString("spiderX"))
        assertEquals("pubKey", realitySettings.getString("publicKey"))
        assertEquals("shortId", realitySettings.getString("shortId"))
        assertFalse("realitySettings must omit cipherSuites", realitySettings.has("cipherSuites"))
    }

    @Test
    fun testSniSpoofOverridesTlsServerNamePreservesWsHostHeader() {
        val link = "vless://11111111-2222-3333-4444-555555555555@blocked-server.com:443" +
            "?security=tls&type=ws&path=%2Fws&host=blocked-server.com&sni=blocked-server.com#Blocked"
        val proxy = ProxyParser.parse(link)
        val json = XrayConfigBuilder.buildClientVpnConfig(
            proxy = proxy,
            sniSpoofDomain = "speed.cloudflare.com",
            sniSpoofOverrideIp = "104.21.35.40",
        )

        val outbounds = json.getJSONArray("outbounds")
        val proxyOutbound = outbounds.getJSONObject(0)

        // Destination IP overridden to clean IP
        val vnext = proxyOutbound.getJSONObject("settings").getJSONArray("vnext").getJSONObject(0)
        assertEquals("104.21.35.40", vnext.getString("address"))

        val stream = proxyOutbound.getJSONObject("streamSettings")
        val tlsSettings = stream.getJSONObject("tlsSettings")
        // SNI disguised as speed.cloudflare.com
        assertEquals("speed.cloudflare.com", tlsSettings.getString("serverName"))

        // WS Host header preserves original blocked-server.com for CDN reverse proxy routing
        val wsSettings = stream.getJSONObject("wsSettings")
        assertEquals("blocked-server.com", wsSettings.getJSONObject("headers").getString("Host"))
    }

    @Test
    fun testCleanIpInAddressWithSniPreservesOriginalSniAsWsHost() {
        // Common Cloudflare config format: clean IP in address, domain in sni, no explicit host=
        val link = "vless://11111111-2222-3333-4444-555555555555@104.21.1.2:443" +
            "?security=tls&type=ws&path=%2Fws&sni=myworker.workers.dev#CFWorker"
        val proxy = ProxyParser.parse(link)

        // Without SNI spoofing
        val normalJson = XrayConfigBuilder.buildClientVpnConfig(proxy = proxy)
        val normalStream = normalJson.getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings")
        assertEquals("myworker.workers.dev", normalStream.getJSONObject("wsSettings").getJSONObject("headers").getString("Host"))

        // With SNI spoofing: TLS serverName becomes speed.cloudflare.com, WS Host stays myworker.workers.dev
        val spoofJson = XrayConfigBuilder.buildClientVpnConfig(
            proxy = proxy,
            sniSpoofDomain = "speed.cloudflare.com",
        )
        val spoofStream = spoofJson.getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings")
        assertEquals("speed.cloudflare.com", spoofStream.getJSONObject("tlsSettings").getString("serverName"))
        assertEquals("myworker.workers.dev", spoofStream.getJSONObject("wsSettings").getJSONObject("headers").getString("Host"))
    }
}
