package com.ahoura.asha_scanner_ip

import com.ahoura.asha_scanner_ip.core.model.Protocol
import com.ahoura.asha_scanner_ip.core.parser.ProxyParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ProxyParserTest {

    @Test
    fun testTrojanPasswordWithPlusAndAt() {
        // Password with '+' and encoded '@' or multiple '@' signs
        val uri = "trojan://pass%2Bword%40secret@server.com:443?security=tls#TrojanPlus"
        val proxy = ProxyParser.parse(uri)
        assertEquals(Protocol.TROJAN, proxy.protocol)
        assertEquals("pass+word@secret", proxy.password)
        assertEquals("server.com", proxy.address)
        assertEquals(443, proxy.port)

        // Raw plus in URL query or path
        val uriRawPlus = "trojan://user+token@1.2.3.4:443?security=tls#Node"
        val proxyPlus = ProxyParser.parse(uriRawPlus)
        assertEquals("user+token", proxyPlus.password)
        assertEquals("1.2.3.4", proxyPlus.address)
    }

    @Test
    fun testAllowInsecureVariants() {
        val link1 = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&allowInsecure=1#Insecure1"
        val p1 = ProxyParser.parse(link1)
        assertTrue("allowInsecure=1 should be true", p1.allowInsecure)

        val linkTrue = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&allowInsecure=true#InsecureTrue"
        val pTrue = ProxyParser.parse(linkTrue)
        assertTrue("allowInsecure=true should be true", pTrue.allowInsecure)

        val linkInsecure = "trojan://pass@example.com:443?security=tls&insecure=1#Insecure2"
        val pInsecure = ProxyParser.parse(linkInsecure)
        assertTrue("insecure=1 should be true", pInsecure.allowInsecure)
    }

    @Test
    fun testVlessRealityFields() {
        val link = "vless://11111111-2222-3333-4444-555555555555@reality.net:443" +
            "?security=reality&encryption=none&pbk=publicKey123&sid=shortId456&spx=%2Ftest%2Fpath&fp=chrome#RealityNode"
        val p = ProxyParser.parse(link)
        assertEquals("reality", p.security)
        assertEquals("publicKey123", p.publicKey)
        assertEquals("shortId456", p.shortId)
        assertEquals("/test/path", p.spiderX)
    }

    @Test
    fun testTrojanRealityFields() {
        val link = "trojan://pass@reality.net:443" +
            "?security=reality&flow=xtls-rprx-vision&pbk=pubKeyTrojan&sid=sidTrojan&spx=%2Flogin#TrojanReality"
        val p = ProxyParser.parse(link)
        assertEquals("reality", p.security)
        assertEquals("pubKeyTrojan", p.publicKey)
        assertEquals("sidTrojan", p.shortId)
        assertEquals("/login", p.spiderX)
        assertEquals("xtls-rprx-vision", p.flow)
    }

    @Test
    fun testIpv6HostAndPort() {
        val link = "vless://11111111-2222-3333-4444-555555555555@[2606:4700::6810:85e5]:8443?security=tls#IPv6Node"
        val p = ProxyParser.parse(link)
        assertEquals("2606:4700::6810:85e5", p.address)
        assertEquals(8443, p.port)
    }

    @Test
    fun testConvertToSpoofLink() {
        val original = "vless://11111111-2222-3333-4444-555555555555@my-domain.com:443" +
            "?security=tls&type=ws&path=%2Fvless#MyServer"
        val spoofed = ProxyParser.convertToSpoofLink(
            rawInput = original,
            spoofSni = "speed.cloudflare.com",
            overrideAddress = "104.21.12.34",
        )

        val parsed = ProxyParser.parse(spoofed)
        assertEquals("104.21.12.34", parsed.address)
        assertEquals(443, parsed.port)
        assertEquals("speed.cloudflare.com", parsed.sni)
        assertEquals("my-domain.com", parsed.hostHeader)
        assertEquals("/vless", parsed.path)
        assertTrue(parsed.remark.contains("[SPOOF]"))
    }

    @Test
    fun testConvertToSpoofLinkPreservesOriginalSniWhenHostOmitted() {
        val original = "vless://11111111-2222-3333-4444-555555555555@104.21.1.2:443" +
            "?security=tls&type=ws&sni=origin.workers.dev&path=%2Fws#Worker"
        val spoofed = ProxyParser.convertToSpoofLink(
            rawInput = original,
            spoofSni = "speed.cloudflare.com",
            overrideAddress = "104.21.9.9",
        )
        val parsed = ProxyParser.parse(spoofed)
        assertEquals("104.21.9.9", parsed.address)
        assertEquals("speed.cloudflare.com", parsed.sni)
        assertEquals("origin.workers.dev", parsed.hostHeader)
    }
}
