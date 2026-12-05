package com.ahoura.asha_scanner_ip

import com.ahoura.asha_scanner_ip.core.dns.DnsDatabase
import com.ahoura.asha_scanner_ip.core.dns.DnsProbe
import com.ahoura.asha_scanner_ip.core.model.AntiDpiConfig
import com.ahoura.asha_scanner_ip.core.output.ConfigLinkBuilder
import com.ahoura.asha_scanner_ip.core.parser.ProxyParser
import com.ahoura.asha_scanner_ip.core.storm.StormAutoTune
import com.ahoura.asha_scanner_ip.core.storm.StormResolverScan
import com.ahoura.asha_scanner_ip.core.validator.XrayConfigBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicBoolean

/** Regression tests for the defects fixed after the full-project review. */
class ReviewFixesRegressionTest {

    private val antiDpiDefault = AntiDpiConfig() // enabled, alpn "http/1.1"

    private fun proxyTls(link: String) = XrayConfigBuilder
        .buildClientVpnConfig(proxy = ProxyParser.parse(link), antiDpi = antiDpiDefault)
        .getJSONArray("outbounds").getJSONObject(0)
        .getJSONObject("streamSettings").getJSONObject("tlsSettings")

    @Test
    fun antiDpiDoesNotForceHttp11OntoGrpc() {
        val tls = proxyTls(
            "vless://11111111-2222-3333-4444-555555555555@a.example.com:443" +
                "?security=tls&type=grpc&serviceName=svc#g"
        )
        assertFalse("gRPC needs HTTP/2; http/1.1 ALPN must not be injected", tls.has("alpn"))
    }

    @Test
    fun configAlpnWinsOverAntiDpi() {
        val tls = proxyTls(
            "vless://11111111-2222-3333-4444-555555555555@a.example.com:443" +
                "?security=tls&type=ws&alpn=h2#w"
        )
        assertEquals("h2", tls.getJSONArray("alpn").getString(0))
        assertEquals(1, tls.getJSONArray("alpn").length())
    }

    @Test
    fun antiDpiAlpnListIsSplit() {
        val json = XrayConfigBuilder.buildClientVpnConfig(
            proxy = ProxyParser.parse(
                "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=tls&type=ws#w"
            ),
            antiDpi = AntiDpiConfig(alpn = "h2,http/1.1"),
        )
        val alpn = json.getJSONArray("outbounds").getJSONObject(0)
            .getJSONObject("streamSettings").getJSONObject("tlsSettings").getJSONArray("alpn")
        assertEquals(2, alpn.length())
        assertEquals("h2", alpn.getString(0))
        assertEquals("http/1.1", alpn.getString(1))
    }

    @Test
    fun proxyModeListenHostReachesBothInbounds() {
        val json = XrayConfigBuilder.buildClientVpnConfig(
            proxy = ProxyParser.parse(
                "trojan://pw@a.example.com:443?security=tls#t"
            ),
            socksPort = 12000,
            httpPort = 12001,
            listenHost = "0.0.0.0",
        )
        val inbounds = json.getJSONArray("inbounds")
        for (i in 0 until inbounds.length()) {
            assertEquals("0.0.0.0", inbounds.getJSONObject(i).getString("listen"))
        }
    }

    @Test
    fun port2095StaysPlaintext() {
        val proxy = ProxyParser.parse(
            "vless://11111111-2222-3333-4444-555555555555@a.example.com:80?type=ws&host=a.example.com#p"
        )
        val link = ConfigLinkBuilder.withAddress(proxy, "104.16.1.1", 2095)
        assertFalse("2095 is a Cloudflare HTTP port", link.contains("security=tls"))
        val tlsLink = ConfigLinkBuilder.withAddress(proxy, "104.16.1.1", 2096)
        assertTrue(tlsLink.contains("security=tls"))
    }

    @Test
    fun benchmarkHostNameIsNotResolvedLocally() {
        // Must pass without touching DNS (a poisoned resolver answered
        // 10.10.34.34 and failed every benchmark).
        StormAutoTune.validatePublicHost("speed.cloudflare.com")
        for (bad in listOf("localhost", "router.local", "10.10.34.34")) {
            try {
                StormAutoTune.validatePublicHost(bad)
                fail("$bad accepted")
            } catch (_: IllegalArgumentException) {
            }
        }
    }

    @Test
    fun scanHandleIsAliveBeforeAnyProcessIsSpawned() {
        val release = CountDownLatch(1)
        val worker = Thread { release.await() }.apply { start() }
        val handle = StormResolverScan.ScanHandle(AtomicBoolean(false), { emptyList() }, listOf(worker))
        try {
            assertTrue("a starting worker with no process yet is still a running scan", handle.isAlive())
        } finally {
            release.countDown()
            worker.join(2_000)
        }
        assertFalse(handle.isAlive())
    }

    @Test
    fun everyBundledResolverHasAValidAddress() {
        DnsDatabase.defaultProviders.forEach {
            assertTrue("${it.name} has invalid ip '${it.ip}'", DnsProbe.isValidIp(it.ip))
        }
    }
}
