package com.ahoura.asha_scanner_ip

import com.ahoura.asha_scanner_ip.core.guard.GuardVpnService
import com.ahoura.asha_scanner_ip.core.guard.TorManager
import com.ahoura.asha_scanner_ip.core.guard.Tun2SocksManager
import com.ahoura.asha_scanner_ip.core.vpn.VpnManager
import com.ahoura.asha_scanner_ip.core.vpn.VpnStats
import com.ahoura.asha_scanner_ip.core.vpn.VpnStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class TorAndCustomProxyRegressionTest {

    @Test
    fun `resolveCertDirValue includes Android 14 APEX conscrypt store when present`() {
        val value = TorManager.resolveCertDirValue(
            exists = { it == "/apex/com.android.conscrypt/cacerts" || it == "/system/etc/security/cacerts" }
        )
        assertEquals("/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts", value)
    }

    @Test
    fun `resolveCertDirValue returns null when no candidate directories exist`() {
        assertNull(TorManager.resolveCertDirValue(exists = { false }))
    }

    @Test
    fun `shouldUseIpv6 stays false for IPv4 bridges and turns on for IPv6 literal bridges`() {
        assertFalse(TorManager.shouldUseIpv6(emptyList()))
        assertFalse(TorManager.shouldUseIpv6(listOf("obfs4 51.222.13.177:80 FINGERPRINT cert=abc iat-mode=0")))
        assertTrue(TorManager.shouldUseIpv6(listOf("obfs4 [2001:db8::1]:443 FINGERPRINT cert=abc iat-mode=0")))
    }

    @Test
    fun `awaitPreviousExit repeatedly signals terminate until previous thread unwinds`() {
        val terminateCalls = AtomicInteger(0)
        val released = AtomicBoolean(false)
        val worker = Thread {
            while (!released.get()) {
                Thread.sleep(20)
            }
        }
        worker.start()

        val exited = Tun2SocksManager.awaitPreviousExit(
            previous = worker,
            graceMs = 2_000L,
            stepMs = 40L,
            signalTerminate = {
                if (terminateCalls.incrementAndGet() >= 2) {
                    released.set(true)
                }
            },
        )

        assertTrue("Expected previous tun2socks thread to unwind once re-signalled", exited)
        assertTrue("Expected terminateTun2Socks to be called at least twice", terminateCalls.get() >= 2)
    }

    @Test
    fun `reduceStatusBroadcast clears stale exit IP and progress on failure disconnect and reconnect`() {
        val active = VpnStats(
            status = VpnStatus.CONNECTING,
            exitIp = "104.28.214.168",
            country = "US",
            pingMs = 120L,
            progress = 95,
            uploadBps = 5000L,
            downloadBps = 15000L,
            connectedDurationSeconds = 42L,
        )

        val failed = VpnManager.reduceStatusBroadcast(
            current = active,
            statusStr = GuardVpnService.STATUS_FAILED,
            detail = "Tor could not connect",
            progress = -1,
            exitIp = null,
            country = null,
            pingStr = null,
            speedTx = -1L,
            speedRx = -1L,
        )
        assertEquals(VpnStatus.ERROR, failed.status)
        assertNull(failed.exitIp)
        assertNull(failed.country)
        assertNull(failed.pingMs)
        assertEquals(-1, failed.progress)
        assertEquals(0L, failed.connectedDurationSeconds)

        val reconnecting = VpnManager.reduceStatusBroadcast(
            current = active,
            statusStr = GuardVpnService.STATUS_CONNECTING,
            detail = "Reconnecting after drop…",
            progress = -1,
            exitIp = null,
            country = null,
            pingStr = null,
            speedTx = -1L,
            speedRx = -1L,
        )
        assertEquals(VpnStatus.CONNECTING, reconnecting.status)
        assertEquals(-1, reconnecting.progress)

        val disconnected = VpnManager.reduceStatusBroadcast(
            current = active.copy(status = VpnStatus.CONNECTED),
            statusStr = GuardVpnService.STATUS_DISCONNECTED,
            detail = null,
            progress = -1,
            exitIp = null,
            country = null,
            pingStr = null,
            speedTx = -1L,
            speedRx = -1L,
        )
        assertEquals(VpnStatus.DISCONNECTED, disconnected.status)
        assertNull(disconnected.exitIp)
        assertNull(disconnected.country)
        assertNull(disconnected.pingMs)
        assertEquals(-1, disconnected.progress)
    }
}
