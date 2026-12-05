package com.ahoura.asha_scanner_ip.core.guard

import android.os.ParcelFileDescriptor
import ca.psiphon.Tun2SocksJniLoader
import java.io.IOException
import java.net.Inet4Address
import java.net.NetworkInterface
import java.net.SocketException

/**
 * Whole-device TUN → SOCKS5 routing via badvpn tun2socks (lwIP TCP/IP stack).
 *
 * Replaces the previous hand-written TCP stack in the Rust core
 * (core/aether/src/socks_upstream.rs). That implementation had to synthesise
 * SYN-ACKs, track sequence numbers and suppress retransmits by hand, and it
 * only ever forwarded UDP port 53 — which is why Chrome (QUIC on UDP/443)
 * never worked. lwIP is a complete TCP/IP stack, and udpgw carries all UDP.
 *
 * UDP path: tun2socks opens a SOCKS5 connection to udpgwServerAddress and
 * speaks the udpgw protocol over it. No local udpgw daemon is needed — the
 * Psiphon server intercepts connections to that address
 * (UDPInterceptUdpgwServerAddress in tunnelServer.go) and handles UDP
 * forwarding server-side. udpgwTransparentDNS makes DNS follow the same path.
 */
object Tun2SocksManager {

    private const val UDPGW_SERVER_PORT = 7300
    const val VPN_INTERFACE_MTU = 1500

    /**
     * SHARD's TUN MTU — identical to [VPN_INTERFACE_MTU].
     *
     * PattNG parity: this transport is PattNG's VLESS/Reality core
     * (msn calls it SHARD). PattNG uses one MTU for every method:
     * AppConfig.VPN_MTU = 1500, SettingsManager.getVpnMtu() defaults to it,
     * CoreVpnService.builder.setMtu(getVpnMtu()) and TProxyService
     * tunnel.mtu = getVpnMtu(). The previous 512 was a WebSocket *payload*
     * ceiling, not a TUN MTU — the real UDP ceiling (500) stays enforced
     * per-datagram inside ShardSocksFront.
     */
    const val SHARD_TUNNEL_MTU = 1500
    const val VPN_INTERFACE_IPV4_NETMASK = "255.255.255.0"

    /**
     * How long to wait for a previous native run() to unwind.
     *
     * The native side notices g_terminate on its TCP timer tick (250ms in lwIP's
     * default config) and then tears down the reactor, so exit is normally well
     * under a second. 5s is generous headroom without hanging the UI thread's
     * caller for an unbounded time.
     */
    private const val NATIVE_EXIT_GRACE_MS = 5_000L

    /**
     * Address plan for the TUN device.
     *
     * Note the asymmetry, which matters: [ipAddress] is what the VPN interface
     * itself gets, while [router] is the address lwIP answers on inside
     * tun2socks and is also used as the DNS resolver. Passing the interface
     * address to runTun2Socks() instead of the router address makes lwIP
     * silently drop every packet.
     */
    data class PrivateAddress(
        val ipAddress: String,
        val subnet: String,
        val prefixLength: Int,
        val router: String,
    )

    @Volatile
    private var tun2SocksThread: Thread? = null

    /**
     * The most recent native thread, kept after [stop] clears [tun2SocksThread].
     *
     * [isRunning] must go false as soon as a stop is requested (the UI and the
     * service both key off it), but the native run() call keeps touching its
     * globals until it actually returns. This handle is what [start] joins on to
     * guarantee the two never overlap.
     */
    @Volatile
    private var lastThread: Thread? = null

    /**
     * Monotonic session generation bumped on every [start] and [stop].
     *
     * Guards against the startup/stop race where [stop] calls
     * `terminateTun2Socks()` (`g_terminate: 0 -> 1`) before the newly spawned
     * thread enters native `runTun2Socks()` (which immediately resets
     * `g_terminate: 1 -> 0` before entering `BReactor_Exec`). If the generation
     * changed before entering native code, the thread closes its dup'd fd and
     * exits without ever starting the event loop.
     */
    private val sessionGen = java.util.concurrent.atomic.AtomicLong(0L)

    /** Testable wait loop that repeatedly signals termination while [previous] unwinds. */
    internal fun awaitPreviousExit(
        previous: Thread?,
        graceMs: Long = NATIVE_EXIT_GRACE_MS,
        stepMs: Long = 300L,
        signalTerminate: () -> Unit = {
            if (Tun2SocksJniLoader.isLoaded) {
                runCatching { Tun2SocksJniLoader.terminateTun2Socks() }
            }
        },
    ): Boolean {
        if (previous == null || !previous.isAlive) return true
        val deadline = System.currentTimeMillis() + graceMs
        while (previous.isAlive && System.currentTimeMillis() < deadline) {
            signalTerminate()
            val remaining = (deadline - System.currentTimeMillis()).coerceAtLeast(1L)
            try {
                previous.join(minOf(stepMs, remaining))
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return !previous.isAlive
            }
        }
        if (previous.isAlive) {
            signalTerminate()
            runCatching { previous.interrupt() }
            try {
                previous.join(250L)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
        return !previous.isAlive
    }

    @Volatile
    var lastError: String = ""
        private set

    @Volatile
    var privateAddress: PrivateAddress = defaultPrivateAddress()
        private set

    private fun defaultPrivateAddress() =
        PrivateAddress("10.0.0.1", "10.0.0.0", 8, "10.0.0.2")

    /**
     * Pick a private range that is not already in use on this device, so the
     * TUN subnet cannot collide with the Wi-Fi/mobile network and blackhole
     * real traffic.
     */
    fun selectPrivateAddress(): PrivateAddress {
        val candidates = linkedMapOf(
            "10" to PrivateAddress("10.0.0.1", "10.0.0.0", 8, "10.0.0.2"),
            "172" to PrivateAddress("172.16.0.1", "172.16.0.0", 12, "172.16.0.2"),
            "192" to PrivateAddress("192.168.0.1", "192.168.0.0", 16, "192.168.0.2"),
            "169" to PrivateAddress("169.254.1.1", "169.254.1.0", 24, "169.254.1.2"),
        )

        val interfaces = try {
            NetworkInterface.getNetworkInterfaces()
        } catch (e: SocketException) {
            null
        }

        if (interfaces != null) {
            for (netInterface in interfaces) {
                for (inetAddress in netInterface.inetAddresses) {
                    if (inetAddress !is Inet4Address) continue
                    val ip = inetAddress.hostAddress ?: continue
                    when {
                        ip.startsWith("10.") -> candidates.remove("10")
                        ip.length >= 6 &&
                            ip.substring(0, 6) >= "172.16" &&
                            ip.substring(0, 6) <= "172.31" -> candidates.remove("172")
                        ip.startsWith("192.168") -> candidates.remove("192")
                    }
                }
            }
        }

        val selected = candidates.values.firstOrNull() ?: defaultPrivateAddress()
        privateAddress = selected
        ConnectionLog.record("tun2socks address plan: if=${selected.ipAddress}/${selected.prefixLength} router=${selected.router}")
        return selected
    }

    val isRunning: Boolean
        get() = tun2SocksThread != null

    /**
     * Start routing the whole device through [socksProxyPort].
     *
     * When [dnsOnlyUdpgw] is true, udpgw accepts only DNS (destination port 53)
     * and every other UDP packet is dropped inside tun2socks before it can claim
     * one of the 256 never-expiring connection slots. Tor sets this: its SOCKS
     * front cannot carry non-DNS UDP anyway, so letting those packets through
     * only saturated the slot table and killed name resolution mid-session.
     *
     * [tunFd] is duplicated internally: runTun2Socks() takes ownership of the
     * fd it is given and closes it on exit, so the caller keeps its original
     * descriptor alive for the whole VPN session and can restart tun2socks
     * across Psiphon rotations without re-establishing the TUN interface.
     */
    @Synchronized
    fun start(
        tunFd: ParcelFileDescriptor,
        socksProxyPort: Int,
        dnsOnlyUdpgw: Boolean = false,
        mtu: Int = VPN_INTERFACE_MTU,
    ): Boolean {
        lastError = ""
        if (tun2SocksThread != null) {
            ConnectionLog.record("tun2socks already running")
            return true
        }
        val previous = lastThread
        if (previous != null && previous.isAlive) {
            if (!awaitPreviousExit(previous)) {
                lastError = "Previous tun2socks instance is still shutting down (please retry in 2 seconds)"
                ConnectionLog.record(
                    "tun2socks: previous native instance still shutting down after ${NATIVE_EXIT_GRACE_MS}ms; refusing to start a second one"
                )
                return false
            }
        }
        lastThread = null
        if (socksProxyPort <= 0) {
            lastError = "Invalid SOCKS5 port ($socksProxyPort)"
            ConnectionLog.record("tun2socks: invalid SOCKS port $socksProxyPort")
            return false
        }

        val socksServerAddress = "127.0.0.1:$socksProxyPort"
        val udpgwServerAddress = "127.0.0.1:$UDPGW_SERVER_PORT"
        val address = privateAddress

        try {
            Tun2SocksJniLoader.initializeLogger(
                "com.ahoura.asha_scanner_ip.core.guard.Tun2SocksManager",
                "logTun2Socks",
            )
        } catch (e: Throwable) {
            ConnectionLog.record("tun2socks: logger init failed: ${e.message}")
        }

        if (!Tun2SocksJniLoader.isLoaded) {
            lastError = "libtun2socks.so is not available on this device"
            ConnectionLog.record("tun2socks: libtun2socks.so is not loaded on this device")
            return false
        }

        val duplicated = try {
            tunFd.dup()
        } catch (e: IOException) {
            lastError = "Failed to duplicate TUN file descriptor: ${e.message}"
            ConnectionLog.record("tun2socks: could not dup tun fd: ${e.message}")
            return false
        }

        val myGen = sessionGen.incrementAndGet()
        val thread = Thread({
            var detached = false
            try {
                if (sessionGen.get() != myGen) {
                    ConnectionLog.record("tun2socks start cancelled before entering native loop")
                    return@Thread
                }
                val rawFd = duplicated.detachFd()
                detached = true
                Tun2SocksJniLoader.runTun2Socks(
                    rawFd,
                    mtu,
                    address.router,
                    VPN_INTERFACE_IPV4_NETMASK,
                    null, // IPv4-only routing
                    socksServerAddress,
                    udpgwServerAddress,
                    1, // transparent DNS through udpgw
                    if (dnsOnlyUdpgw) 1 else 0,
                )
            } catch (e: Throwable) {
                lastError = e.message.orEmpty()
                ConnectionLog.record("tun2socks crashed: ${e.message}")
            } finally {
                if (!detached) {
                    runCatching { duplicated.close() }
                }
                ConnectionLog.record("tun2socks exited")
                if (sessionGen.get() == myGen) {
                    tun2SocksThread = null
                }
            }
        }, "tun2socks")
        tun2SocksThread = thread
        lastThread = thread
        thread.start()
        ConnectionLog.record("tun2socks started → SOCKS $socksServerAddress, udpgw $udpgwServerAddress")
        return true
    }

    /**
     * Signal the native side to shut down and return immediately.
     *
     * Deliberately does NOT join the native thread. stop() is reached from
     * onStartCommand() on the main thread when the user taps disconnect, and a
     * multi-second join there is an ANR. The overlap protection lives in
     * [start] instead, which joins [lastThread] before touching the natives —
     * the only place where waiting is actually required and where it is always
     * off the main thread.
     *
     * [isRunning] goes false synchronously here, so the UI and the service see
     * "not routing" the instant the user asks for it.
     */
    @Synchronized
    fun stop() {
        val hadThread = tun2SocksThread != null
        val previousAlive = lastThread?.isAlive == true
        sessionGen.incrementAndGet()
        tun2SocksThread = null
        if (!hadThread && !previousAlive) return
        if (Tun2SocksJniLoader.isLoaded) {
            try {
                Tun2SocksJniLoader.terminateTun2Socks()
            } catch (e: Throwable) {
                ConnectionLog.record("tun2socks stop error: ${e.message}")
            }
        }
        ConnectionLog.record("tun2socks stopping (native thread unwinding)")
    }

    /**
     * Called from native code. Signature and name are referenced by
     * initializeLogger() above — keep them in sync.
     */
    @JvmStatic
    fun logTun2Socks(level: String?, channel: String?, msg: String?) {
        // ERROR and WARNING are worth surfacing; the rest is very chatty
        // per-connection noise that would flood the in-app log.
        when (level) {
            "ERROR", "WARNING" -> ConnectionLog.record("tun2socks $level($channel): $msg")
        }
    }
}
