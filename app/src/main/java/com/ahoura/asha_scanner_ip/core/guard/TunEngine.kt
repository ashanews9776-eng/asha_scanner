package com.ahoura.asha_scanner_ip.core.guard

import android.content.Context
import android.os.ParcelFileDescriptor
import java.io.File

/**
 * TUN-to-SOCKS5 engine abstraction ported from MSN-GUARD v3.5.
 *
 * Three engines:
 *  - [HevEngine] (`libhev-socks5-tunnel.so`, default): handles DNS locally
 *    in-process via `mapdns` (`198.18.0.2`), forwards hostnames over SOCKS5 so
 *    Telegram/browsers never stall on carrier DNS, removes BadVPN's 256-slot
 *    udpgw ceiling, and reports exact TX/RX byte counts via `TProxyGetStats()`.
 *  - [ZeptunEngine] (`libzeptun.so` + `libzeptun-jni.so`): next-gen low-latency
 *    userspace engine with built-in fake-IP DNS (`198.18.0.2`) and Psiphon
 *    strict SOCKS mode (`udp_mode="tcp"`, `pipeline=false`).
 *  - [LegacyEngine] (BadVPN `libtun2socks.so`): compatibility fallback for
 *    older devices or users who explicitly select Legacy.
 */
interface TunEngine {
    val label: String
    val isRunning: Boolean
    fun start(
        context: Context,
        fd: ParcelFileDescriptor,
        socksPort: Int,
        mtu: Int = Tun2SocksManager.VPN_INTERFACE_MTU,
        dnsOnly: Boolean = false,
    ): Boolean
    fun stop()
    /** Returns `[txPackets, txBytes, rxPackets, rxBytes]` when supported, else null. */
    fun getStats(): LongArray? = null
}

object TunEnginePref {
    const val KEY = "tun_engine"
    const val HEV = "hev"
    const val ZEPTUN = "zeptun"
    const val LEGACY = "legacy"
    val ALL = listOf(HEV, ZEPTUN, LEGACY)

    fun get(context: Context): String {
        val v = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .getString(KEY, HEV)?.trim()?.lowercase() ?: HEV
        return if (v in ALL) v else HEV
    }

    fun set(context: Context, value: String) {
        val normalized = value.trim().lowercase().takeIf { it in ALL } ?: HEV
        context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .edit().putString(KEY, normalized).apply()
    }

    /** True when the active engine uses in-process fake-IP / mapdns (`198.18.0.2`). */
    fun isHev(context: Context): Boolean {
        val v = get(context)
        return v == HEV || v == ZEPTUN
    }

    fun isZeptun(context: Context): Boolean = get(context) == ZEPTUN
}

/**
 * Hev-socks5-tunnel native engine (`libhev-socks5-tunnel.so`).
 */
object HevEngine : TunEngine {
    override val label: String = "Hev Tun2Socks"

    const val MAP_DNS_ADDRESS = "198.18.0.2"
    const val MAP_DNS_NETWORK = "100.64.0.0"
    const val MAP_DNS_NETMASK = "255.192.0.0"

    @Volatile
    private var lastConfigPath: String? = null

    @Volatile
    private var ownedFd: Int = -1

    private fun closeOwnedFd() {
        val fd = ownedFd
        ownedFd = -1
        if (fd < 0) return
        runCatching { ParcelFileDescriptor.adoptFd(fd).close() }
    }

    override val isRunning: Boolean
        get() = runCatching { hev.htproxy.TProxyService.TProxyIsRunning() }.getOrDefault(false)

    internal fun buildYaml(socksPort: Int, mtu: Int, dnsOnly: Boolean): String = buildString {
        appendLine("tunnel:")
        appendLine("  name: tun0")
        appendLine("  mtu: $mtu")
        appendLine("  ipv4: 198.18.0.1/32")
        appendLine("  ipv6: \"fd00::1/64\"")
        appendLine("  multi-queue: false")
        appendLine("socks5:")
        appendLine("  address: 127.0.0.1")
        appendLine("  port: $socksPort")
        appendLine("  udp: ${if (dnsOnly) "tcp" else "udp"}")
        appendLine("misc:")
        appendLine("  task-stack-size: 81920")
        appendLine("  connect-timeout: 5000")
        appendLine("  read-write-timeout: 60000")
        appendLine("  log-file: stderr")
        appendLine("  log-level: warn")
        appendLine("mapdns:")
        appendLine("  address: $MAP_DNS_ADDRESS")
        appendLine("  port: 53")
        appendLine("  network: $MAP_DNS_NETWORK")
        appendLine("  netmask: $MAP_DNS_NETMASK")
        appendLine("  cache-size: 10000")
    }

    override fun start(
        context: Context,
        fd: ParcelFileDescriptor,
        socksPort: Int,
        mtu: Int,
        dnsOnly: Boolean,
    ): Boolean {
        if (isRunning) {
            stop()
        }
        val dup = try {
            fd.dup()
        } catch (e: Exception) {
            ConnectionLog.record("Hev: dup fd failed: ${e.message}")
            return false
        }
        val rawFd = try {
            dup.detachFd()
        } catch (e: Exception) {
            ConnectionLog.record("Hev: detachFd failed: ${e.message}")
            runCatching { dup.close() }
            return false
        }
        ownedFd = rawFd
        val dir = File(context.filesDir, "hev").apply { mkdirs() }
        val cfgFile = File(dir, "hev-$socksPort.yml")
        try {
            cfgFile.writeText(buildYaml(socksPort, mtu, dnsOnly))
        } catch (e: Exception) {
            ConnectionLog.record("Hev: write config failed: ${e.message}")
            closeOwnedFd()
            return false
        }
        lastConfigPath = cfgFile.absolutePath
        return try {
            val ok = hev.htproxy.TProxyService.TProxyStartService(cfgFile.absolutePath, rawFd)
            if (ok) {
                ConnectionLog.record("Hev started -> SOCKS 127.0.0.1:$socksPort mtu=$mtu mapdns=$MAP_DNS_ADDRESS")
            } else {
                ConnectionLog.record("Hev start returned false")
                closeOwnedFd()
            }
            ok
        } catch (t: Throwable) {
            ConnectionLog.record("Hev start exception: ${t.message}")
            closeOwnedFd()
            false
        }
    }

    override fun stop() {
        try {
            if (isRunning) {
                hev.htproxy.TProxyService.TProxyStopService()
                ConnectionLog.record("Hev stopped")
            }
        } catch (t: Throwable) {
            ConnectionLog.record("Hev stop error: ${t.message}")
        } finally {
            runCatching { lastConfigPath?.let { File(it).delete() } }
            lastConfigPath = null
            closeOwnedFd()
        }
    }

    override fun getStats(): LongArray? = runCatching {
        if (!isRunning) null else hev.htproxy.TProxyService.TProxyGetStats()
    }.getOrNull()
}

/**
 * Zeptun next-gen TUN engine (`libzeptun.so` + `libzeptun-jni.so`, ported from MSN-GUARD v3.5).
 *
 * Uses built-in fake-IP DNS (`198.18.0.2`) and supports Psiphon's strict
 * CONNECT-only SOCKS listener (`udp_mode = "tcp"`, `pipeline = false`).
 */
object ZeptunEngine : TunEngine {
    override val label: String = "Zeptun"

    @Volatile
    private var running: Boolean = false

    @Volatile
    private var ownedFd: Int = -1

    private fun closeOwnedFd() {
        val fd = ownedFd
        ownedFd = -1
        if (fd < 0) return
        runCatching { ParcelFileDescriptor.adoptFd(fd).close() }
    }

    override val isRunning: Boolean
        get() = running

    internal fun buildToml(
        rawFd: Int,
        socksPort: Int,
        mtu: Int,
        upstreamDns: String = "1.1.1.1",
        strictSocks: Boolean = false,
    ): String = buildString {
        appendLine("preset = \"mobile\"")
        appendLine("log_level = \"warn\"")
        appendLine()
        appendLine("[tun]")
        appendLine("fd = $rawFd")
        appendLine("mtu = $mtu")
        appendLine("configure = false")
        appendLine()
        appendLine("[stack]")
        appendLine("mode = \"userspace\"")
        appendLine("udp = true")
        appendLine("icmp = \"auto\"")
        appendLine()
        appendLine("[dns]")
        appendLine("hijack = true")
        appendLine("fake_ip = true")
        appendLine("upstream = \"$upstreamDns\"")
        appendLine("cache_size = 10000")
        appendLine()
        appendLine("[handler]")
        appendLine("kind = \"socks5\"")
        appendLine()
        appendLine("[handler.socks5]")
        appendLine("server = \"127.0.0.1:$socksPort\"")
        appendLine("udp_mode = \"${if (strictSocks) "tcp" else "udp"}\"")
        if (strictSocks) appendLine("pipeline = false")
        appendLine("pool_size = 4")
        appendLine()
        appendLine("[route]")
        appendLine("auto_route = false")
    }

    private fun pickUpstreamDns(context: Context): String {
        val raw = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .getString("dns_servers", null)?.trim().orEmpty()
        if (raw.isNotEmpty()) {
            for (token in raw.split(',', ';', ' ', '\n').map { it.trim() }.filter { it.isNotEmpty() }) {
                val lower = token.lowercase()
                if (lower.startsWith("tls://") || lower.startsWith("dot://") || lower.startsWith("https://")) continue
                val host = when {
                    token.startsWith("[") -> token.substringAfter("[").substringBefore("]")
                    token.count { it == ':' } == 1 -> token.substringBefore(":")
                    else -> token
                }.trim()
                if (host.isNotEmpty()) return host
            }
        }
        return "1.1.1.1"
    }

    fun startPsiphon(
        context: Context,
        fd: ParcelFileDescriptor,
        socksPort: Int,
        mtu: Int = Tun2SocksManager.VPN_INTERFACE_MTU,
    ): Boolean = startInternal(context, fd, socksPort, mtu, strictSocks = true)

    override fun start(
        context: Context,
        fd: ParcelFileDescriptor,
        socksPort: Int,
        mtu: Int,
        dnsOnly: Boolean,
    ): Boolean = startInternal(context, fd, socksPort, mtu, strictSocks = dnsOnly)

    private fun startInternal(
        context: Context,
        fd: ParcelFileDescriptor,
        socksPort: Int,
        mtu: Int,
        strictSocks: Boolean,
    ): Boolean {
        if (running) stop()
        val dup = try {
            fd.dup()
        } catch (e: Exception) {
            ConnectionLog.record("Zeptun: dup fd failed: ${e.message}")
            return false
        }
        val rawFd = try {
            dup.detachFd()
        } catch (e: Exception) {
            ConnectionLog.record("Zeptun: detachFd failed: ${e.message}")
            runCatching { dup.close() }
            return false
        }
        ownedFd = rawFd
        val toml = buildToml(rawFd, socksPort, mtu, pickUpstreamDns(context), strictSocks)
        val vpnService = context as? android.net.VpnService
        return try {
            val rc = dev.zeptun.Zeptun.nativeStart(vpnService, rawFd, toml)
            if (rc == 0) {
                running = true
                ConnectionLog.record("Zeptun started -> SOCKS 127.0.0.1:$socksPort mtu=$mtu strict=$strictSocks")
                true
            } else {
                ConnectionLog.record("Zeptun start failed rc=$rc")
                running = false
                closeOwnedFd()
                false
            }
        } catch (t: Throwable) {
            ConnectionLog.record("Zeptun start exception: ${t.message}")
            running = false
            closeOwnedFd()
            false
        }
    }

    override fun stop() {
        if (!running) {
            closeOwnedFd()
            return
        }
        try {
            dev.zeptun.Zeptun.nativeStop()
            ConnectionLog.record("Zeptun stopped")
        } catch (t: Throwable) {
            ConnectionLog.record("Zeptun stop error: ${t.message}")
        } finally {
            running = false
            closeOwnedFd()
        }
    }
}

/**
 * Legacy BadVPN tun2socks engine (`libtun2socks.so`).
 */
object LegacyEngine : TunEngine {
    override val label: String = "BadVPN Tun2Socks"

    override val isRunning: Boolean
        get() = Tun2SocksManager.isRunning

    override fun start(
        context: Context,
        fd: ParcelFileDescriptor,
        socksPort: Int,
        mtu: Int,
        dnsOnly: Boolean,
    ): Boolean = Tun2SocksManager.start(fd, socksPort, mtu = mtu, dnsOnlyUdpgw = dnsOnly)

    override fun stop() {
        Tun2SocksManager.stop()
    }
}

object TunEngineManager {

    fun current(context: Context): TunEngine = when (TunEnginePref.get(context)) {
        TunEnginePref.ZEPTUN -> ZeptunEngine
        TunEnginePref.HEV -> HevEngine
        else -> LegacyEngine
    }

    val isRunningAny: Boolean
        get() = runCatching {
            HevEngine.isRunning || ZeptunEngine.isRunning || LegacyEngine.isRunning
        }.getOrDefault(false)

    fun isRunning(context: Context): Boolean =
        runCatching { current(context).isRunning || isRunningAny }.getOrDefault(false)

    fun activeEngineStats(): LongArray? =
        if (HevEngine.isRunning) HevEngine.getStats() else null

    /**
     * Starts the user-selected engine; automatically falls back to [HevEngine]
     * and then [LegacyEngine] if the chosen engine fails to load or start.
     */
    fun start(
        context: Context,
        fd: ParcelFileDescriptor,
        socksPort: Int,
        mtu: Int = Tun2SocksManager.VPN_INTERFACE_MTU,
        dnsOnly: Boolean = false,
        psiphon: Boolean = false,
    ): Boolean {
        val engine = current(context)
        return try {
            val effectiveDnsOnly = dnsOnly || (psiphon && engine === HevEngine)
            val ok = if (psiphon && engine === ZeptunEngine) {
                ZeptunEngine.startPsiphon(context, fd, socksPort, mtu)
            } else {
                engine.start(context, fd, socksPort, mtu, effectiveDnsOnly)
            }
            if (!ok) {
                ConnectionLog.record("TunEngine ${engine.label} failed, falling back")
                when {
                    engine === ZeptunEngine ->
                        if (HevEngine.start(context, fd, socksPort, mtu, dnsOnly || psiphon)) true
                        else LegacyEngine.start(context, fd, socksPort, mtu, dnsOnly)
                    engine !== LegacyEngine -> LegacyEngine.start(context, fd, socksPort, mtu, dnsOnly)
                    else -> false
                }
            } else {
                true
            }
        } catch (t: Throwable) {
            ConnectionLog.record("TunEngine ${engine.label} threw (${t.message}), falling back to Legacy")
            if (engine !== LegacyEngine) {
                runCatching { LegacyEngine.start(context, fd, socksPort, mtu, dnsOnly) }.getOrDefault(false)
            } else {
                false
            }
        }
    }

    fun stop(context: Context) {
        runCatching { current(context).stop() }
        runCatching { if (HevEngine.isRunning) HevEngine.stop() }
        runCatching { if (ZeptunEngine.isRunning) ZeptunEngine.stop() }
        runCatching { if (LegacyEngine.isRunning) LegacyEngine.stop() }
    }

    fun stopAll() {
        runCatching { if (HevEngine.isRunning) HevEngine.stop() }
        runCatching { if (ZeptunEngine.isRunning) ZeptunEngine.stop() }
        runCatching { if (LegacyEngine.isRunning) LegacyEngine.stop() }
    }
}
