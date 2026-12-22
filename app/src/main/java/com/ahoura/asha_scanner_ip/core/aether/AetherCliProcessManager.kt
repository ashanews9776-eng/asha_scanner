package com.ahoura.asha_scanner_ip.core.aether

import android.content.Context
import android.util.Log
import com.ahoura.asha_scanner_ip.core.guard.ConnectionLog
import com.ahoura.asha_scanner_ip.core.guard.CoreConfig
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Runs the bundled Aether CLI (`libaether_cli.so`, upstream v2.5.0) as a
 * standalone SOCKS process — the same exec-pattern the app already proved with
 * libxray.so.
 */
object AetherCliProcessManager {

    private const val TAG = "AetherCliProcess"
    const val SOCKS_PORT = 10822
    // Version-neutral, so the next Aether update is a binary swap. Not
    // "libaether.so": that name is the Rust JNI core NativeCore loads.
    const val BINARY_NAME = "libaether_cli.so"

    /** The Psiphon helper `--handshake-via <CC>` starts, found via --native-lib-dir. */
    const val PSIPHON_HELPER = "libpsiphon.so"

    private const val PSIPHON_ENTRIES_FILE = "aether-psiphon-server-entries.txt"

    private val running = AtomicBoolean(false)

    @Volatile
    private var process: Process? = null

    @Volatile
    private var logThread: Thread? = null

    /**
     * Bumped by every stop(). start() records the value it began with and
     * abandons its (up to 45 s) wait the moment it changes. stop() no longer
     * shares start()'s lock: it used to, so a disconnect tapped during startup
     * blocked the main thread until start() gave up — an ANR.
     */
    private val stopSeq = java.util.concurrent.atomic.AtomicInteger(0)

    /** The process most recently told to stop, so the next start can wait for its port. */
    @Volatile
    private var stoppingProcess: Process? = null

    @Volatile
    var lastError: String = ""
        private set

    @Volatile
    var lastSelectedEndpoint: String = ""
        private set

    /** Callback fired immediately if the running Aether process dies unexpectedly (Veloce pattern). */
    @Volatile
    var onProcessExited: ((String) -> Unit)? = null

    /** Last log lines the CLI printed — the reason it refused a flag/config. */
    private val recentOutput = ArrayDeque<String>()

    fun recentLines(): List<String> = synchronized(recentOutput) { recentOutput.toList() }

    /** Allocates an ephemeral free loopback port so Aether never collides on a fixed port. */
    fun allocateFreeLoopbackPort(fallback: Int = SOCKS_PORT): Int = runCatching {
        java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { it.localPort }
    }.getOrDefault(fallback)

    // Regex matchers for endpoint auto-discovery from Aether's logs
    private val masqueGatewayRegex = Regex("""selected MASQUE gateway (\S+)""")
    private val wireguardEndpointRegex = Regex("""selected WireGuard endpoint (\S+)""")
    private val goolHopsRegex = Regex("""using cloudflare edge (\S+) \(outer\) and (\S+) \(inner\)""")
    private val mimHopsRegex = Regex("""masque-in-masque ready: (\S+) \(outer\) and (\S+) \(inner\)""")
    private val goolOverMasqueRegex = Regex("""gool ready: masque (\S+) carries wireguard (\S+)""")

    private fun noteOutput(line: String) {
        synchronized(recentOutput) {
            recentOutput.addLast(line)
            while (recentOutput.size > 12) recentOutput.removeFirst()
        }
    }

    private fun recentOutputText(): String =
        synchronized(recentOutput) { recentOutput.joinToString(" | ").take(400) }

    val isRunning: Boolean
        get() = running.get() && process?.isAlive == true

    fun isBinaryAvailable(context: Context): Boolean {
        val bin = binary(context)
        return bin.exists() && bin.canExecute()
    }

    /** True when the bundled Psiphon helper (`libpsiphon.so`) for `--handshake-via <CC>` is available. */
    fun isHandshakeHelperAvailable(context: Context): Boolean {
        val helper = File(context.applicationInfo.nativeLibraryDir, PSIPHON_HELPER)
        return helper.exists() && helper.canExecute()
    }

    /**
     * Blocks the calling worker thread until the running Aether CLI process exits
     * or is stopped. Returns the process exit code, or 0 if already stopped.
     */
    fun awaitExit(): Int {
        val proc = process ?: return 0
        return try {
            proc.waitFor()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            0
        } finally {
            if (process === proc) {
                running.set(false)
            }
        }
    }

    private fun binary(context: Context): File =
        File(context.applicationInfo.nativeLibraryDir, BINARY_NAME)

    internal fun resolveEffectiveArgs(args: List<String>): List<String> {
        val viaIndex = args.indexOf("--handshake-via")
        fun stripHandshakeVia(list: List<String>): List<String> {
            val idx = list.indexOf("--handshake-via")
            return if (idx >= 0 && idx + 1 < list.size) {
                list.filterIndexed { i, _ -> i != idx && i != idx + 1 }
            } else list
        }
        val ipFlagIdx = args.indexOf("--ip")
        val explicitIpVal = if (ipFlagIdx >= 0 && ipFlagIdx + 1 < args.size) args[ipFlagIdx + 1].lowercase() else ""
        if (args.any { it == "-4" || it == "-6" || it == "--ip" || it == "--dual" }) {
            // Aether refuses --handshake-via with IPv6-only (-6 / --ip v6).
            return if ("-6" in args || explicitIpVal == "v6") stripHandshakeVia(args) else args
        }
        val endpointFlags = setOf(
            "--peer", "--wg-peer", "--h2-peer", "--gool-peer",
            "--wiw-peers", "--mim-peers",
            "--wiw-outer", "--wiw-inner", "--mim-outer", "--mim-inner",
            "--api-address",
        )
        var hasIpv6 = false
        var hasIpv4 = false
        for (i in 0 until args.size - 1) {
            if (args[i] in endpointFlags) {
                val v = args[i + 1]
                if (CoreConfig.isIpv6Address(v)) hasIpv6 = true
                else if (v.any { it.isDigit() } && v.contains(".")) hasIpv4 = true
            }
        }
        return when {
            hasIpv6 && hasIpv4 -> args + "--dual"
            hasIpv6 -> {
                // Aether refuses --handshake-via with -6 (the helper cannot
                // migrate an IPv6 flow), and would exit at once. An IPv6-only
                // peer is the user's explicit choice, so it wins and the
                // handshake helper is dropped for this run.
                if (viaIndex >= 0 && viaIndex + 1 < args.size) {
                    stripHandshakeVia(args) + "-6"
                } else {
                    args + "-6"
                }
            }
            else -> args + "-4"
        }
    }

    /**
     * Adds what `--handshake-via <country>` needs on Android: a port of its own
     * for the Psiphon helper (its default, 1821, is the app's Tor front), and
     * the Psiphon server list the app already bundles, so the first helper
     * connection does not depend on downloading one through a filtered line.
     * A proxy-URL value starts no helper and gets nothing added.
     */
    internal fun withHandshakeHelper(context: Context, args: List<String>): List<String> {
        val i = args.indexOf("--handshake-via")
        if (i < 0 || i + 1 >= args.size) return args
        val via = args[i + 1]
        if (via.contains("://")) return args
        if (!File(context.applicationInfo.nativeLibraryDir, PSIPHON_HELPER).exists()) {
            ConnectionLog.record("$TAG Psiphon helper missing; --handshake-via $via may fail")
        }
        val extra = mutableListOf<String>()
        if ("--psiphon-bind" !in args) {
            extra += listOf("--psiphon-bind", "127.0.0.1:${freeLoopbackPort()}")
        }
        if ("--psiphon-server-entries" !in args) {
            serverEntriesFile(context)?.let { extra += listOf("--psiphon-server-entries", it.absolutePath) }
        }
        return args + extra
    }

    private fun freeLoopbackPort(): Int = runCatching {
        java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { it.localPort }
    }.getOrDefault(10826)

    /** The bundled assets/server_entries.txt, unpacked once per app version. */
    private fun serverEntriesFile(context: Context): File? = runCatching {
        val target = File(context.filesDir, PSIPHON_ENTRIES_FILE)
        val stamp = File(context.filesDir, "$PSIPHON_ENTRIES_FILE.v")
        @Suppress("DEPRECATION")
        val version = context.packageManager.getPackageInfo(context.packageName, 0).versionCode.toString()
        if (!target.exists() || target.length() == 0L || runCatching { stamp.readText() }.getOrNull() != version) {
            val tmp = File(context.filesDir, "$PSIPHON_ENTRIES_FILE.tmp")
            context.assets.open("server_entries.txt").use { input -> tmp.outputStream().use { input.copyTo(it) } }
            if (!tmp.renameTo(target)) {
                tmp.delete()
                return@runCatching null
            }
            stamp.writeText(version)
        }
        target
    }.getOrNull()

    @Synchronized
    fun start(
        context: Context,
        args: List<String>,
        socksPort: Int = SOCKS_PORT,
        onOutput: ((String) -> Unit)? = null,
        extraEnv: Map<String, String> = emptyMap(),
        waitTimeoutMs: Long? = null,
        verifyDataFlow: Boolean = false,
    ): Boolean {
        stop()
        awaitPreviousExit()
        val mySeq = stopSeq.get()

        val bin = binary(context)
        if (!bin.exists()) {
            lastError = "Aether binary missing at ${bin.absolutePath}"
            Log.e(TAG, lastError)
            ConnectionLog.record("$TAG binary missing")
            return false
        }
        if (!bin.canExecute()) {
            lastError = "Aether binary is not executable"
            Log.e(TAG, lastError)
            return false
        }

        synchronized(recentOutput) { recentOutput.clear() }
        lastSelectedEndpoint = ""

        val resolved = resolveEffectiveArgs(args)
        if ("--handshake-via" in args && "--handshake-via" !in resolved) {
            ConnectionLog.record("$TAG --handshake-via ignored: it does not work with an IPv6-only peer")
        }
        val effectiveArgs = withHandshakeHelper(context, resolved)

        val builder = ProcessBuilder(listOf(bin.absolutePath) + effectiveArgs)
        builder.directory(context.filesDir)
        builder.redirectErrorStream(true)
        AetherKeyManager.sanitizeProcessEnvironment(builder.environment(), context)
        if (extraEnv.isNotEmpty()) {
            builder.environment().putAll(extraEnv)
        }

        val proc = try {
            builder.start().apply {
                // Immediately close stdin so CLI process NEVER blocks on interactive prompt
                runCatching { outputStream.close() }
            }
        } catch (e: Exception) {
            lastError = "Could not start Aether: ${e.message}"
            Log.e(TAG, lastError, e)
            return false
        }

        process = proc
        running.set(true)
        if (stopSeq.get() != mySeq) {
            // A stop raced the spawn: it could not see this process yet.
            stop()
            lastError = "Aether start cancelled"
            return false
        }

        logThread = Thread({
            try {
                BufferedReader(InputStreamReader(proc.inputStream)).forEachLine { line ->
                    if (line.isNotBlank()) {
                        Log.d(TAG, line)
                        noteOutput(line)
                        ConnectionLog.record("$TAG $line")
                        onOutput?.invoke(line)

                        // Check for selected endpoints
                        when {
                            masqueGatewayRegex.containsMatchIn(line) -> {
                                masqueGatewayRegex.find(line)?.groupValues?.getOrNull(1)?.let {
                                    lastSelectedEndpoint = it
                                }
                            }
                            wireguardEndpointRegex.containsMatchIn(line) -> {
                                wireguardEndpointRegex.find(line)?.groupValues?.getOrNull(1)?.let {
                                    lastSelectedEndpoint = it
                                }
                            }
                            goolOverMasqueRegex.containsMatchIn(line) -> {
                                goolOverMasqueRegex.find(line)?.groupValues?.getOrNull(1)?.let {
                                    lastSelectedEndpoint = it
                                }
                            }
                            goolHopsRegex.containsMatchIn(line) -> {
                                goolHopsRegex.find(line)?.groupValues?.getOrNull(1)?.let {
                                    lastSelectedEndpoint = it
                                }
                            }
                            mimHopsRegex.containsMatchIn(line) -> {
                                mimHopsRegex.find(line)?.groupValues?.getOrNull(1)?.let {
                                    lastSelectedEndpoint = it
                                }
                            }
                        }
                    }
                }
            } catch (_: Exception) {
            }
        }, "aether24-log").apply { isDaemon = true }.also { it.start() }

        // Wait for the SOCKS listener; a bound port means the tunnel is ready.
        // Default --startup-secs (30s) + --validate-secs (10s) needs ~45s headroom.
        // A Psiphon handshake helper (--handshake-via <CC>) must connect before
        // the MASQUE handshake can even start, so that run gets 45s more.
        val viaCountry = effectiveArgs.indexOf("--handshake-via").let { i ->
            i >= 0 && i + 1 < effectiveArgs.size && !effectiveArgs[i + 1].contains("://")
        }
        val effectiveWait = waitTimeoutMs ?: if (viaCountry) 90_000L else 45_000L
        val deadline = System.currentTimeMillis() + effectiveWait
        var accepts = false
        while (System.currentTimeMillis() < deadline) {
            if (stopSeq.get() != mySeq) {
                lastError = "Aether start cancelled"
                return false
            }
            if (!proc.isAlive) {
                runCatching { logThread?.join(800) }
                lastError = "Aether exited: ${recentOutputText()}"
                running.set(false)
                return false
            }
            if (socksReady(socksPort, 600)) {
                accepts = true
                break
            }
            Thread.sleep(200)
        }

        if (!accepts) {
            runCatching { logThread?.join(800) }
            lastError = "Aether SOCKS port $socksPort failed to respond: ${recentOutputText()}"
            stop()
            return false
        }

        // End-to-end data-flow verification: rejects zombie tunnels where Aether binds
        // SOCKS5 locally (05 00) while the ISP silently blackholes the MASQUE/WG stream.
        if (verifyDataFlow) {
            var dataOk = false
            for (probeAttempt in 1..2) {
                if (stopSeq.get() != mySeq) {
                    lastError = "Aether start cancelled"
                    stop()
                    return false
                }
                if (!proc.isAlive) {
                    runCatching { logThread?.join(500) }
                    lastError = "Aether exited during verification: ${recentOutputText()}"
                    running.set(false)
                    return false
                }
                if (verifySocksDataFlow(socksPort, timeoutMs = 4_500)) {
                    dataOk = true
                    break
                }
                if (probeAttempt < 2) Thread.sleep(450)
            }
            if (!dataOk) {
                ConnectionLog.record("$TAG SOCKS5 on :$socksPort passed no traffic (zombie tunnel); rejecting")
                lastError = "Tunnel opened locally but passed no traffic (carrier blackhole)"
                stop()
                return false
            }
        }

        // Watchdog thread: if the live child process exits unexpectedly after startup,
        // invoke onProcessExited immediately (matching Veloce's AetherRuntime.startTunnel).
        Thread({
            try {
                proc.waitFor()
                if (process === proc && stopSeq.get() == mySeq) {
                    running.set(false)
                    val summary = recentOutputText()
                    lastError = if (summary.isNotBlank()) "Aether stopped: $summary" else "Aether process exited"
                    onProcessExited?.invoke(lastError)
                }
            } catch (_: Exception) {
            }
        }, "aether-exit-watch").apply { isDaemon = true }.start()

        return true
    }

    /**
     * Real SOCKS5 greeting check (Veloce `socksReady`): sends `05 01 00` and
     * verifies `05 00` so we never mistake a half-bound socket for a ready proxy.
     */
    internal fun socksReady(port: Int, timeoutMs: Int = 800): Boolean = try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress("127.0.0.1", port), timeoutMs)
            socket.soTimeout = timeoutMs
            socket.getOutputStream().write(byteArrayOf(0x05, 0x01, 0x00))
            socket.getOutputStream().flush()
            val reply = ByteArray(2)
            var read = 0
            while (read < 2) {
                val n = socket.getInputStream().read(reply, read, 2 - read)
                if (n < 0) break
                read += n
            }
            read == 2 && reply[0] == 0x05.toByte() && reply[1] == 0x00.toByte()
        }
    } catch (_: Exception) {
        false
    }

    /**
     * Real end-to-end SOCKS5 traffic probe: connects through `127.0.0.1:<port>` using
     * SOCKS5 `ATYP=DOMAIN` (remote DNS at Cloudflare exit, immune to carrier DNS poisoning)
     * and checks for a real `HTTP/1.` response from lightweight 204 endpoints.
     */
    internal fun verifySocksDataFlow(
        port: Int,
        timeoutMs: Int = 4_500,
        probes: List<Pair<String, Int>> = listOf(
            "cp.cloudflare.com" to 80,
            "connectivitycheck.gstatic.com" to 80,
        ),
    ): Boolean {
        for ((host, targetPort) in probes) {
            val ok = try {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress("127.0.0.1", port), timeoutMs)
                    socket.soTimeout = timeoutMs
                    val out = socket.getOutputStream()
                    val inp = socket.getInputStream()

                    // 1. SOCKS5 greeting: NO AUTH (0x00)
                    out.write(byteArrayOf(0x05, 0x01, 0x00))
                    out.flush()
                    val authReply = ByteArray(2)
                    if (!readExact(inp, authReply, 2) || authReply[0] != 0x05.toByte() || authReply[1] != 0x00.toByte()) {
                        return@use false
                    }

                    // 2. SOCKS5 CONNECT with ATYP=DOMAIN (0x03)
                    val hostBytes = host.toByteArray(Charsets.US_ASCII)
                    val req = ByteArray(4 + 1 + hostBytes.size + 2)
                    req[0] = 0x05
                    req[1] = 0x01 // CONNECT
                    req[2] = 0x00 // RSV
                    req[3] = 0x03 // DOMAINNAME
                    req[4] = hostBytes.size.toByte()
                    System.arraycopy(hostBytes, 0, req, 5, hostBytes.size)
                    req[5 + hostBytes.size] = ((targetPort shr 8) and 0xFF).toByte()
                    req[6 + hostBytes.size] = (targetPort and 0xFF).toByte()
                    out.write(req)
                    out.flush()

                    val repHdr = ByteArray(4)
                    if (!readExact(inp, repHdr, 4) || repHdr[0] != 0x05.toByte() || repHdr[1] != 0x00.toByte()) {
                        return@use false
                    }
                    val skipBytes = when (repHdr[3].toInt() and 0xFF) {
                        0x01 -> 4 + 2 // IPv4 + port
                        0x04 -> 16 + 2 // IPv6 + port
                        0x03 -> {
                            val len = inp.read()
                            if (len < 0) return@use false
                            len + 2
                        }
                        else -> return@use false
                    }
                    if (!readExact(inp, ByteArray(skipBytes), skipBytes)) return@use false

                    // 3. Lightweight HTTP 204 GET through the live tunnel
                    val httpReq = "GET /generate_204 HTTP/1.1\r\nHost: $host\r\nUser-Agent: curl/8.0\r\nConnection: close\r\n\r\n"
                    out.write(httpReq.toByteArray(Charsets.US_ASCII))
                    out.flush()

                    val respBuf = ByteArray(32)
                    val n = inp.read(respBuf)
                    if (n <= 0) return@use false
                    val head = String(respBuf, 0, n, Charsets.US_ASCII)
                    head.startsWith("HTTP/1.") || head.startsWith("HTTP/2")
                }
            } catch (_: Exception) {
                false
            }
            if (ok) return true
        }
        return false
    }

    private fun readExact(inp: java.io.InputStream, buf: ByteArray, len: Int): Boolean {
        var off = 0
        while (off < len) {
            val n = inp.read(buf, off, len - off)
            if (n < 0) return false
            off += n
        }
        return true
    }

    /**
     * 1-tap gateway endpoint scan (ported from Veloce `AetherRuntime.scan`):
     * runs Aether with the profile's own settings and no manual peer on a free
     * loopback port, waits for SOCKS5 readiness, parses the verified endpoint
     * from Aether's log via [AetherCliConfig.scannedEndpoint], then stops cleanly.
     */
    fun scanEndpoint(
        context: Context,
        settings: AetherCliSettings,
        waitTimeoutMs: Long = 90_000L,
        onLog: ((String) -> Unit)? = null,
    ): Result<String> = runCatching {
        check(!isRunning) { "Disconnect active tunnel before scanning a gateway" }
        AetherKeyManager.ensureKeysBlocking(context, settings.protocol) { msg -> onLog?.invoke(msg) }
        val scanPort = allocateFreeLoopbackPort()
        val isMasqueFamily = com.ahoura.asha_scanner_ip.core.guard.AetherWarpArgsBuilder.isMasqueBased(settings.protocol)
        val requiresH3 = settings.handshakeVia.isNotBlank() ||
            (settings.opener.isNotBlank() && !settings.opener.equals("auto", ignoreCase = true))
        val transportsToTry = when {
            !isMasqueFamily -> listOf(settings.transport)
            requiresH3 -> listOf("h3")
            settings.transport.equals("h3", ignoreCase = true) -> listOf("h3", "h2")
            settings.transport.equals("h2", ignoreCase = true) -> listOf("h2", "h3")
            else -> listOf("h2", "h3")
        }
        var ok = false
        for (tr in transportsToTry) {
            val scanSettings = settings.copy(
                socksPort = scanPort,
                peer = "",
                scanMode = settings.scanMode.ifBlank { "balanced" },
                transport = tr,
                quickReconnect = false,
            )
            val args = AetherCliConfig.buildArgs(scanSettings)
            ok = start(
                context = context,
                args = args,
                socksPort = scanPort,
                onOutput = onLog,
                waitTimeoutMs = waitTimeoutMs,
                verifyDataFlow = true,
            )
            if (ok) break
        }
        if (!ok) {
            error(lastError.ifBlank { "Aether scan did not find a working gateway" })
        }
        try {
            var ep: String? = null
            val deadline = System.currentTimeMillis() + 2_000L
            while (ep == null && System.currentTimeMillis() < deadline) {
                ep = AetherCliConfig.scannedEndpoint(settings.protocol, recentLines())
                    ?: lastSelectedEndpoint.takeIf { it.contains(':') }
                if (ep == null) Thread.sleep(100)
            }
            ep ?: error("Aether connected but did not report a gateway endpoint")
        } finally {
            stop()
        }
    }

    /**
     * Non-blocking and lock-free, so it is safe on the main thread: signal the
     * process and let a reaper thread escalate to SIGKILL. Any start() still
     * waiting notices [stopSeq] change and returns at once.
     */
    fun stop() {
        stopSeq.incrementAndGet()
        running.set(false)
        val proc = process
        process = null
        logThread = null
        if (proc != null) {
            stoppingProcess = proc
            runCatching { proc.destroy() }
            Thread({
                try {
                    if (!proc.waitFor(3, TimeUnit.SECONDS)) proc.destroyForcibly()
                } catch (_: Exception) {
                }
            }, "aether24-stop").apply { isDaemon = true }.start()
        }
    }

    /** Off the main thread only (start() runs on a worker): free the port first. */
    private fun awaitPreviousExit() {
        val prev = stoppingProcess ?: return
        try {
            if (!prev.waitFor(3, TimeUnit.SECONDS)) {
                prev.destroyForcibly()
                prev.waitFor(1, TimeUnit.SECONDS)
            }
        } catch (_: Exception) {
        }
        if (stoppingProcess === prev) stoppingProcess = null
    }
}
