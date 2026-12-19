package com.ahoura.asha_scanner_ip.core.guard

import android.os.Build
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Floating MASQUE SNI probe ported from MSN-GUARD v3.5.
 *
 * Tests whether a candidate TLS SNI survives Iranian carrier DPI to a real
 * Cloudflare WARP edge over TLS + ALPN `h2` + HTTP/2 connection preface &
 * server SETTINGS frame (not just a bare TCP connect).
 *
 * Walks the gateway ring recorded in `aether-masque-lastconn.toml` (up to
 * [RING_CAP] peers) plus [FALLBACK_EDGE], and uses the 3-verdict [judge] rule
 * so a dead gateway never falsely marks all SNIs as blocked.
 */
object MasqueSniProbe {

    const val TIMEOUT_MS = 4_000
    const val FALLBACK_EDGE = "162.159.192.1"
    const val FALLBACK_PORT = 443
    const val RING_CAP = 5
    const val CARRIER_H2 = "masque-h2"
    const val CARRIER_H3 = "masque-h3"
    const val LASTCONN_FILE = "aether-masque-lastconn.toml"
    const val DETAIL = "masque-h2"

    /** RFC 7540 HTTP/2 client connection preface + empty SETTINGS frame (9 bytes). */
    private val H2_CLIENT_PREFACE = (
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(Charsets.US_ASCII) +
            byteArrayOf(0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00)
        )

    data class Target(val host: String, val port: Int)

    data class Outcome(val healthy: Boolean, val millis: Long, val detail: String)

    enum class Verdict { HEALTHY, BLOCKED, NO_GATEWAY }

    data class Report(
        val sni: String,
        val verdict: Verdict,
        val witness: Target?,
        val tried: Int,
        val millis: Long,
    )

    fun ring(filesDir: File): List<Target> =
        ringOf(runCatching { File(filesDir, LASTCONN_FILE).readText() }.getOrDefault(""))

    fun ringOf(toml: String): List<Target> {
        val carrier = carrierOf(toml)
        val masqueRecord = carrier.isEmpty() || carrier == CARRIER_H2 || carrier == CARRIER_H3
        val entries = ArrayList<String>()
        if (masqueRecord) {
            peerRaw(toml)?.let { entries.add(it) }
            entries.addAll(recentRaw(toml))
        }
        val targets = ArrayList<Target>()
        val seen = HashSet<String>()
        for (raw in entries) {
            val target = parseTarget(raw) ?: continue
            val key = peerText(target)
            if (seen.add(key)) {
                targets.add(target)
                if (targets.size >= RING_CAP) break
            }
        }
        val fallback = Target(FALLBACK_EDGE, FALLBACK_PORT)
        if (seen.add(peerText(fallback))) {
            targets.add(fallback)
        }
        return targets
    }

    internal fun carrierOf(toml: String): String {
        val m = Regex("""(?m)^\s*carrier\s*=\s*"([^"]*)"""").find(toml) ?: return ""
        return m.groupValues[1].trim().lowercase()
    }

    internal fun peerRaw(toml: String): String? {
        val m = Regex("""(?m)^\s*peer\s*=\s*"([^"]+)"""").find(toml) ?: return null
        return m.groupValues[1].trim().takeIf { it.isNotEmpty() }
    }

    internal fun recentRaw(toml: String): List<String> {
        val m = Regex("""(?ms)^\s*recent\s*=\s*\[((?:"[^"]*"|[^\]"])*)\]""").find(toml) ?: return emptyList()
        return Regex(""""([^"]+)"""").findAll(m.groupValues[1])
            .map { it.groupValues[1].trim() }
            .filter { it.isNotEmpty() }
            .toList()
    }

    fun parseTarget(raw: String): Target? {
        val triple = CoreConfig.splitHostPort(raw) ?: return null
        val port = triple.second ?: return null
        if (port !in 1..65535) return null
        return Target(triple.first, port)
    }

    fun peerText(target: Target): String =
        if (target.host.count { it == ':' } > 1) "[${target.host}]:${target.port}"
        else "${target.host}:${target.port}"

    /**
     * 3-verdict SNI judge (MSN-GUARD v3.5):
     *  - If [sni] succeeds on any gateway in [ring] -> [Verdict.HEALTHY].
     *  - Otherwise re-check with [CoreConfig.MASQUE_SNI_DEFAULT] as control:
     *    - If control succeeds on any gateway -> [Verdict.BLOCKED].
     *    - If control also fails -> [Verdict.NO_GATEWAY].
     */
    fun judge(sni: String, ring: List<Target>, check: (String, Target) -> Boolean): Report {
        val started = System.currentTimeMillis()
        var tried = 0
        for (target in ring) {
            tried++
            if (check(sni, target)) {
                return Report(sni, Verdict.HEALTHY, target, tried, (System.currentTimeMillis() - started).coerceAtLeast(1L))
            }
        }
        if (sni.equals(CoreConfig.MASQUE_SNI_DEFAULT, ignoreCase = true)) {
            return Report(sni, Verdict.NO_GATEWAY, null, tried, (System.currentTimeMillis() - started).coerceAtLeast(1L))
        }
        for (target in ring) {
            tried++
            if (check(CoreConfig.MASQUE_SNI_DEFAULT, target)) {
                return Report(sni, Verdict.BLOCKED, target, tried, (System.currentTimeMillis() - started).coerceAtLeast(1L))
            }
        }
        return Report(sni, Verdict.NO_GATEWAY, null, tried, (System.currentTimeMillis() - started).coerceAtLeast(1L))
    }

    /**
     * Real TLS + ALPN `h2` + HTTP/2 server SETTINGS probe against [target]
     * using [sni] in the TLS ClientHello.
     */
    fun probeH2(target: Target, sni: String, timeoutMs: Int = TIMEOUT_MS): Outcome {
        val cleanSni = CoreConfig.masqueSniOf(sni)
            ?: return Outcome(false, 0L, "$DETAIL: invalid domain")
        val started = System.currentTimeMillis()
        val rawSocket = Socket()
        return try {
            rawSocket.connect(InetSocketAddress(target.host, target.port), timeoutMs)
            rawSocket.soTimeout = timeoutMs
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val ssl = factory.createSocket(rawSocket, cleanSni, target.port, true) as SSLSocket
            ssl.use { sock ->
                sock.soTimeout = timeoutMs
                val params = sock.sslParameters
                params.serverNames = listOf(SNIHostName(cleanSni))
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    params.applicationProtocols = arrayOf("h2", "http/1.1")
                }
                sock.sslParameters = params
                sock.startHandshake()

                // Send HTTP/2 connection preface + empty SETTINGS frame and wait for
                // the edge's SETTINGS frame (type 0x04 at byte offset 3). Carriers that
                // reset connections post-ClientHello drop or RST the socket right here.
                val out = sock.outputStream
                out.write(H2_CLIENT_PREFACE)
                out.flush()

                val header = ByteArray(9)
                val input = sock.inputStream
                var read = 0
                while (read < header.size) {
                    val n = input.read(header, read, header.size - read)
                    if (n <= 0) break
                    read += n
                }
                val millis = (System.currentTimeMillis() - started).coerceAtLeast(1L)
                // Any valid 9-byte HTTP/2 frame header (SETTINGS=4, WINDOW_UPDATE=8, etc.)
                // confirms the carrier allowed both TLS+SNI and H2 data through.
                if (read == header.size) {
                    Outcome(true, millis, "$DETAIL @ ${peerText(target)}")
                } else {
                    Outcome(false, millis, "$DETAIL: stream closed after handshake")
                }
            }
        } catch (e: Exception) {
            val millis = (System.currentTimeMillis() - started).coerceAtLeast(1L)
            Outcome(false, millis, "$DETAIL: ${e.message ?: e.javaClass.simpleName}".take(90))
        } finally {
            runCatching { rawSocket.close() }
        }
    }

    fun check(filesDir: File, sni: String): Report {
        val targets = ring(filesDir)
        return judge(sni, targets) { name, target -> probeH2(target, name).healthy }
    }

    /**
     * Tests a batch of SNIs in parallel against the first live gateway in the ring,
     * reporting each [Report] incrementally so the UI updates live.
     */
    fun probeAll(
        filesDir: File,
        candidates: List<String> = CoreConfig.MASQUE_SNI_PRESETS,
        concurrency: Int = 6,
        cancelled: () -> Boolean = { false },
        onResult: (Report, done: Int, total: Int) -> Unit,
    ): List<Report> {
        val targets = ring(filesDir)
        val total = candidates.size
        if (total == 0) return emptyList()
        val done = AtomicInteger(0)
        val results = java.util.Collections.synchronizedList(ArrayList<Report>(total))
        val pool = Executors.newFixedThreadPool(concurrency.coerceIn(1, 8))
        val latch = java.util.concurrent.CountDownLatch(total)

        // Probe only top 2 ring gateways per candidate in batch mode to keep total time crisp.
        val fastRing = targets.take(2)
        for (sni in candidates) {
            pool.execute {
                try {
                    if (cancelled()) return@execute
                    val started = System.currentTimeMillis()
                    var winner: Target? = null
                    var tried = 0
                    for (t in fastRing) {
                        if (cancelled()) return@execute
                        tried++
                        if (probeH2(t, sni, timeoutMs = 3_000).healthy) {
                            winner = t
                            break
                        }
                    }
                    val elapsed = (System.currentTimeMillis() - started).coerceAtLeast(1L)
                    val verdict = if (winner != null) Verdict.HEALTHY else Verdict.BLOCKED
                    val report = Report(sni, verdict, winner, tried, elapsed)
                    results.add(report)
                    onResult(report, done.incrementAndGet(), total)
                } finally {
                    latch.countDown()
                }
            }
        }
        runCatching { latch.await() }
        pool.shutdownNow()
        return results.toList()
    }
}
