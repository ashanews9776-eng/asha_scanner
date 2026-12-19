package com.ahoura.asha_scanner_ip.core.guard

import android.content.Context
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Real-delay tester for SHARD nodes (ported from MSN-GUARD v3.5).
 *
 * Runs a fast TCP connect pre-filter followed by a batched real HTTP `204`
 * check through a single ephemeral `libxray.so` process (one SOCKS inbound per
 * candidate node), recording measured latency back into [ShardHealth] so the
 * next SHARD connect picks the fastest live node first.
 */
object ShardRealDelayTester {

    const val UNTESTED = -1L
    private const val TCP_TIMEOUT_MS = 1_000
    private const val PROBE_TIMEOUT_MS = 4_500
    private const val PORT_WAIT_MS = 3_500L
    private const val BATCH_BASE_PORT = 21400
    private const val BATCH_SIZE = 16

    data class NodeResult(val node: ShardNode, val delayMs: Long)

    fun tcpConnectMs(host: String, port: Int, timeoutMs: Int = TCP_TIMEOUT_MS): Long {
        if (host.isBlank() || port !in 1..65535) return UNTESTED
        val started = System.nanoTime()
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(host, port), timeoutMs)
            }
            ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1L)
        } catch (_: Exception) {
            UNTESTED
        }
    }

    fun measureAll(
        context: Context,
        nodes: List<ShardNode>,
        onlyTcp: Boolean = false,
        cancelFlag: () -> Boolean = { false },
        onProgress: ((done: Int, total: Int) -> Unit)? = null,
        onResult: ((NodeResult) -> Unit)? = null,
    ): List<NodeResult> {
        if (nodes.isEmpty()) return emptyList()
        val total = nodes.size
        val done = AtomicInteger(0)
        val results = Collections.synchronizedList(ArrayList<NodeResult>(total))

        if (onlyTcp) {
            val pool = Executors.newFixedThreadPool(12)
            val latch = CountDownLatch(total)
            for (node in nodes) {
                pool.execute {
                    try {
                        if (cancelFlag()) return@execute
                        val ms = tcpConnectMs(node.address, node.port)
                        val r = NodeResult(node, ms)
                        results.add(r)
                        onResult?.invoke(r)
                    } finally {
                        onProgress?.invoke(done.incrementAndGet(), total)
                        latch.countDown()
                    }
                }
            }
            runCatching { latch.await() }
            pool.shutdownNow()
            return results.sortedBy { if (it.delayMs > 0) it.delayMs else Long.MAX_VALUE }
        }

        val xrayBin = File(context.applicationInfo.nativeLibraryDir, "libxray.so")
        if (!xrayBin.exists() || !xrayBin.canExecute()) {
            return measureAll(context, nodes, onlyTcp = true, cancelFlag, onProgress, onResult)
        }

        val chunks = nodes.chunked(BATCH_SIZE)
        for (chunk in chunks) {
            if (cancelFlag()) break
            // Fast TCP filter first so dead endpoints don't waste HTTP timeout slots.
            val tcpPass = Collections.synchronizedList(ArrayList<ShardNode>())
            val tcpPool = Executors.newFixedThreadPool(12)
            val tcpLatch = CountDownLatch(chunk.size)
            for (node in chunk) {
                tcpPool.execute {
                    try {
                        if (cancelFlag()) return@execute
                        val tcp = tcpConnectMs(node.address, node.port)
                        if (tcp > 0) {
                            tcpPass.add(node)
                        } else {
                            val r = NodeResult(node, UNTESTED)
                            results.add(r)
                            onResult?.invoke(r)
                            onProgress?.invoke(done.incrementAndGet(), total)
                        }
                    } finally {
                        tcpLatch.countDown()
                    }
                }
            }
            runCatching { tcpLatch.await() }
            tcpPool.shutdownNow()

            if (tcpPass.isEmpty() || cancelFlag()) continue

            val cfgFile = File(context.filesDir, "shard-delay-probe.json")
            var proc: Process? = null
            try {
                cfgFile.writeText(ShardConfigs.probeConfig(context, tcpPass, BATCH_BASE_PORT))
                val pb = ProcessBuilder(xrayBin.absolutePath, "run", "-c", cfgFile.absolutePath)
                pb.directory(context.filesDir)
                pb.redirectErrorStream(true)
                pb.environment()["XRAY_LOCATION_ASSET"] = context.filesDir.absolutePath
                proc = pb.start()
                // Drain output on daemon thread so xray never blocks on pipe buffer.
                Thread({
                    runCatching { proc.inputStream.bufferedReader().forEachLine { } }
                }, "shard-delay-log").apply { isDaemon = true }.start()

                val portReady = waitForPort(BATCH_BASE_PORT, PORT_WAIT_MS, cancelFlag)
                if (!portReady || cancelFlag()) {
                    for (node in tcpPass) {
                        val r = NodeResult(node, UNTESTED)
                        results.add(r)
                        onResult?.invoke(r)
                        onProgress?.invoke(done.incrementAndGet(), total)
                    }
                    continue
                }

                val httpPool = Executors.newFixedThreadPool(tcpPass.size.coerceIn(1, 12))
                val httpLatch = CountDownLatch(tcpPass.size)
                tcpPass.forEachIndexed { idx, node ->
                    val port = BATCH_BASE_PORT + idx
                    httpPool.execute {
                        try {
                            if (cancelFlag()) return@execute
                            val started = System.nanoTime()
                            val ok = ShardProbe.check(port, PROBE_TIMEOUT_MS)
                            val ms = if (ok) ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1L) else UNTESTED
                            if (ok) {
                                runCatching { ShardHealth.recordSuccess(context, node, ms.toInt()) }
                            }
                            val r = NodeResult(node, ms)
                            results.add(r)
                            onResult?.invoke(r)
                        } catch (_: Exception) {
                            val r = NodeResult(node, UNTESTED)
                            results.add(r)
                            onResult?.invoke(r)
                        } finally {
                            onProgress?.invoke(done.incrementAndGet(), total)
                            httpLatch.countDown()
                        }
                    }
                }
                runCatching { httpLatch.await() }
                httpPool.shutdownNow()
            } finally {
                runCatching {
                    proc?.destroy()
                    if (proc?.waitFor(800, TimeUnit.MILLISECONDS) == false) proc.destroyForcibly()
                }
                runCatching { cfgFile.delete() }
            }
        }

        return results.sortedBy { if (it.delayMs > 0) it.delayMs else Long.MAX_VALUE }
    }

    private fun waitForPort(port: Int, timeoutMs: Long, cancelFlag: () -> Boolean): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline && !cancelFlag()) {
            try {
                Socket().use { it.connect(InetSocketAddress("127.0.0.1", port), 150) }
                return true
            } catch (_: Exception) {
                try {
                    Thread.sleep(60)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return false
                }
            }
        }
        return false
    }
}
