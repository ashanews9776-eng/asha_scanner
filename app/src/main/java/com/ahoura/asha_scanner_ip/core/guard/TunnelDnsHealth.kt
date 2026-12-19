package com.ahoura.asha_scanner_ip.core.guard

import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.Collections
import java.util.concurrent.ThreadLocalRandom

/**
 * One-shot liveness check for custom DNS resolvers at VPN connect time
 * (ported from MSN-GUARD v3.5).
 *
 * When a custom resolver does not answer at all, Android stalls every lookup —
 * including its `generate_204` connectivity check. This bounded 900ms parallel
 * UDP/53 probe demotes unresponsive resolvers behind public fallbacks for the
 * current session only (saved preferences are never mutated).
 */
internal object TunnelDnsHealth {
    const val ATTEMPTS = 2
    const val ATTEMPT_TIMEOUT_MS = 350
    const val TOTAL_BUDGET_MS = 900L
    const val PROBE_NAME = "irnic.ir"

    val PUBLIC_FALLBACKS = listOf("1.1.1.1", "8.8.8.8")

    private const val DNS_PORT = 53
    private const val DNS_HEADER_BYTES = 12

    data class Result(val address: String, val responseMs: Long?)

    data class Assessment(
        val results: List<Result>,
        val fallbackAlive: Boolean,
    ) {
        val dead: List<String> = results.filter { it.responseMs == null }.map { it.address }

        fun describe(): String = results.joinToString(", ") { result ->
            val timing = result.responseMs?.let { "${it}ms" } ?: "dead"
            "${result.address} $timing"
        }
    }

    fun assess(customs: List<InetAddress>): Assessment {
        if (customs.isEmpty()) return Assessment(emptyList(), fallbackAlive = false)

        val customKeys = customs.map { it.hostAddress ?: it.toString() }.distinct()
        val fallbackKeys = PUBLIC_FALLBACKS.filter { it !in customKeys }
        val targets = (customKeys + fallbackKeys).distinct()

        val timings = Collections.synchronizedMap(HashMap<String, Long?>())
        val threads = targets.map { key ->
            Thread({
                timings[key] = probeWithRetry(key)
            }, "dns-health").apply { isDaemon = true }
        }
        threads.forEach { it.start() }

        val deadline = System.nanoTime() + TOTAL_BUDGET_MS * 1_000_000L
        for (thread in threads) {
            val leftMs = (deadline - System.nanoTime()) / 1_000_000L
            if (leftMs <= 0) break
            runCatching { thread.join(leftMs) }
        }

        val results = customKeys.map { key -> Result(key, timings[key]) }
        val fallbackAlive = fallbackKeys.any { timings[it] != null }
        return Assessment(results, fallbackAlive)
    }

    private fun probeWithRetry(host: String): Long? {
        repeat(ATTEMPTS) {
            val answer = queryOnce(host, ATTEMPT_TIMEOUT_MS)
            if (answer != null) return answer
        }
        return null
    }

    fun queryOnce(host: String, timeoutMs: Int): Long? {
        val server = runCatching { InetAddress.getByName(host) }.getOrNull() ?: return null
        val query = buildQuery(PROBE_NAME)
        val started = System.nanoTime()
        return try {
            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                socket.send(DatagramPacket(query, query.size, server, DNS_PORT))
                val buffer = ByteArray(1500)
                val reply = DatagramPacket(buffer, buffer.size)
                socket.receive(reply)
                if (reply.length < DNS_HEADER_BYTES) return null
                if (!matchesTransactionId(query, buffer)) return null
                val qrFlag = (buffer[2].toInt() and 0x80) != 0
                if (!qrFlag) return null
                ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1L)
            }
        } catch (_: Exception) {
            null
        }
    }

    fun buildQuery(domain: String): ByteArray {
        val out = ByteArrayOutputStream()
        val txId = ThreadLocalRandom.current().nextInt(1, 0xFFFF)
        out.write((txId ushr 8) and 0xFF)
        out.write(txId and 0xFF)
        // Flags: standard query, recursion desired (0x0100)
        out.write(0x01); out.write(0x00)
        // QDCOUNT = 1, ANCOUNT/NSCOUNT/ARCOUNT = 0
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        for (label in domain.trim().trimEnd('.').split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size and 0xFF)
            out.write(bytes)
        }
        out.write(0x00) // root terminator
        out.write(0x00); out.write(0x01) // TYPE A
        out.write(0x00); out.write(0x01) // CLASS IN
        return out.toByteArray()
    }

    fun matchesTransactionId(query: ByteArray, reply: ByteArray): Boolean {
        if (query.size < 2 || reply.size < DNS_HEADER_BYTES) return false
        return query[0] == reply[0] && query[1] == reply[1]
    }
}
