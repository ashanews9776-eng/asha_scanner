package com.ahoura.asha_scanner_ip.core.dns

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import kotlin.random.Random

/**
 * Hand-rolled DNS A-record probing (RFC 1035 wire format) — the engine behind
 * the DNS Tuner. No library dependency: we craft the query, fire it over UDP
 * to a resolver, and time the answer, so resolver reachability and latency are
 * measured exactly as the device will experience them.
 */
object DnsProbe {

    enum class ResolverCategory {
        ANTI_SANCTION,
        GLOBAL,
        SECURE_DOH,
        CUSTOM,
    }

    /** A resolver entry from the curated list, providers catalog, or user additions. */
    data class ResolverDef(
        val name: String,
        val ip: String,
        val category: ResolverCategory = ResolverCategory.GLOBAL,
        val secondaryIp: String? = null,
        val dohUrl: String? = null,
        val description: String? = null,
        val website: String? = null,
    )

    /** Outcome of probing one resolver: best successful round-trip, if any. */
    data class ProbeResult(
        val ip: String,
        val name: String,
        val category: ResolverCategory = ResolverCategory.GLOBAL,
        val latencyMs: Long? = null, // null = no valid answer within any try
        val tries: Int = 0,
        val passRate: Double = 0.0,
        val jitterMs: Long = 0L,
        /**
         * True when the native StormDNS scan (WD_SCAN event=valid) proved this
         * resolver carries the real DNS tunnel. Latency is unknown in that
         * path, so validity must not be inferred from [latencyMs] alone.
         */
        val nativeValid: Boolean = false,
    )

    /** Validates an IPv4 or IPv6 address string. */
    fun isValidIp(ip: String): Boolean {
        val trimmed = ip.trim()
        val parts = trimmed.split('.')
        if (parts.size == 4) {
            return parts.all { part -> part.toIntOrNull()?.let { it in 0..255 } == true }
        }
        return trimmed.contains(':') && runCatching { InetAddress.getByName(trimmed) }.isSuccess
    }

    /**
     * Parses a line formatted as:
     * - `Category|Name|IP`
     * - `Category|Name|IP|SecondaryIP`
     * - `Category|Name|IP|SecondaryIP|DoHUrl`
     * - `Category|Name|IP|SecondaryIP|DoHUrl|Description`
     * - `Category|Name|IP|SecondaryIP|DoHUrl|Description|Website`
     * - `Name|IP`
     * - bare `IP`
     */
    fun parseResolverLine(line: String): ResolverDef? {
        val trimmed = line.trim()
        if (trimmed.isEmpty() || trimmed.startsWith("#")) return null
        val parts = trimmed.split('|').map { it.trim() }
        if (parts.size >= 3) {
            val cat = when (parts[0].uppercase()) {
                "ANTI_SANCTION", "IR", "SANCTION" -> ResolverCategory.ANTI_SANCTION
                "SECURE_DOH", "DOH", "SECURE" -> ResolverCategory.SECURE_DOH
                "CUSTOM" -> ResolverCategory.CUSTOM
                else -> ResolverCategory.GLOBAL
            }
            val primaryIp = parts[2]
            if (!isValidIp(primaryIp)) return null
            val secIp = parts.getOrNull(3)?.takeIf { isValidIp(it) }
            val doh = parts.getOrNull(4)?.takeIf { it.startsWith("http://") || it.startsWith("https://") }
            val desc = parts.getOrNull(5)?.ifBlank { null }
            val web = parts.getOrNull(6)?.ifBlank { null }
            return ResolverDef(
                name = parts[1],
                ip = primaryIp,
                category = cat,
                secondaryIp = secIp,
                dohUrl = doh,
                description = desc,
                website = web,
            )
        }
        return when (parts.size) {
            2 -> {
                if (isValidIp(parts[1])) ResolverDef(name = parts[0], ip = parts[1], category = ResolverCategory.GLOBAL) else null
            }
            1 -> {
                val ip = parts[0]
                if (isValidIp(ip)) ResolverDef(name = ip, ip = ip, category = ResolverCategory.CUSTOM) else null
            }
            else -> null
        }
    }

    /**
     * Checks if an IPv4 address string is a bogon, private, CGNAT, link-local,
     * loopback, or Iranian ISP block page (10.10.34.34).
     */
    fun isBogonOrHijacked(ip: String): Boolean {
        val parts = ip.trim().split('.').mapNotNull { it.toIntOrNull() }
        if (parts.size != 4) return true
        val (a, b) = parts[0] to parts[1]
        // 0.0.0.0/8, 10.0.0.0/8 (including 10.10.34.34), 127.0.0.0/8
        if (a == 0 || a == 10 || a == 127) return true
        // 192.168.0.0/16
        if (a == 192 && b == 168) return true
        // 172.16.0.0/12
        if (a == 172 && b in 16..31) return true
        // 100.64.0.0/10 (CGNAT)
        if (a == 100 && b in 64..127) return true
        // 169.254.0.0/16 (Link-local)
        if (a == 169 && b == 254) return true
        return false
    }

    /**
     * Extracts all resolved IPv4 (A record) IP addresses from a valid DNS response packet.
     */
    fun extractARecords(packet: ByteArray, expectedId: Int): List<String> {
        if (packet.size < 12) return emptyList()
        val id = ((packet[0].toInt() and 0xFF) shl 8) or (packet[1].toInt() and 0xFF)
        if (id != expectedId) return emptyList()
        val flags = ((packet[2].toInt() and 0xFF) shl 8) or (packet[3].toInt() and 0xFF)
        if (flags and 0x8000 == 0) return emptyList() // QR != 1
        if (flags and 0x000F != 0) return emptyList() // RCODE != 0
        val anCount = ((packet[6].toInt() and 0xFF) shl 8) or (packet[7].toInt() and 0xFF)
        if (anCount <= 0) return emptyList()
        var i = 12
        val qdCount = ((packet[4].toInt() and 0xFF) shl 8) or (packet[5].toInt() and 0xFF)
        repeat(qdCount) {
            i = skipName(packet, i)
            i += 4
        }
        val ips = mutableListOf<String>()
        repeat(anCount) {
            i = skipName(packet, i)
            if (i + 10 > packet.size) return ips
            val type = ((packet[i].toInt() and 0xFF) shl 8) or (packet[i + 1].toInt() and 0xFF)
            val rdLength = ((packet[i + 8].toInt() and 0xFF) shl 8) or (packet[i + 9].toInt() and 0xFF)
            i += 10
            if (type == 1 && rdLength == 4 && i + 4 <= packet.size) {
                val ipStr = "${packet[i].toInt() and 0xFF}.${packet[i + 1].toInt() and 0xFF}.${packet[i + 2].toInt() and 0xFF}.${packet[i + 3].toInt() and 0xFF}"
                ips.add(ipStr)
            }
            i += rdLength
        }
        return ips
    }

    /**
     * Build a single-question A query. Layout:
     * `id[2] | flags=0x0100 (RD) | qdcount=1 | an/ns/arcount=0 | QNAME | type=A | class=IN`
     */
    fun buildQuery(id: Int, domain: String): ByteArray {
        val cleaned = domain.trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .substringBefore(':')
            .trim('.')
        val labels = cleaned.split('.')
            .filter { it.isNotEmpty() }
            .map { it.take(63) }
        val encodedLabels = labels.map { it.toByteArray(Charsets.US_ASCII) }
        val out = ByteArray(12 + encodedLabels.sumOf { it.size + 1 } + 1 + 4)
        var i = 0
        out[i++] = (id ushr 8).toByte()
        out[i++] = id.toByte()
        out[i++] = 0x01                    // flags hi: RD=1
        out[i++] = 0x00                    // flags lo
        out[i++] = 0x00; out[i++] = 0x01   // qdcount = 1
        out[i++] = 0x00; out[i++] = 0x00   // ancount = 0
        out[i++] = 0x00; out[i++] = 0x00   // nscount = 0
        out[i++] = 0x00; out[i++] = 0x00   // arcount = 0
        for (bytes in encodedLabels) {
            out[i++] = bytes.size.toByte()
            System.arraycopy(bytes, 0, out, i, bytes.size)
            i += bytes.size
        }
        out[i++] = 0x00                    // root label terminates QNAME
        out[i++] = 0x00; out[i++] = 0x01   // qtype = A
        out[i++] = 0x00; out[i] = 0x01     // qclass = IN
        return out
    }

    /**
     * Validate an answer packet: matching id, QR set, RCODE 0, and at least one
     * A record present. Enough rigor to reject garbage/redirects, tolerant of
     * compressed or literal owner names in the answer section.
     */
    fun isAnswer(packet: ByteArray, expectedId: Int): Boolean {
        if (packet.size < 12) return false
        val id = ((packet[0].toInt() and 0xFF) shl 8) or (packet[1].toInt() and 0xFF)
        if (id != expectedId) return false
        val flags = ((packet[2].toInt() and 0xFF) shl 8) or (packet[3].toInt() and 0xFF)
        if (flags and 0x8000 == 0) return false          // QR: not a response
        if (flags and 0x000F != 0) return false          // RCODE != NOERROR
        val anCount = ((packet[6].toInt() and 0xFF) shl 8) or (packet[7].toInt() and 0xFF)
        if (anCount <= 0) return false
        // Skip the question section, then scan answer records for type A.
        var i = 12
        val qdCount = ((packet[4].toInt() and 0xFF) shl 8) or (packet[5].toInt() and 0xFF)
        repeat(qdCount) {
            i = skipName(packet, i)
            i += 4                                        // qtype + qclass
        }
        repeat(anCount) {
            i = skipName(packet, i)
            if (i + 10 > packet.size) return false
            val type = ((packet[i].toInt() and 0xFF) shl 8) or (packet[i + 1].toInt() and 0xFF)
            if (type == 1) return true                    // A record found
            i += 10                                       // type + class + ttl[4] + rdlength[2]
            val rdLength = ((packet[i - 2].toInt() and 0xFF) shl 8) or (packet[i - 1].toInt() and 0xFF)
            i += rdLength
        }
        return false
    }

    /** Advance past a (possibly compressed) name field; returns the index after it. */
    private fun skipName(p: ByteArray, start: Int): Int {
        var i = start
        while (i < p.size) {
            val len = p[i].toInt() and 0xFF
            if (len == 0) return i + 1
            if (len and 0xC0 == 0xC0) return i + 2        // compression pointer
            i += 1 + len
        }
        return i
    }

    /**
     * Probe [ip]:53 (or [port]) with [tries] A-lookups of [domain]; the best
     * successful round-trip wins. A valid answer is the pass criterion — a
     * resolver that answers fast with garbage is not a resolver.
     */
    suspend fun probe(
        resolver: ResolverDef,
        domain: String,
        port: Int = 53,
        tries: Int = 2,
        timeoutMs: Int = 2_000,
    ): ProbeResult = withContext(Dispatchers.IO) {
        var best: Long? = null
        val samples = mutableListOf<Long>()
        var successCount = 0
        for (attempt in 0 until tries) {
            val id = Random.nextInt(1, 65536)
            val query = buildQuery(id, domain)
            val addr = runCatching { InetAddress.getByName(resolver.ip) }.getOrNull() ?: break
            val recv = DatagramPacket(ByteArray(512), 512)
            val startedNs = System.nanoTime()
            val deadlineMs = System.currentTimeMillis() + timeoutMs
            DatagramSocket().use { socket ->
                runCatching {
                    socket.soTimeout = timeoutMs
                    socket.send(DatagramPacket(query, query.size, addr, port))
                    while (true) {
                        val remaining = (deadlineMs - System.currentTimeMillis()).toInt()
                        if (remaining <= 0) break
                        socket.soTimeout = remaining
                        socket.receive(recv)
                        if (isAnswer(recv.data.copyOf(recv.length), id)) {
                            val ms = (System.nanoTime() - startedNs) / 1_000_000
                            samples.add(ms)
                            successCount++
                            if (best == null || ms < best!!) best = ms
                            break
                        }
                        // stray/late packet for another id — keep listening
                    }
                }
            }
        }
        val passRate = if (tries > 0) successCount.toDouble() / tries else 0.0
        val jitter = if (samples.size > 1) {
            (samples.maxOrNull() ?: 0L) - (samples.minOrNull() ?: 0L)
        } else 0L
        ProbeResult(
            ip = resolver.ip,
            name = resolver.name,
            category = resolver.category,
            latencyMs = best,
            tries = tries,
            passRate = passRate,
            jitterMs = jitter,
        )
    }

    /**
     * Probe a list in parallel (capped so hundreds of resolvers don't spawn
     * hundreds of sockets at once) and stream each result through [onResult]
     * as it lands, so the UI fills in live.
     */
    suspend fun probeAll(
        resolvers: List<ResolverDef>,
        domain: String,
        concurrency: Int = 8,
        tries: Int = 2,
        timeoutMs: Int = 2_000,
        onResult: suspend (ProbeResult) -> Unit,
    ): Unit = coroutineScope {
        val safeConcurrency = concurrency.coerceIn(1, 32).coerceAtMost(resolvers.size.coerceAtLeast(1))
        val lanes = Array(safeConcurrency) { mutableListOf<ResolverDef>() }
        resolvers.forEachIndexed { idx, r -> lanes[idx % safeConcurrency].add(r) }
        lanes.filter { it.isNotEmpty() }.map { lane ->
            async(Dispatchers.IO) {
                for (r in lane) {
                    ensureActive()
                    val res = probe(r, domain, tries = tries, timeoutMs = timeoutMs)
                    ensureActive()
                    onResult(res)
                }
            }
        }.awaitAll()
    }
}
