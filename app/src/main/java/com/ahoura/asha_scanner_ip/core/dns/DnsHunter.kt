package com.ahoura.asha_scanner_ip.core.dns

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import kotlin.random.Random

/**
 * DNS Hunter — Anti-Censorship & Clean DNS Scanner.
 * Ported and enhanced from mirarr-app/network-checker.
 *
 * Scans public or domestic CIDR ranges to detect DNS poisoning (e.g., Iranian ISP
 * DPI injection of 10.10.34.34 / bogon addresses) and identify unpoisoned, authentic
 * DNS recursive caches and verify Secure DNS (DoH/DoT) reachability.
 */
object DnsHunter {

    /**
     * Target verification domains with expected authentic IP subnet signatures.
     */
    enum class Target(
        val id: String,
        val displayName: String,
        val domain: String,
        val patterns: List<Regex>,
    ) {
        TWITTER(
            id = "twitter",
            displayName = "X / Twitter",
            domain = "x.com",
            patterns = listOf(
                "^104\\.(1[6-9]|2[0-3])\\.".toRegex(),
                "^172\\.(6[4-9]|7[0-1])\\.".toRegex(),
                "^108\\.162\\.".toRegex(),
                "^162\\.15[8-9]\\.".toRegex(),
            ),
        ),
        YOUTUBE(
            id = "youtube",
            displayName = "YouTube",
            domain = "youtube.com",
            patterns = listOf(
                "^142\\.25[0-1]\\.".toRegex(),
                "^172\\.217\\.".toRegex(),
                "^172\\.253\\.".toRegex(),
                "^74\\.125\\.".toRegex(),
                "^208\\.117\\.".toRegex(),
            ),
        ),
        CUSTOM(
            id = "custom",
            displayName = "Custom",
            domain = "",
            patterns = emptyList(),
        );

        fun matchesPattern(ip: String): Boolean {
            if (patterns.isEmpty()) return true
            return patterns.any { it.containsMatchIn(ip) }
        }
    }

    /**
     * Result of hunting a single DNS node.
     */
    data class HunterResult(
        val ip: String,
        val isClean: Boolean,
        val isPoisoned: Boolean = false,
        val latencyMs: Long? = null,
        val resolvedIps: List<String> = emptyList(),
        val supportsSecureDns: Boolean = false,
        val error: String? = null,
    )

    /**
     * Parses CIDR notation and generates a sample list of host IPs.
     */
    fun expandCidr(cidr: String, maxHosts: Int = 128): List<String> {
        val parts = cidr.trim().split('/')
        if (parts.size != 2) return emptyList()
        val ipParts = parts[0].split('.').mapNotNull { it.toIntOrNull() }
        if (ipParts.size != 4 || ipParts.any { it !in 0..255 }) return emptyList()
        val prefix = parts[1].toIntOrNull() ?: return emptyList()
        if (prefix !in 16..32) return emptyList()

        val hostBits = 32 - prefix
        val totalHosts = if (hostBits >= 31) 2 else (1 shl hostBits)
        val limit = totalHosts.coerceAtMost(maxHosts)

        val rawBase = ((ipParts[0].toLong() and 0xFF) shl 24) or
            ((ipParts[1].toLong() and 0xFF) shl 16) or
            ((ipParts[2].toLong() and 0xFF) shl 8) or
            (ipParts[3].toLong() and 0xFF)
        val mask = (0xFFFFFFFFL shl hostBits) and 0xFFFFFFFFL
        val network = rawBase and mask

        val ips = mutableListOf<String>()
        val startOffset = if (limit > 2) 1 else 0
        val endOffset = if (limit > 2) limit - 1 else limit

        for (offset in startOffset until endOffset) {
            val cur = network + offset
            val ipStr = "${(cur ushr 24) and 0xFF}.${(cur ushr 16) and 0xFF}.${(cur ushr 8) and 0xFF}.${cur and 0xFF}"
            ips.add(ipStr)
        }
        return ips
    }

    /**
     * Probes a single DNS resolver IP against a target domain.
     */
    suspend fun probeSingle(
        ip: String,
        target: Target,
        customDomain: String = "",
        timeoutMs: Int = 2000,
    ): HunterResult = withContext(Dispatchers.IO) {
        val domain = if (target == Target.CUSTOM) customDomain.trim() else target.domain
        if (domain.isBlank()) {
            return@withContext HunterResult(ip = ip, isClean = false, error = "Empty domain")
        }

        val id = Random.nextInt(1, 65536)
        val query = DnsProbe.buildQuery(id, domain)
        val addr = runCatching { InetAddress.getByName(ip) }.getOrNull()
            ?: return@withContext HunterResult(ip = ip, isClean = false, error = "Invalid IP")

        val recv = DatagramPacket(ByteArray(1024), 1024)
        val startNs = System.nanoTime()

        var rawResponse: ByteArray? = null
        val deadlineMs = System.currentTimeMillis() + timeoutMs
        try {
            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                socket.send(DatagramPacket(query, query.size, addr, 53))
                while (true) {
                    val remaining = (deadlineMs - System.currentTimeMillis()).toInt()
                    if (remaining <= 0) break
                    socket.soTimeout = remaining
                    socket.receive(recv)
                    val pkt = recv.data.copyOf(recv.length)
                    if (pkt.size >= 2) {
                        val respId = ((pkt[0].toInt() and 0xFF) shl 8) or (pkt[1].toInt() and 0xFF)
                        if (respId == id) {
                            rawResponse = pkt
                            break
                        }
                    }
                }
            }
        } catch (_: Exception) {
            // Timeout or network unreachable
        }

        val elapsedMs = (System.nanoTime() - startNs) / 1_000_000
        val resp = rawResponse

        if (resp == null) {
            return@withContext HunterResult(
                ip = ip,
                isClean = false,
                isPoisoned = false,
                latencyMs = elapsedMs,
                error = "Timeout",
            )
        }

        val resolvedIps = DnsProbe.extractARecords(resp, id)
        if (resolvedIps.isEmpty()) {
            return@withContext HunterResult(
                ip = ip,
                isClean = false,
                isPoisoned = false,
                latencyMs = elapsedMs,
                error = "No A records",
            )
        }

        // Check for bogons / Iranian ISP poisoning (10.10.34.34, loopback, private ranges)
        val nonBogonIps = resolvedIps.filterNot { DnsProbe.isBogonOrHijacked(it) }
        val hasPoisonedBogon = resolvedIps.any { DnsProbe.isBogonOrHijacked(it) }

        if (nonBogonIps.isEmpty()) {
            return@withContext HunterResult(
                ip = ip,
                isClean = false,
                isPoisoned = true,
                latencyMs = elapsedMs,
                resolvedIps = resolvedIps,
                error = "Poisoned (ISP block: ${resolvedIps.first()})",
            )
        }

        // Verify authentic signature
        val matchesAuthentic = target == Target.CUSTOM || nonBogonIps.any { target.matchesPattern(it) }
        val isClean = matchesAuthentic && !hasPoisonedBogon

        HunterResult(
            ip = ip,
            isClean = isClean,
            isPoisoned = !matchesAuthentic || hasPoisonedBogon,
            latencyMs = elapsedMs,
            resolvedIps = nonBogonIps,
            error = if (!isClean) "Hijacked/Unverified IP" else null,
        )
    }

    /**
     * Phase 2: Tests if a clean DNS server supports Secure DNS (TCP 443 DoH reachability).
     */
    suspend fun testSecureDns(ip: String, timeoutMs: Int = 1800): Boolean = withContext(Dispatchers.IO) {
        try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(ip, 443), timeoutMs)
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Executes parallel hunting over a stream of IPs using a bounded worker pool.
     */
    fun hunt(
        ips: List<String>,
        target: Target,
        customDomain: String = "",
        concurrency: Int = 32,
    ): Flow<HunterResult> = channelFlow {
        if (ips.isEmpty()) return@channelFlow
        val safeConcurrency = concurrency.coerceIn(1, 64).coerceAtMost(ips.size)
        val nextIdx = java.util.concurrent.atomic.AtomicInteger(0)

        repeat(safeConcurrency) {
            launch {
                while (true) {
                    ensureActive()
                    val i = nextIdx.getAndIncrement()
                    if (i >= ips.size) break
                    val ip = ips[i]
                    var res = probeSingle(ip, target, customDomain)
                    if (res.isClean) {
                        val secure = testSecureDns(ip)
                        if (secure) {
                            res = res.copy(supportsSecureDns = true)
                        }
                    }
                    send(res)
                }
            }
        }
    }
}
