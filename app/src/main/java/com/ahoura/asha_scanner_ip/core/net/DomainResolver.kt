package com.ahoura.asha_scanner_ip.core.net

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Result of resolving a domain's IP addresses and probing their connectivity.
 * Ported and enhanced from Soldier-Client's DomainResolverActivity.
 */
data class ResolvedIp(
    val ip: String,
    val isIpv6: Boolean,
    val latencyMs: Long? = null,
    val isReachable: Boolean = false,
)

data class DomainResolveResult(
    val domain: String,
    val addresses: List<ResolvedIp>,
    val elapsedMs: Long,
    val error: String? = null,
)

object DomainResolver {

    /**
     * Resolves all A (IPv4) and AAAA (IPv6) DNS records for [rawDomain]
     * and performs a concurrent TCP connect probe on port [probePort] to measure latency.
     */
    suspend fun resolve(
        rawDomain: String,
        probePort: Int = 443,
        timeoutMs: Int = 2500,
    ): DomainResolveResult = withContext(Dispatchers.IO) {
        val domain = rawDomain.trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .substringBefore(':')
            .trim()

        if (domain.isBlank()) {
            return@withContext DomainResolveResult(
                domain = rawDomain,
                addresses = emptyList(),
                elapsedMs = 0L,
                error = "Empty domain provided",
            )
        }

        val start = System.currentTimeMillis()
        val inetAddresses = runCatching {
            InetAddress.getAllByName(domain)
        }.getOrElse { err ->
            return@withContext DomainResolveResult(
                domain = domain,
                addresses = emptyList(),
                elapsedMs = System.currentTimeMillis() - start,
                error = err.message ?: "Failed to resolve domain DNS",
            )
        }

        // Test latency concurrently
        val results = coroutineScope {
            inetAddresses.map { addr ->
                async {
                    val ip = addr.hostAddress ?: ""
                    val isV6 = addr is Inet6Address
                    val (reachable, latency) = probeTcp(ip, probePort, timeoutMs)
                    ResolvedIp(
                        ip = ip,
                        isIpv6 = isV6,
                        latencyMs = if (reachable) latency else null,
                        isReachable = reachable,
                    )
                }
            }.awaitAll()
        }

        // Sort: reachable first, then by lowest latency, IPv4 first
        val sorted = results.sortedWith(
            compareByDescending<ResolvedIp> { it.isReachable }
                .thenBy { it.latencyMs ?: Long.MAX_VALUE }
                .thenBy { it.isIpv6 }
        )

        DomainResolveResult(
            domain = domain,
            addresses = sorted,
            elapsedMs = System.currentTimeMillis() - start,
            error = if (sorted.isEmpty()) "No IP records found" else null,
        )
    }

    private fun probeTcp(ip: String, port: Int, timeoutMs: Int): Pair<Boolean, Long> {
        val t0 = System.currentTimeMillis()
        return try {
            Socket().use { socket ->
                socket.tcpNoDelay = true
                socket.soTimeout = timeoutMs
                socket.connect(InetSocketAddress(ip, port), timeoutMs)
                val latency = (System.currentTimeMillis() - t0).coerceAtLeast(1L)
                true to latency
            }
        } catch (_: Exception) {
            false to (System.currentTimeMillis() - t0)
        }
    }
}
