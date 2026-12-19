package com.ahoura.asha_scanner_ip.core.vpn

import com.ahoura.asha_scanner_ip.core.parser.ProxyParser
import com.ahoura.asha_scanner_ip.core.parser.ServerIdentity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL

/**
 * Fetches remote V2Ray/Xray/Clash subscription URLs and parses both:
 * 1. The body (Base64-encoded or plain newline share links, Clash/Mihomo YAML, or raw Xray JSON)
 * 2. Standard response headers (`Subscription-Userinfo`, `Profile-Title`, `Profile-Update-Interval`)
 *
 * Includes ZedSecure v3.3 improvements:
 * - Capped streaming body reads (16 MB) to prevent OOM on giant/malformed feeds (`44064c4`).
 * - Multi-User-Agent fallback & extra-protocol merge (`0db646c`, `cffc5ff`) for Iranian panels
 *   that serve different formats/protocols depending on User-Agent.
 */
object SubscriptionFetcher {

    const val MAX_BODY_BYTES = 16 * 1024 * 1024
    const val DEFAULT_USER_AGENT = "v2rayNG/1.9.30"
    private val FALLBACK_USER_AGENTS = listOf(
        "v2rayN/7.10",
        "clash-verge/v2.2.0",
        "SFA/1.12.0",
    )

    data class FetchResult(
        val links: List<String>,
        val headers: SubscriptionHeaders.Parsed,
    )

    private data class RawResponse(
        val body: String,
        val headers: SubscriptionHeaders.Parsed,
    )

    suspend fun fetch(
        url: String,
        socksProxyPort: Int? = null,
        timeoutMs: Int = 15_000,
        userAgent: String? = null,
    ): FetchResult = withContext(Dispatchers.IO) {
        val cleanUrl = url.trim()
        require(cleanUrl.startsWith("http://", ignoreCase = true) || cleanUrl.startsWith("https://", ignoreCase = true)) {
            "Subscription URL must start with http:// or https://"
        }

        val primaryUa = userAgent?.trim()?.takeIf { it.isNotEmpty() } ?: DEFAULT_USER_AGENT

        // Try through active tunnel SOCKS port first if available, then fall back to direct
        val activePort = socksProxyPort?.takeIf { it in 1..65535 }
        val firstResponse = if (activePort != null) {
            runCatching { fetchRaw(cleanUrl, activePort, timeoutMs, primaryUa) }
                .getOrElse { fetchRaw(cleanUrl, null, timeoutMs, primaryUa) }
        } else {
            fetchRaw(cleanUrl, null, timeoutMs, primaryUa)
        }
        val workingSocks = if (activePort != null) {
            // Re-use SOCKS port for fallback UAs only if it worked; fallback quietly to direct otherwise
            activePort
        } else null

        var bestLinks = ProxyParser.extractImportableConfigs(firstResponse.body)
        var bestHeaders = firstResponse.headers
        var answeredUa = primaryUa

        if (bestLinks.isEmpty()) {
            val seenBodies = HashSet<String>().apply { add(firstResponse.body) }
            val fallbacks = (listOf(DEFAULT_USER_AGENT) + FALLBACK_USER_AGENTS)
                .distinct()
                .filterNot { it.equals(primaryUa, ignoreCase = true) }

            for (fallbackUa in fallbacks) {
                val retry = runCatching {
                    fetchRawWithFallback(cleanUrl, workingSocks, timeoutMs, fallbackUa)
                }.getOrNull() ?: continue
                if (!seenBodies.add(retry.body)) continue
                val extracted = ProxyParser.extractImportableConfigs(retry.body)
                if (extracted.isNotEmpty()) {
                    bestLinks = extracted
                    answeredUa = fallbackUa
                    if (!isEmptyHeaders(retry.headers)) bestHeaders = retry.headers
                    break
                }
            }
        } else if (answeredUa.startsWith("v2rayNG/", ignoreCase = true) && userAgent.isNullOrBlank()) {
            // ZedSecure 0db646c idea: some panels omit Hysteria2 / WireGuard when
            // queried as v2rayNG, but include them for Clash/Mihomo. Do a quick
            // secondary probe and merge only newly discovered servers.
            val extraRaw = runCatching {
                fetchRawWithFallback(cleanUrl, workingSocks, timeoutMs.coerceAtMost(6_000), "clash-verge/v2.2.0")
            }.getOrNull()
            if (extraRaw != null && extraRaw.body != firstResponse.body) {
                val extraLinks = ProxyParser.extractImportableConfigs(extraRaw.body)
                if (extraLinks.isNotEmpty()) {
                    val seenIds = bestLinks.mapTo(HashSet()) { ServerIdentity.ofRaw(it).ifBlank { it } }
                    val merged = bestLinks.toMutableList()
                    for (candidate in extraLinks) {
                        val key = ServerIdentity.ofRaw(candidate).ifBlank { candidate }
                        if (seenIds.add(key)) merged += candidate
                    }
                    bestLinks = merged
                }
            }
        }

        FetchResult(links = bestLinks, headers = bestHeaders)
    }

    private fun fetchRawWithFallback(url: String, socksPort: Int?, timeoutMs: Int, ua: String): RawResponse {
        if (socksPort != null) {
            runCatching { fetchRaw(url, socksPort, timeoutMs, ua) }.onSuccess { return it }
        }
        return fetchRaw(url, null, timeoutMs, ua)
    }

    private fun fetchRaw(url: String, socksPort: Int?, timeoutMs: Int, userAgent: String): RawResponse {
        val proxy = if (socksPort != null) {
            Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort))
        } else {
            Proxy.NO_PROXY
        }
        val conn = (URL(url).openConnection(proxy) as HttpURLConnection).apply {
            instanceFollowRedirects = true
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            requestMethod = "GET"
            setRequestProperty("User-Agent", userAgent)
            setRequestProperty("Accept", "*/*")
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code")
            }
            val body = readCappedText(conn.inputStream, MAX_BODY_BYTES)
            val headerMap = LinkedHashMap<String, List<String>>()
            conn.headerFields?.forEach { (k, v) ->
                if (k != null && v != null) headerMap[k] = v
            }
            val parsedHeaders = SubscriptionHeaders.parse(headerMap)
            return RawResponse(body = body, headers = parsedHeaders)
        } finally {
            conn.disconnect()
        }
    }

    private fun isEmptyHeaders(h: SubscriptionHeaders.Parsed): Boolean =
        h.upload == null && h.download == null && h.total == null && h.expireAt == null && h.title == null

    /**
     * Reads UTF-8 text from [input] while enforcing a strict [maxBytes] ceiling
     * so oversized or malicious subscription feeds can never cause an OOM crash.
     */
    internal fun readCappedText(input: InputStream, maxBytes: Int = MAX_BODY_BYTES): String {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(16 * 1024)
        input.use { stream ->
            while (true) {
                val n = stream.read(buf)
                if (n < 0) break
                if (n > maxBytes - out.size()) {
                    throw IOException("Response exceeds ${maxBytes / (1024 * 1024)} MB safety limit")
                }
                out.write(buf, 0, n)
            }
        }
        return out.toByteArray().toString(Charsets.UTF_8)
    }
}
