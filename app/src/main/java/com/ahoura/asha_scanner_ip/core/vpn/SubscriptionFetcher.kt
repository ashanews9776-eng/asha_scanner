package com.ahoura.asha_scanner_ip.core.vpn

import com.ahoura.asha_scanner_ip.core.parser.ProxyParser
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL

/**
 * Fetches remote V2Ray/Xray subscription URLs and parses both:
 * 1. The body (Base64-encoded or plain newline share links / raw Xray JSON)
 * 2. Standard response headers (`Subscription-Userinfo`, `Profile-Title`, `Profile-Update-Interval`)
 */
object SubscriptionFetcher {

    data class FetchResult(
        val links: List<String>,
        val headers: SubscriptionHeaders.Parsed,
    )

    suspend fun fetch(
        url: String,
        socksProxyPort: Int? = null,
        timeoutMs: Int = 15_000,
    ): FetchResult = withContext(Dispatchers.IO) {
        val cleanUrl = url.trim()
        require(cleanUrl.startsWith("http://", ignoreCase = true) || cleanUrl.startsWith("https://", ignoreCase = true)) {
            "Subscription URL must start with http:// or https://"
        }

        // Try through active tunnel SOCKS port first if available, then fall back to direct
        if (socksProxyPort != null && socksProxyPort in 1..65535) {
            runCatching { fetchOnce(cleanUrl, socksProxyPort, timeoutMs) }
                .onSuccess { return@withContext it }
        }
        fetchOnce(cleanUrl, null, timeoutMs)
    }

    private fun fetchOnce(url: String, socksPort: Int?, timeoutMs: Int): FetchResult {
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
            setRequestProperty("User-Agent", "v2rayNG/1.9.30 AshaScanner")
            setRequestProperty("Accept", "*/*")
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code")
            }
            val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val headerMap = LinkedHashMap<String, List<String>>()
            conn.headerFields?.forEach { (k, v) ->
                if (k != null && v != null) headerMap[k] = v
            }
            val parsedHeaders = SubscriptionHeaders.parse(headerMap)
            val links = ProxyParser.extractImportableConfigs(body)
            return FetchResult(links = links, headers = parsedHeaders)
        } finally {
            conn.disconnect()
        }
    }
}
