package com.ahoura.asha_scanner_ip.core.net

import java.net.InetSocketAddress
import java.net.Socket
import java.security.cert.X509Certificate
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Low-level TLS helpers. We dial a *specific* IP while presenting a chosen SNI
 * and Host header — this is what lets us evaluate a candidate Cloudflare edge
 * exactly as a proxy client would, and mirrors the prober in the Go original.
 */
object Tls {

    /** Well-known Cloudflare front SNIs to rotate through when none is given. */
    val DEFAULT_SNIS = listOf(
        "speed.cloudflare.com",
        "cloudflare.com",
        "www.cloudflare.com",
        "cp.cloudflare.com",
        "dash.cloudflare.com",
    )

    private val insecureContext: SSLContext by lazy {
        val tm = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        })
        SSLContext.getInstance("TLS").apply { init(null, tm, java.security.SecureRandom()) }
    }

    private val secureContext: SSLContext by lazy {
        SSLContext.getInstance("TLS").apply { init(null, null, null) }
    }

    /**
     * Open a raw TCP connection to [ip]:[port] with the given connect timeout.
     * Caller owns and must close the returned socket.
     */
    fun dial(ip: String, port: Int, connectTimeoutMs: Int): Socket {
        val socket = Socket()
        socket.tcpNoDelay = true
        // Rapid socket teardown without leaving sockets in kernel TIME_WAIT when probing thousands of IPs
        runCatching { socket.setSoLinger(true, 0) }
        // Resolve the literal directly (no DNS lookup) so dialing a scanned IP
        // never touches a resolver — faster and avoids leaking lookups.
        val addr = java.net.InetAddress.getByName(ip)
        socket.connect(InetSocketAddress(addr, port), connectTimeoutMs)
        return socket
    }

    /**
     * Upgrade an already-connected [plain] socket to TLS, presenting [sni] as the
     * SNI server name and completing the handshake within [handshakeTimeoutMs].
     */
    fun handshake(
        plain: Socket,
        ip: String,
        port: Int,
        sni: String,
        alpn: List<String>,
        insecure: Boolean,
        handshakeTimeoutMs: Int,
        antiDpi: com.ahoura.asha_scanner_ip.core.model.AntiDpiConfig? = null,
    ): SSLSocket {
        val targetSocket = if (antiDpi != null && antiDpi.enabled) {
            AntiDpiSocket(plain, antiDpi)
        } else {
            plain
        }
        val hostForVerification = sni.ifBlank { ip }
        val ctx = if (insecure) insecureContext else secureContext
        val ssl = ctx.socketFactory.createSocket(targetSocket, hostForVerification, port, true) as SSLSocket
        ssl.soTimeout = handshakeTimeoutMs
        ssl.useClientMode = true
        val params = ssl.sslParameters
        if (!insecure) {
            params.endpointIdentificationAlgorithm = "HTTPS"
        }
        if (sni.isNotBlank() && !isIpLiteral(sni)) {
            params.serverNames = listOf(SNIHostName(sni))
        }
        val effectiveAlpn = if (antiDpi != null && antiDpi.enabled && antiDpi.alpn.isNotBlank()) {
            antiDpi.alpn.split(',').map { it.trim() }.filter { it.isNotEmpty() }
        } else {
            alpn
        }
        if (effectiveAlpn.isNotEmpty() && android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
            params.applicationProtocols = effectiveAlpn.toTypedArray()
        }
        if (antiDpi != null && antiDpi.enabled && antiDpi.cipherSuites.isNotBlank()) {
            val desired = antiDpi.cipherSuites.split(":", ",").map { it.trim() }.filter { it.isNotEmpty() }
            val supported = ssl.supportedCipherSuites.toSet()
            val matched = desired.filter { supported.contains(it) }
            if (matched.isNotEmpty()) {
                params.cipherSuites = matched.toTypedArray()
            }
        }
        ssl.sslParameters = params
        ssl.startHandshake()
        return ssl
    }

    fun isIpLiteral(s: String): Boolean {
        if (s.isEmpty()) return false
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
            return android.net.InetAddresses.isNumericAddress(s)
        }
        val ipv4Regex = Regex("^((25[0-5]|(2[0-4]|1\\d|[1-9]|)\\d)\\.){3}(25[0-5]|(2[0-4]|1\\d|[1-9]|)\\d)$")
        if (ipv4Regex.matches(s)) return true
        return s.contains(":") && runCatching { java.net.Inet6Address.getByName(s) is java.net.Inet6Address }.getOrDefault(false)
    }

    fun isCloudflareTlsPort(port: Int): Boolean =
        port in listOf(443, 2053, 2083, 2087, 2096, 8443)

    fun isCloudflareHttpPort(port: Int): Boolean =
        port in listOf(80, 8080, 8880, 2052, 2082, 2086, 2095)
}
