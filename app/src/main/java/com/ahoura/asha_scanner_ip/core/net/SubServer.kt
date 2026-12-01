package com.ahoura.asha_scanner_ip.core.net

import android.util.Base64
import com.ahoura.asha_scanner_ip.core.model.ProxyConfig
import com.ahoura.asha_scanner_ip.core.model.ScanResult
import com.ahoura.asha_scanner_ip.core.output.Exporter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.net.SocketException
import java.util.concurrent.atomic.AtomicReference

/**
 * A tiny, lightweight local HTTP server that serves the current best results
 * as a V2Ray-compatible subscription link (Base64 list).
 * Bound strictly to loopback (127.0.0.1) so proxy credentials are never exposed on LAN.
 */
class SubServer(private val port: Int = 8081) {
    private var serverSocket: ServerSocket? = null
    private val currentResults = AtomicReference<Pair<List<ScanResult>, ProxyConfig?>>(emptyList<ScanResult>() to null)
    @Volatile
    private var running = false

    val isListening: Boolean get() = running && serverSocket?.isBound == true

    fun updateResults(results: List<ScanResult>, proxy: ProxyConfig?) {
        currentResults.set(results to proxy)
    }

    suspend fun start() = withContext(Dispatchers.IO) {
        if (running) return@withContext
        try {
            serverSocket = ServerSocket(port, 16, InetAddress.getByName("127.0.0.1"))
            running = true
            while (running) {
                val client = try {
                    serverSocket?.accept() ?: break
                } catch (_: SocketException) {
                    break
                }
                runCatching {
                    client.use { socket ->
                        socket.soTimeout = 3_000
                        // Drain HTTP request headers so clients don't hit connection reset on read
                        val reader = BufferedReader(InputStreamReader(socket.getInputStream()))
                        var lineCount = 0
                        while (lineCount < 64) {
                            val line = reader.readLine() ?: break
                            if (line.isEmpty()) break
                            lineCount++
                        }

                        val (results, proxy) = currentResults.get()
                        val configs = Exporter.configs(results, proxy)
                        val bodyBytes = Base64.encodeToString(
                            configs.toByteArray(Charsets.UTF_8),
                            Base64.NO_WRAP,
                        ).toByteArray(Charsets.UTF_8)

                        val headers = ("HTTP/1.1 200 OK\r\n" +
                            "Content-Type: text/plain; charset=utf-8\r\n" +
                            "Content-Length: ${bodyBytes.size}\r\n" +
                            "Connection: close\r\n" +
                            "\r\n").toByteArray(Charsets.US_ASCII)

                        val out = socket.getOutputStream()
                        out.write(headers)
                        out.write(bodyBytes)
                        out.flush()
                    }
                }
            }
        } catch (_: Exception) {
            // Stop cleanly on bind/socket errors
        } finally {
            running = false
            runCatching { serverSocket?.close() }
            serverSocket = null
        }
    }

    fun stop() {
        running = false
        runCatching { serverSocket?.close() }
        serverSocket = null
    }

    fun getUrl(): String = "http://127.0.0.1:$port/sub"
}
