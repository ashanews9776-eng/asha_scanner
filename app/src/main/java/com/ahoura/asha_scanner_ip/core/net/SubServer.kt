package com.ahoura.asha_scanner_ip.core.net

import android.util.Base64
import com.ahoura.asha_scanner_ip.core.model.ProxyConfig
import com.ahoura.asha_scanner_ip.core.model.ScanResult
import com.ahoura.asha_scanner_ip.core.output.Exporter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.InputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * A tiny, lightweight local HTTP server that serves the current best results
 * as a V2Ray-compatible subscription link (Base64 list).
 * Bound strictly to 127.0.0.1 with session token protection.
 */
class SubServer(private val port: Int = 8081) {
    private var serverSocket: ServerSocket? = null
    private val currentResults = AtomicReference<Pair<List<ScanResult>, ProxyConfig?>>(emptyList<ScanResult>() to null)
    private val running = AtomicBoolean(false)
    val sessionToken: String = UUID.randomUUID().toString().replace("-", "")

    val isListening: Boolean get() = running.get() && serverSocket?.isBound == true

    fun updateResults(results: List<ScanResult>, proxy: ProxyConfig?) {
        currentResults.set(results to proxy)
    }

    suspend fun start() = withContext(Dispatchers.IO) {
        if (!running.compareAndSet(false, true)) return@withContext
        try {
            val sSocket = ServerSocket(port, 50, InetAddress.getByName("127.0.0.1"))
            serverSocket = sSocket
            coroutineScope {
                while (running.get()) {
                    val client = try {
                        sSocket.accept()
                    } catch (_: Exception) {
                        break
                    }
                    launch(Dispatchers.IO) {
                        handleClient(client)
                    }
                }
            }
        } catch (e: Exception) {
            if (running.get()) e.printStackTrace()
        } finally {
            running.set(false)
            runCatching { serverSocket?.close() }
            serverSocket = null
        }
    }

    private fun handleClient(socket: Socket) {
        runCatching {
            socket.use { s ->
                s.soTimeout = 3000
                val (path, isGet) = readRequestLineAndHeaders(s.getInputStream())

                val expectedPath = "/sub/$sessionToken"
                if (!isGet || path != expectedPath) {
                    val notFound = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    val out = s.getOutputStream()
                    out.write(notFound.toByteArray(Charsets.US_ASCII))
                    out.flush()
                    return@use
                }

                val (results, proxy) = currentResults.get()
                val configs = Exporter.configs(results, proxy)
                val base64 = java.util.Base64.getEncoder().encodeToString(configs.toByteArray(Charsets.UTF_8))
                val bodyBytes = base64.toByteArray(Charsets.UTF_8)

                val headers = "HTTP/1.1 200 OK\r\n" +
                        "Content-Type: text/plain; charset=utf-8\r\n" +
                        "Content-Length: ${bodyBytes.size}\r\n" +
                        "Connection: close\r\n" +
                        "\r\n"

                val out = s.getOutputStream()
                out.write(headers.toByteArray(Charsets.US_ASCII))
                out.write(bodyBytes)
                out.flush()
            }
        }
    }

    /**
     * Bounded header reader (up to 4KB) to consume client request line and headers,
     * preventing socket reset (RST) on client disconnect while parsing method and path.
     */
    private fun readRequestLineAndHeaders(input: InputStream): Pair<String?, Boolean> {
        val reader = input.bufferedReader(Charsets.US_ASCII)
        var path: String? = null
        var isGet = false
        var totalBytesRead = 0
        val maxHeaderBytes = 4096

        val requestLine = reader.readLine() ?: return null to false
        totalBytesRead += requestLine.length + 2
        val parts = requestLine.split(" ")
        if (parts.size >= 2) {
            isGet = parts[0].equals("GET", ignoreCase = true)
            path = parts[1]
        }

        while (totalBytesRead < maxHeaderBytes) {
            val line = reader.readLine() ?: break
            totalBytesRead += line.length + 2
            if (line.isEmpty()) break
        }
        return path to isGet
    }

    fun stop() {
        running.set(false)
        runCatching { serverSocket?.close() }
        serverSocket = null
    }

    fun getUrl(): String = "http://127.0.0.1:$port/sub/$sessionToken"
}
