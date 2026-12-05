package com.ahoura.asha_scanner_ip

import com.ahoura.asha_scanner_ip.core.net.SubServer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL

class SubServerTest {

    private val testPort = 18099
    private lateinit var server: SubServer
    private var serverJob: Job? = null

    @Before
    fun setUp() = runBlocking {
        server = SubServer(testPort)
        serverJob = CoroutineScope(Dispatchers.IO).launch {
            server.start()
        }
        // Give server a moment to bind
        var waited = 0
        while (!server.isListening && waited < 20) {
            delay(50)
            waited++
        }
    }

    @After
    fun tearDown() {
        server.stop()
        serverJob?.cancel()
    }

    @Test
    fun testServerBindsToLoopback() {
        assertTrue("SubServer should be listening on port $testPort", server.isListening)
        val url = server.getUrl()
        assertTrue("URL must point to 127.0.0.1", url.startsWith("http://127.0.0.1:$testPort/sub/"))
    }

    @Test
    fun testTokenEnforcementReturns404ForWrongPath() {
        val conn = URL("http://127.0.0.1:$testPort/invalid/path").openConnection() as HttpURLConnection
        conn.requestMethod = "GET"
        conn.connectTimeout = 3000
        conn.readTimeout = 3000
        try {
            val responseCode = conn.responseCode
            assertEquals(404, responseCode)
        } finally {
            conn.disconnect()
        }
    }

    @Test
    fun testTokenEnforcementReturns200WithContentLength() {
        val urlStr = server.getUrl()
        val conn = URL(urlStr).openConnection() as HttpURLConnection
        conn.requestMethod = "GET"
        conn.connectTimeout = 3000
        conn.readTimeout = 3000
        try {
            val responseCode = conn.responseCode
            assertEquals(200, responseCode)
            val contentLength = conn.contentLength
            val body = conn.inputStream.bufferedReader().use { it.readText() }
            assertEquals("Content-Length must match UTF-8 bytes size", body.toByteArray(Charsets.UTF_8).size, contentLength)
        } finally {
            conn.disconnect()
        }
    }
}
