package com.ahoura.asha_scanner_ip.core.validator

import android.content.Context
import android.util.Log
import com.ahoura.asha_scanner_ip.core.guard.ConnectionLog
import com.ahoura.asha_scanner_ip.core.guard.LogRedactor
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Manages the standalone native xray executable (libxray.so) for custom proxy profiles
 * (VLESS, Trojan, StormDNS, CottenDNS).
 */
object XrayProcessManager {

    private const val TAG = "XrayProcessManager"
    const val DEFAULT_SOCKS_PORT = 10808
    const val DEFAULT_HTTP_PORT = 10809

    private val running = AtomicBoolean(false)

    @Volatile
    private var process: Process? = null

    @Volatile
    private var logThread: Thread? = null

    @Volatile
    private var appContext: Context? = null

    /** See AetherCliProcessManager: lets stop() cancel a start without sharing its lock. */
    private val stopSeq = java.util.concurrent.atomic.AtomicInteger(0)

    @Volatile
    private var stoppingProcess: Process? = null

    @Volatile
    private var activeConfig: File? = null

    @Volatile
    var lastError: String = ""
        private set

    /** Last lines the core printed — the actual reason it refuses a config. */
    private val recentOutput = ArrayDeque<String>()

    private fun noteOutput(line: String) {
        synchronized(recentOutput) {
            recentOutput.addLast(line)
            while (recentOutput.size > 8) recentOutput.removeFirst()
        }
    }

    private fun recentOutputText(): String =
        synchronized(recentOutput) { recentOutput.joinToString(" | ").take(400) }

    val isRunning: Boolean
        get() = running.get() && process?.isAlive == true

    private fun binary(context: Context): File =
        File(context.applicationInfo.nativeLibraryDir, "libxray.so")

    /**
     * Unpacks geoip.dat and geosite.dat into the files directory if needed.
     */
    fun unpackGeoAssets(context: Context) {
        val dir = context.filesDir
        val stamp = File(dir, "geo-version-xray")
        val version = runCatching {
            @Suppress("DEPRECATION")
            context.packageManager.getPackageInfo(context.packageName, 0).versionCode.toString()
        }.getOrDefault("0")
        val current = runCatching { stamp.readText().trim() }.getOrDefault("")
        val geosite = File(dir, "geosite.dat")
        val geoip = File(dir, "geoip.dat")

        if (current == version && geosite.exists() && geosite.length() > 0L && geoip.exists() && geoip.length() > 0L) {
            return
        }

        listOf("geoip.dat", "geosite.dat").forEach { name ->
            val target = File(dir, name)
            val tmp = File(dir, "$name.tmp")
            runCatching {
                context.assets.open(name).use { input ->
                    tmp.outputStream().use { output -> input.copyTo(output) }
                }
                if (tmp.length() > 0L) {
                    if (target.exists()) target.delete()
                    tmp.renameTo(target)
                } else {
                    tmp.delete()
                }
            }
        }
        runCatching { stamp.writeText(version) }
    }

    /**
     * Starts xray with the given JSON configuration.
     */
    @Synchronized
    fun start(context: Context, configJson: String, socksPort: Int = DEFAULT_SOCKS_PORT): Boolean {
        stop()
        awaitPreviousExit()
        val mySeq = stopSeq.get()
        appContext = context.applicationContext
        synchronized(recentOutput) { recentOutput.clear() }
        unpackGeoAssets(context)

        val bin = binary(context)
        if (!bin.exists()) {
            lastError = "xray binary missing at ${bin.absolutePath}"
            Log.e(TAG, lastError)
            ConnectionLog.record("$TAG binary missing")
            return false
        }
        if (!bin.canExecute()) {
            runCatching { bin.setExecutable(true) }
        }

        // One file per start, so the previous session's reaper deleting ITS
        // config can never remove the one this start just wrote.
        runCatching { File(context.filesDir, "xray_custom.json").delete() } // pre-fix name
        val configFile = File(context.filesDir, "xray_custom_$mySeq.json")
        activeConfig = configFile
        try {
            configFile.writeText(configJson)
        } catch (e: Exception) {
            lastError = "Failed to write config file: ${e.message}"
            Log.e(TAG, lastError, e)
            return false
        }

        val builder = ProcessBuilder(bin.absolutePath, "run", "-c", configFile.absolutePath)
        builder.directory(context.filesDir)
        builder.redirectErrorStream(true)
        builder.environment()["HOME"] = context.filesDir.absolutePath
        builder.environment()["xray.location.asset"] = context.filesDir.absolutePath
        builder.environment()["XRAY_LOCATION_ASSET"] = context.filesDir.absolutePath
        com.ahoura.asha_scanner_ip.core.guard.AndroidCaCerts.applyToProcessEnv(builder.environment(), context)

        val proc = try {
            builder.start()
        } catch (e: Exception) {
            lastError = "Could not start xray: ${e.message}"
            Log.e(TAG, lastError, e)
            runCatching { configFile.delete() }
            return false
        }

        process = proc
        running.set(true)
        if (stopSeq.get() != mySeq) {
            stop()
            lastError = "xray start cancelled"
            return false
        }

        logThread = Thread({
            try {
                BufferedReader(InputStreamReader(proc.inputStream)).forEachLine { line ->
                    if (line.isNotBlank() && !isNoise(line)) {
                        val redacted = LogRedactor.redact(line)
                        Log.d(TAG, redacted)
                        noteOutput(redacted)
                        ConnectionLog.record("$TAG $redacted")
                    }
                }
            } catch (_: Exception) {
            }
        }, "xray-log").apply { isDaemon = true }.also { it.start() }

        // Wait up to 8 seconds for the SOCKS port to accept
        val deadline = System.currentTimeMillis() + 8_000L
        var accepts = false
        while (System.currentTimeMillis() < deadline) {
            if (stopSeq.get() != mySeq) {
                lastError = "xray start cancelled"
                return false
            }
            if (!proc.isAlive) {
                runCatching { logThread?.join(800) }
                lastError = "xray exited: ${recentOutputText()}"
                running.set(false)
                runCatching { configFile.delete() }
                return false
            }
            if (portAccepts(socksPort, 200)) {
                accepts = true
                break
            }
            Thread.sleep(100)
        }

        if (!accepts) {
            runCatching { logThread?.join(800) }
            lastError = "xray SOCKS port $socksPort failed to respond: ${recentOutputText()}"
            stop()
            return false
        }

        return true
    }

    private fun isNoise(line: String): Boolean =
        line.contains("is deprecated, not recommended") ||
            line.contains("deprecated, will be removed soon") ||
            line.contains("Reading config")

    private fun portAccepts(port: Int, timeoutMs: Int): Boolean = try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress("127.0.0.1", port), timeoutMs)
            true
        }
    } catch (_: Exception) {
        false
    }

    /** Non-blocking and lock-free: safe to call from the main thread. */
    fun stop() {
        stopSeq.incrementAndGet()
        running.set(false)
        val proc = process
        process = null
        logThread = null
        val config = activeConfig
        activeConfig = null
        if (proc != null) {
            stoppingProcess = proc
            runCatching { proc.destroy() }
        }
        Thread({
            try {
                if (proc != null && !proc.waitFor(2, TimeUnit.SECONDS)) proc.destroyForcibly()
            } catch (_: Exception) {
            }
            // The config holds the user's credentials; delete it once the
            // process can no longer need it.
            runCatching { config?.delete() }
        }, "xray-stop").apply { isDaemon = true }.start()
    }

    private fun awaitPreviousExit() {
        val prev = stoppingProcess ?: return
        try {
            if (!prev.waitFor(2, TimeUnit.SECONDS)) {
                prev.destroyForcibly()
                prev.waitFor(1, TimeUnit.SECONDS)
            }
        } catch (_: Exception) {
        }
        if (stoppingProcess === prev) stoppingProcess = null
    }
}
