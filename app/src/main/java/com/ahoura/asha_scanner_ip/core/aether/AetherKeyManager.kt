package com.ahoura.asha_scanner_ip.core.aether

import android.content.Context
import android.util.Log
import com.ahoura.asha_scanner_ip.core.guard.AshaCarrier
import com.ahoura.asha_scanner_ip.core.guard.ConnectionLog
import com.ahoura.asha_scanner_ip.core.guard.CoreConfig
import com.ahoura.asha_scanner_ip.core.guard.IdentityProvisioner
import com.ahoura.asha_scanner_ip.core.guard.ShardManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Information regarding a provisioned Cloudflare WARP cryptographic identity file.
 */
data class AetherKeyInfo(
    val type: String,
    val fileName: String,
    val isPresent: Boolean,
    val deviceId: String = "",
    val ipv4: String = "",
    val ipv6: String = "",
)

/**
 * Manages Cloudflare WARP identities for the bundled Aether CLI (v2.5.0).
 *
 * Automatically detects, verifies, provisions, and renews WARP credentials
 * (WireGuard, MASQUE, WARP-in-WARP, MASQUE-in-MASQUE, WireGuard-over-MASQUE)
 * using the bundled Aether CLI engine with anti-censorship parameters
 * (ClientHello fragmentation, Chrome TLS cipher suites, and ECH auto).
 */
object AetherKeyManager {

    private const val TAG = "AetherKeyManager"
    private const val BINARY_NAME = AetherCliProcessManager.BINARY_NAME

    // Canonical identity filenames used by Aether (unchanged in v2.5.0)
    const val FILE_WG_PRIMARY = "aether.toml"
    const val FILE_WG_SECONDARY = "aether-secondary.toml"
    const val FILE_MASQUE_PRIMARY = "aether-masque.toml"
    const val FILE_MASQUE_SECONDARY = "aether-masque-secondary.toml"
    const val FILE_WOM_INNER = "aether-masque-gool.toml"

    private val registrationLock = ReentrantLock()

    @Volatile
    var lastError: String = ""
        private set

    private fun binary(context: Context): File =
        File(context.applicationInfo.nativeLibraryDir, BINARY_NAME)

    /**
     * Reads and parses a TOML identity file.
     * Rejects empty-cert placeholder MASQUE files so broken identities are re-provisioned.
     */
    fun parseIdentity(file: File): AetherKeyInfo? {
        if (!file.exists() || !file.canRead() || file.length() < 20) return null
        return try {
            val text = file.readText()
            // A MASQUE identity without a real PEM certificate & private key is unusable.
            if (file.name.contains("masque", ignoreCase = true) && !file.name.contains("gool", ignoreCase = true)) {
                if (text.contains("cert_pem = \"\"") ||
                    !text.contains("BEGIN CERTIFICATE") ||
                    !text.contains("BEGIN PRIVATE KEY")
                ) {
                    return null
                }
            }
            var deviceId = ""
            var ipv4 = ""
            var ipv6 = ""

            text.lines().forEach { rawLine ->
                val line = rawLine.trim()
                when {
                    line.startsWith("device_id") -> {
                        deviceId = line.substringAfter("=").trim().trim('"', '\'')
                    }
                    line.startsWith("ipv4") -> {
                        ipv4 = line.substringAfter("=").trim().trim('"', '\'')
                    }
                    line.startsWith("ipv6") -> {
                        ipv6 = line.substringAfter("=").trim().trim('"', '\'')
                    }
                }
            }

            if (deviceId.isNotBlank()) {
                AetherKeyInfo(
                    type = file.name,
                    fileName = file.name,
                    isPresent = true,
                    deviceId = deviceId,
                    ipv4 = ipv4,
                    ipv6 = ipv6,
                )
            } else {
                null
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed to parse identity file ${file.name}: ${e.message}")
            null
        }
    }

    /**
     * Migrates all legacy `uac-pow*.toml` identities created by v0.9.0 / old JNI core
     * to canonical `aether*.toml` paths used by `libaether_cli.so` (Aether v2.5.0).
     * Never overwrites an already-valid `aether*.toml` file.
     */
    fun migrateLegacyIdentities(context: Context) {
        val pairs = listOf(
            "uac-pow.toml" to FILE_WG_PRIMARY,
            "uac-pow-secondary.toml" to FILE_WG_SECONDARY,
            "uac-pow-masque.toml" to FILE_MASQUE_PRIMARY,
            "uac-pow-masque-secondary.toml" to FILE_MASQUE_SECONDARY,
            "uac-pow-masque-gool.toml" to FILE_WOM_INNER,
        )
        for ((legacyName, canonicalName) in pairs) {
            val dst = File(context.filesDir, canonicalName)
            if (parseIdentity(dst) != null) continue
            val src = File(context.filesDir, legacyName)
            if (!src.exists()) continue
            // Validate legacy file using canonical filename rules (so masque cert check runs)
            val validLegacy = runCatching {
                val text = src.readText()
                if (canonicalName.contains("masque", ignoreCase = true) && !canonicalName.contains("gool", ignoreCase = true)) {
                    text.contains("BEGIN CERTIFICATE") && text.contains("BEGIN PRIVATE KEY") && text.contains("device_id")
                } else {
                    (text.contains("wg_private_key") || text.contains("private_key")) && text.contains("device_id")
                }
            }.getOrDefault(false)
            if (validLegacy) {
                runCatching {
                    src.copyTo(dst, overwrite = true)
                    ConnectionLog.record("$TAG: migrated legacy $legacyName -> $canonicalName")
                }
            }
        }
    }

    /**
     * Returns the required identity files for a given protocol.
     */
    fun requiredFilesForProtocol(protocol: String): List<String> = when (protocol.trim().lowercase()) {
        "wireguard", "wg" -> listOf(FILE_WG_PRIMARY)
        "masque" -> listOf(FILE_MASQUE_PRIMARY)
        "gool", "warp-in-warp", "wiw" -> listOf(FILE_WG_PRIMARY, FILE_WG_SECONDARY)
        "mim", "masque-in-masque" -> listOf(FILE_MASQUE_PRIMARY, FILE_MASQUE_SECONDARY)
        "wom", "wg-over-masque" -> listOf(FILE_MASQUE_PRIMARY, FILE_WOM_INNER)
        else -> listOf(FILE_WG_PRIMARY)
    }

    /**
     * Checks if valid identity files exist for the specified protocol.
     */
    fun hasKeysFor(context: Context, protocol: String): Boolean {
        val files = requiredFilesForProtocol(protocol)
        return files.all { fileName ->
            val file = File(context.filesDir, fileName)
            parseIdentity(file) != null
        }
    }

    /**
     * Returns status for all 5 Cloudflare WARP key types.
     */
    fun getAllKeysStatus(context: Context): List<AetherKeyInfo> {
        val defs = listOf(
            "WireGuard" to FILE_WG_PRIMARY,
            "WireGuard Inner" to FILE_WG_SECONDARY,
            "MASQUE" to FILE_MASQUE_PRIMARY,
            "MASQUE Inner" to FILE_MASQUE_SECONDARY,
            "WOM (WireGuard over MASQUE)" to FILE_WOM_INNER,
        )

        return defs.map { (label, fileName) ->
            val file = File(context.filesDir, fileName)
            val parsed = parseIdentity(file)
            parsed?.copy(type = label) ?: AetherKeyInfo(
                type = label,
                fileName = fileName,
                isPresent = false,
            )
        }
    }

    /**
     * Maps protocol string to Aether CLI --register target.
     */
    private fun registerTargetForProtocol(protocol: String): String = when (protocol.trim().lowercase()) {
        "wireguard", "wg" -> "wg"
        "masque" -> "masque"
        "gool", "warp-in-warp", "wiw" -> "gool-classic"
        "mim", "masque-in-masque" -> "mim"
        "wom", "wg-over-masque" -> "gool"
        else -> "all"
    }

    /**
     * Blocking variant of [ensureKeysFor] for VPN worker threads.
     * Migrates legacy `uac-pow*.toml` identities first, removes broken/placeholder files,
     * and provisions fresh keys via the carrier-aware direct + SHARD fallback ladder
     * (tearing down SHARD cleanly once keys are written so the live tunnel dials direct).
     */
    fun ensureKeysBlocking(
        context: Context,
        protocol: String,
        onProgress: (String) -> Unit = {},
    ): Boolean {
        migrateLegacyIdentities(context)
        if (hasKeysFor(context, protocol)) {
            Log.d(TAG, "WARP keys for $protocol already present and verified")
            return true
        }

        // Remove only broken/placeholder files required for this protocol so `--register`
        // can replace them (the Aether CLI skips any file already present on disk).
        requiredFilesForProtocol(protocol).forEach { fileName ->
            val f = File(context.filesDir, fileName)
            if (f.exists() && parseIdentity(f) == null) {
                runCatching { f.delete() }
            }
        }

        val target = registerTargetForProtocol(protocol)
        Log.i(TAG, "WARP keys missing for $protocol, auto-provisioning target '$target'…")
        onProgress("Acquiring Cloudflare credentials ($protocol)…")
        return registerKeys(context, target, onProgress)
    }

    /**
     * Automatically ensures required keys for [protocol] exist and are valid.
     * If missing or placeholder/corrupt, clears broken target files (since aether --register
     * skips existing files) and provisions fresh keys via direct + fallback ladder.
     */
    suspend fun ensureKeysFor(
        context: Context,
        protocol: String,
        onProgress: (String) -> Unit = {},
    ): Boolean = withContext(Dispatchers.IO) {
        ensureKeysBlocking(context, protocol, onProgress)
    }

    /**
     * Renews all 5 Cloudflare WARP identities in one unified operation.
     * Moves existing files aside first (restoring valid backups if renewal fails)
     * because `aether --register` refuses to overwrite existing files.
     */
    suspend fun renewAllKeys(
        context: Context,
        onProgress: (String) -> Unit = {},
    ): Boolean = withContext(Dispatchers.IO) {
        onProgress("Renewing all Cloudflare credentials…")
        val identityNames = listOf(
            FILE_WG_PRIMARY,
            FILE_WG_SECONDARY,
            FILE_MASQUE_PRIMARY,
            FILE_MASQUE_SECONDARY,
            FILE_WOM_INNER,
        )
        val backups = mutableListOf<Pair<File, File>>()
        identityNames.forEach { name ->
            val original = File(context.filesDir, name)
            if (original.exists()) {
                val backup = File(context.cacheDir, "$name.bak")
                runCatching {
                    original.copyTo(backup, overwrite = true)
                    if (original.delete()) backups += (original to backup)
                }
            }
        }

        val ok = registerKeys(context, "all", onProgress)
        // Per identity, success or not: a renewal can count as successful with
        // only some of the five files re-issued, and deleting every backup
        // then threw away the still-valid identities that were not renewed.
        // Anything the registration did not replace with a valid identity gets
        // its previous version back.
        backups.forEach { (orig, bak) ->
            if (parseIdentity(orig) == null && bak.exists() && parseIdentity(bak) != null) {
                runCatching { bak.copyTo(orig, overwrite = true) }
            }
            runCatching { bak.delete() }
        }
        ok
    }

    internal data class RegistrationAttempt(
        val label: String,
        val args: List<String>,
        val timeoutSecs: Long = 30L,
        val upstreamProxy: String? = null,
    )

    internal fun parseApiAddressArg(rawCleanIp: String?): Pair<String, Boolean>? {
        val raw = rawCleanIp?.trim().orEmpty()
        if (raw.isEmpty() || !CoreConfig.isWarpEndpoint(raw)) return null
        val (host, port, isIpv6) = CoreConfig.splitHostPort(raw) ?: return null
        // WARP API speaks HTTPS on 443; strip WireGuard UDP ports (e.g. 2408).
        val effectivePort = if (port != null && port != 2408 && port != 443) port else null
        val formatted = when {
            isIpv6 && effectivePort != null -> "[$host]:$effectivePort"
            isIpv6 -> "[$host]"
            effectivePort != null -> "$host:$effectivePort"
            else -> host
        }
        return formatted to isIpv6
    }

    internal fun buildDirectAttemptArgs(
        kind: String,
        preferFragment: Boolean,
        apiAddress: String? = null,
        apiIpv6: Boolean = false,
        useEchAuto: Boolean = false,
    ): List<String> {
        val args = mutableListOf(
            "--register", kind,
            if (apiIpv6) "-6" else "-4",
            "--tls-ciphers", "ALL:!aPSK:!ECDSA+SHA1:!3DES",
            "--tls-groups", "X25519MLKEM768:X25519:P-256:P-384",
            "--tls-sigalgs", "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512",
            "--log-level", "info",
        )
        if (preferFragment) {
            args.addAll(listOf("--fragment", "--fragment-size", "10-30", "--fragment-delay", "10-50"))
        }
        // Only pass `--api-address` WITHOUT `--api-sni`/`--api-host` so Aether keeps its
        // built-in multi-domain fallback (api.devices.cloudflare.com -> api.cloudflareclient.com).
        if (!apiAddress.isNullOrBlank()) {
            args.addAll(listOf("--api-address", apiAddress))
        }
        if (useEchAuto) {
            args.addAll(listOf(
                "--ech", "auto",
                "--ech-dns", "udp://1.1.1.1",
                "--ech-domain", "cloudflare-ech.com",
            ))
        }
        return args
    }

    internal fun buildRegistrationLadder(
        kind: String,
        cleanIp: String?,
        isMci: Boolean,
    ): List<RegistrationAttempt> {
        val primaryFragment = !isMci
        val parsedClean = parseApiAddressArg(cleanIp)
        val attempts = mutableListOf<RegistrationAttempt>()
        val seenArgs = LinkedHashSet<List<String>>()

        fun addAttempt(label: String, args: List<String>, timeoutSecs: Long = 30L) {
            if (seenArgs.add(args)) {
                attempts += RegistrationAttempt(label = label, args = args, timeoutSecs = timeoutSecs)
            }
        }

        // 1. Carrier-matched multi-domain attempt (pinned to clean WARP edge IP if available)
        if (parsedClean != null) {
            val (addr, ipv6) = parsedClean
            addAttempt(
                label = "clean-ip multi-domain (${if (primaryFragment) "fragment" else "plain"})",
                args = buildDirectAttemptArgs(kind, preferFragment = primaryFragment, apiAddress = addr, apiIpv6 = ipv6),
                timeoutSecs = 30L,
            )
        }

        // 2. Direct multi-domain auto resolution without pinned clean IP (recovers from stale/blocked clean_ip)
        addAttempt(
            label = "direct multi-domain (${if (primaryFragment) "fragment" else "plain"})",
            args = buildDirectAttemptArgs(kind, preferFragment = primaryFragment),
            timeoutSecs = 30L,
        )

        // 3. Alternate ClientHello fragmentation polarity (handles misdetected Wi-Fi/hotspot carriers)
        addAttempt(
            label = "direct multi-domain (${if (!primaryFragment) "fragment" else "plain"})",
            args = buildDirectAttemptArgs(kind, preferFragment = !primaryFragment),
            timeoutSecs = 25L,
        )

        // 4. Encrypted Client Hello (ECH auto via valid udp://1.1.1.1 URL scheme)
        addAttempt(
            label = "ech-auto fallback",
            args = buildDirectAttemptArgs(kind, preferFragment = true, useEchAuto = true),
            timeoutSecs = 25L,
        )

        return attempts
    }

    internal fun stripInheritedAetherEnv(env: MutableMap<String, String>) {
        // Mirror Veloce's clean process environment: remove leaked AETHER_* overrides,
        // inherited proxy env vars, and RUST_LOG so every Aether launch is deterministic.
        val blocked = setOf(
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "SOCKS_PROXY",
            "NO_PROXY",
            "RUST_LOG",
        )
        env.keys.removeAll { key ->
            val upper = key.uppercase()
            upper.startsWith("AETHER_") || upper in blocked
        }
    }

    internal fun sanitizeProcessEnvironment(env: MutableMap<String, String>, context: Context) {
        stripInheritedAetherEnv(env)
        env["HOME"] = context.filesDir.absolutePath
        env["TMPDIR"] = context.cacheDir.absolutePath
        env["AETHER_CONFIG"] = File(context.filesDir, FILE_WG_PRIMARY).absolutePath
        env["AETHER_MASQUE_CONFIG"] = File(context.filesDir, FILE_MASQUE_PRIMARY).absolutePath
        env["AETHER_WG_CONFIG"] = File(context.filesDir, FILE_WG_PRIMARY).absolutePath
        // v2.5: where `--handshake-via <CC>` finds its Psiphon helper
        // (libpsiphon.so). Android only executes files from nativeLibraryDir.
        env["AETHER_NATIVE_LIB_DIR"] = context.applicationInfo.nativeLibraryDir
        com.ahoura.asha_scanner_ip.core.guard.AndroidCaCerts.applyToProcessEnv(env, context)
    }

    /**
     * Executes Aether CLI registration across a resilient fallback ladder.
     */
    private fun registerKeys(
        context: Context,
        kind: String,
        onProgress: (String) -> Unit,
    ): Boolean = registrationLock.withLock {
        lastError = ""
        val bin = binary(context)
        if (!bin.exists() || !bin.canExecute()) {
            val err = "Aether binary missing or not executable at ${bin.absolutePath}"
            lastError = err
            Log.e(TAG, err)
            ConnectionLog.record("$TAG: $err")
            onProgress("Aether binary missing or not executable")
            return false
        }

        val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
        val storedClean = prefs.getString("clean_ip", null)?.trim()
        val isMci = AshaCarrier.isMci(context)
        val ladder = buildRegistrationLadder(kind = kind, cleanIp = storedClean, isMci = isMci)

        var lastExitCode = -1
        var lastErrLine = ""
        var timedOutCount = 0

        for ((idx, attempt) in ladder.withIndex()) {
            if (idx > 0) {
                ConnectionLog.record("$TAG: retrying via ${attempt.label}")
            }
            val result = runRegisterAttempt(context, bin, attempt, kind, onProgress)
            if (result.succeeded) return true
            lastExitCode = result.exitCode
            if (result.lastErr.isNotBlank()) lastErrLine = result.lastErr
            if (result.timedOut) timedOutCount++
        }

        // Last resort when direct API is censored/filtered: provision through SHARD SOCKS proxy
        val shardAlreadyUp = ShardManager.isRunning
        val shardListener = IdentityProvisioner.ensureShardListener(context)
        if (shardListener != null) {
            try {
                ConnectionLog.record("$TAG: retrying via SHARD upstream socks5h://$shardListener")
                val upstreamAttempt = RegistrationAttempt(
                    label = "SHARD upstream fallback",
                    args = listOf(
                        "--register", kind,
                        "--upstream", "socks5h://$shardListener",
                        "--log-level", "info",
                    ),
                    timeoutSecs = 45L,
                )
                val result = runRegisterAttempt(context, bin, upstreamAttempt, kind, onProgress)
                if (result.succeeded) return true
                lastExitCode = result.exitCode
                if (result.lastErr.isNotBlank()) lastErrLine = result.lastErr
                if (result.timedOut) timedOutCount++
            } finally {
                IdentityProvisioner.releaseShardListener(startedOurselves = !shardAlreadyUp)
            }
        }

        val finalMsg = when {
            lastErrLine.isNotBlank() -> {
                lastError = lastErrLine
                "Key registration failed: ${lastErrLine.take(65)}"
            }
            timedOutCount >= ladder.size -> {
                lastError = "Registration timed out across ${ladder.size} direct routes"
                "Registration process timed out"
            }
            else -> {
                lastError = "Cloudflare API unreachable (exit code: $lastExitCode)"
                lastError
            }
        }
        onProgress(finalMsg)
        false
    }

    private data class AttemptOutcome(
        val succeeded: Boolean,
        val timedOut: Boolean = false,
        val exitCode: Int = -1,
        val lastErr: String = "",
    )

    private fun runRegisterAttempt(
        context: Context,
        bin: File,
        attempt: RegistrationAttempt,
        kind: String,
        onProgress: (String) -> Unit,
    ): AttemptOutcome {
        val fullArgs = listOf(bin.absolutePath) + attempt.args
        Log.i(TAG, "Registration [${attempt.label}]: ${fullArgs.joinToString(" ")}")
        ConnectionLog.record("$TAG: Starting registration for '$kind' [${attempt.label}]")

        val builder = ProcessBuilder(fullArgs)
        builder.directory(context.filesDir)
        builder.redirectErrorStream(true)
        sanitizeProcessEnvironment(builder.environment(), context)

        val proc = try {
            builder.start().apply {
                // Close stdin immediately so the CLI cannot hang on interactive prompts
                runCatching { outputStream.close() }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start Aether registration: ${e.message}", e)
            return AttemptOutcome(succeeded = false, lastErr = e.message ?: "exec failed")
        }

        var successSeen = false
        var lastErr = ""
        val readerThread = Thread({
            try {
                BufferedReader(InputStreamReader(proc.inputStream)).forEachLine { line ->
                    if (line.isNotBlank()) {
                        Log.d(TAG, line)
                        ConnectionLog.record("$TAG $line")
                        if (line.contains("identities ready") || line.contains("identity ready")) {
                            successSeen = true
                        }
                        if (line.contains("Error", ignoreCase = false) ||
                            line.contains("error:", ignoreCase = true) ||
                            line.contains("failed", ignoreCase = true) ||
                            line.contains("refused", ignoreCase = true) ||
                            line.contains("could not reach", ignoreCase = true) ||
                            line.contains("no way to the api", ignoreCase = true)
                        ) {
                            lastErr = line
                        }
                        when {
                            line.contains("enrolling MASQUE key") -> onProgress("Enrolling MASQUE certificate…")
                            line.contains("provisioning dedicated wireguard") -> onProgress("Provisioning dedicated WireGuard identity…")
                            line.contains("warp enabled for device") -> onProgress("Enabling WARP service on device…")
                            line.contains("wireguard identity ready") -> onProgress("WireGuard identity ready ✓")
                            line.contains("masque identity ready") -> onProgress("MASQUE identity ready ✓")
                            line.contains("gool identity ready") -> onProgress("WireGuard-over-MASQUE identity ready ✓")
                            line.contains("identities ready") -> onProgress("Cloudflare WARP identities ready ✓")
                        }
                    }
                }
            } catch (_: Exception) {}
        }, "aether-reg-reader").apply {
            isDaemon = true
            start()
        }

        val completed = proc.waitFor(attempt.timeoutSecs, TimeUnit.SECONDS)
        if (!completed) {
            proc.destroyForcibly()
            runCatching { readerThread.join(500) }
            Log.w(TAG, "Registration attempt [${attempt.label}] timed out after ${attempt.timeoutSecs}s")
            return AttemptOutcome(succeeded = false, timedOut = true, lastErr = lastErr)
        }

        runCatching { readerThread.join(1000) }
        val exitCode = proc.exitValue()
        Log.i(TAG, "Attempt [${attempt.label}] finished exitCode=$exitCode successSeen=$successSeen")

        val filesOk = if (kind == "all") {
            getAllKeysStatus(context).count { it.isPresent } >= 2
        } else {
            val required = requiredFilesForProtocol(
                when (kind) {
                    "gool-classic" -> "gool"
                    "gool" -> "wom"
                    else -> kind
                }
            )
            required.all { parseIdentity(File(context.filesDir, it)) != null }
        }

        return if (exitCode == 0 || successSeen || filesOk) {
            onProgress("Cloudflare WARP credentials verified ✓")
            AttemptOutcome(succeeded = true, exitCode = exitCode)
        } else {
            AttemptOutcome(succeeded = false, exitCode = exitCode, lastErr = lastErr)
        }
    }
}
