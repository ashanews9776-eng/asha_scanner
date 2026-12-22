package com.ahoura.asha_scanner_ip.core.guard

import android.content.Context
import android.util.Base64
import java.io.File
import java.security.KeyStore
import java.security.cert.X509Certificate

/**
 * Resolves Android's live system CA certificate directory for Go binaries
 * (`libxray.so`, `libgojni.so` / Psiphon) whose compiled-in `crypto/x509`
 * `certDirectories` only check `/system/etc/security/cacerts`.
 *
 * On Android 14+ (API 34+), system root CAs live inside the Conscrypt APEX
 * module at `/apex/com.android.conscrypt/cacerts`, leaving the legacy
 * `/system/etc/security/cacerts` directory empty. Without pointing
 * `SSL_CERT_DIR` at the APEX directory (or falling back to an exported PEM
 * bundle from `AndroidCAStore`), every strict TLS handshake in `libxray.so`
 * and `libgojni.so` fails with `x509: certificate signed by unknown authority`.
 */
object AndroidCaCerts {

    private val CANDIDATE_DIRS = listOf(
        "/apex/com.android.conscrypt/cacerts",
        "/system/etc/security/cacerts",
    )

    private const val BUNDLE_NAME = "android-ca-bundle.pem"

    @Volatile
    private var cachedCertDir: String? = null

    @Volatile
    private var cachedBundlePath: String? = null

    /**
     * Returns a `:`-separated list of readable, non-empty Android CA directories
     * (preferring `/apex/com.android.conscrypt/cacerts` on Android 14+), or empty
     * string if neither filesystem directory is accessible.
     */
    fun resolveCertDir(candidates: List<String> = CANDIDATE_DIRS): String {
        if (candidates === CANDIDATE_DIRS) {
            cachedCertDir?.let { return it }
        }
        val existing = candidates.filter { path ->
            runCatching {
                val dir = File(path)
                dir.isDirectory && dir.canRead() && !dir.list().isNullOrEmpty()
            }.getOrDefault(false)
        }
        val joined = existing.joinToString(":")
        if (candidates === CANDIDATE_DIRS && joined.isNotEmpty()) {
            cachedCertDir = joined
        }
        return joined
    }

    /**
     * Fallback PEM export from Android's `AndroidCAStore` KeyStore when no
     * filesystem CA directory is readable.
     */
    fun ensureCaBundleFile(context: Context): File? {
        cachedBundlePath?.let { path ->
            val f = File(path)
            if (f.exists() && f.length() > 0L) return f
        }
        return runCatching {
            val outFile = File(context.filesDir, BUNDLE_NAME)
            if (outFile.exists() && outFile.length() > 4096L) {
                cachedBundlePath = outFile.absolutePath
                return@runCatching outFile
            }
            val ks = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
            val sb = StringBuilder(256 * 1024)
            val aliases = ks.aliases()
            var count = 0
            while (aliases.hasMoreElements()) {
                val alias = aliases.nextElement()
                val cert = ks.getCertificate(alias) as? X509Certificate ?: continue
                val encoded = Base64.encodeToString(cert.encoded, Base64.NO_WRAP)
                sb.append("-----BEGIN CERTIFICATE-----\n")
                var idx = 0
                while (idx < encoded.length) {
                    val end = minOf(idx + 64, encoded.length)
                    sb.append(encoded, idx, end).append('\n')
                    idx = end
                }
                sb.append("-----END CERTIFICATE-----\n")
                count++
            }
            if (count == 0) return@runCatching null
            val tmp = File(context.filesDir, "$BUNDLE_NAME.tmp")
            tmp.writeText(sb.toString())
            if (outFile.exists()) outFile.delete()
            if (!tmp.renameTo(outFile)) {
                tmp.copyTo(outFile, overwrite = true)
                tmp.delete()
            }
            cachedBundlePath = outFile.absolutePath
            ConnectionLog.record("AndroidCaCerts: exported $count root CAs to ${outFile.name}")
            outFile
        }.getOrNull()
    }

    /** Configures `SSL_CERT_DIR` (or `SSL_CERT_FILE` fallback) on a child process env. */
    fun applyToProcessEnv(env: MutableMap<String, String>, context: Context) {
        val dir = resolveCertDir()
        if (dir.isNotEmpty()) {
            env["SSL_CERT_DIR"] = dir
            env.remove("SSL_CERT_FILE")
            return
        }
        val bundle = ensureCaBundleFile(context)
        if (bundle != null) {
            env["SSL_CERT_FILE"] = bundle.absolutePath
            env.remove("SSL_CERT_DIR")
        } else {
            env.remove("SSL_CERT_DIR")
            env.remove("SSL_CERT_FILE")
        }
    }

    /** Configures `SSL_CERT_DIR` (or `SSL_CERT_FILE` fallback) for the current process (in-process Go/Psiphon). */
    fun applyToCurrentProcess(context: Context) {
        val dir = resolveCertDir()
        if (dir.isNotEmpty()) {
            runCatching { android.system.Os.setenv("SSL_CERT_DIR", dir, true) }
            runCatching { android.system.Os.unsetenv("SSL_CERT_FILE") }
            return
        }
        val bundle = ensureCaBundleFile(context)
        if (bundle != null) {
            runCatching { android.system.Os.setenv("SSL_CERT_FILE", bundle.absolutePath, true) }
            runCatching { android.system.Os.unsetenv("SSL_CERT_DIR") }
        } else {
            runCatching { android.system.Os.unsetenv("SSL_CERT_DIR") }
            runCatching { android.system.Os.unsetenv("SSL_CERT_FILE") }
        }
    }
}
