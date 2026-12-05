package com.ahoura.asha_scanner_ip.core.guard

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

object SecureStore {
    private const val TAG = "SecureStore"
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    // Renaming this is safe precisely because the package changed: AndroidKeyStore
    // is scoped per app UID, so com.ahoura.asha_scanner_ip.core.guard starts with an empty keystore and
    // the alias is generated fresh on first use. There is nothing to migrate.
    private const val KEY_ALIAS = "asha_guard_credential_key"
    private const val PREFS_NAME = "secure_settings"
    private const val GCM_IV_LENGTH = 12
    private const val GCM_TAG_LENGTH = 128
    private const val PREFIX_V1 = "enc:v1:"

    private val lock = Any()

    @Synchronized
    private fun getOrCreateKey(): SecretKey? = synchronized(lock) {
        runCatching {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (keyStore.containsAlias(KEY_ALIAS)) {
                val entry = keyStore.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry
                if (entry != null) return@runCatching entry.secretKey
            }

            val keyGenerator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES,
                ANDROID_KEYSTORE,
            )
            val spec = KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
            keyGenerator.init(spec)
            keyGenerator.generateKey()
        }.onFailure { e ->
            Log.w(TAG, "Failed to get or create keystore key: ${e.message}")
        }.getOrNull()
    }

    /**
     * Encrypts plaintext using AES-GCM. Returns null if encryption fails so secrets
     * are never persisted in plaintext.
     */
    fun encrypt(plainText: String): String? {
        if (plainText.isEmpty()) return ""
        return try {
            val key = getOrCreateKey() ?: return null
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val iv = cipher.iv
            val cipherText = cipher.doFinal(plainText.toByteArray(Charsets.UTF_8))
            val combined = ByteArray(iv.size + cipherText.size)
            System.arraycopy(iv, 0, combined, 0, iv.size)
            System.arraycopy(cipherText, 0, combined, iv.size, cipherText.size)
            PREFIX_V1 + Base64.encodeToString(combined, Base64.NO_WRAP)
        } catch (t: Throwable) {
            Log.w(TAG, "Encryption failed: ${t.javaClass.simpleName}")
            null
        }
    }

    /**
     * Decrypts ciphertext. If the value starts with "enc:v1:" and decryption fails,
     * returns null/empty string rather than raw ciphertext. Supports legacy unprefixed values.
     */
    fun decrypt(cipherTextOrPrefixed: String): String? {
        if (cipherTextOrPrefixed.isEmpty()) return ""
        val isPrefixed = cipherTextOrPrefixed.startsWith(PREFIX_V1)
        val rawBase64 = if (isPrefixed) {
            cipherTextOrPrefixed.removePrefix(PREFIX_V1)
        } else {
            cipherTextOrPrefixed
        }

        return try {
            val combined = Base64.decode(rawBase64, Base64.NO_WRAP)
            if (combined.size <= GCM_IV_LENGTH) {
                return if (isPrefixed) null else cipherTextOrPrefixed
            }
            val key = getOrCreateKey() ?: return if (isPrefixed) null else cipherTextOrPrefixed
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val spec = GCMParameterSpec(GCM_TAG_LENGTH, combined, 0, GCM_IV_LENGTH)
            cipher.init(Cipher.DECRYPT_MODE, key, spec)
            val plainBytes = cipher.doFinal(combined, GCM_IV_LENGTH, combined.size - GCM_IV_LENGTH)
            String(plainBytes, Charsets.UTF_8)
        } catch (t: Throwable) {
            Log.w(TAG, "Decryption failed: ${t.javaClass.simpleName}")
            if (isPrefixed) null else cipherTextOrPrefixed
        }
    }

    fun putSecret(context: Context, key: String, value: String) {
        runCatching {
            val encrypted = if (value.isNotBlank()) {
                encrypt(value) ?: return // Never silently persist plaintext if encryption fails!
            } else ""
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(key, encrypted)
                .apply()
            // Clean from plain prefs if it was there
            context.getSharedPreferences("settings", Context.MODE_PRIVATE)
                .edit()
                .remove(key)
                .apply()
        }
    }

    fun getSecret(context: Context, key: String, fallback: String = ""): String {
        return runCatching {
            val securePrefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val stored = securePrefs.getString(key, null)
            if (stored != null) {
                val decrypted = decrypt(stored)
                return@runCatching (decrypted ?: "").ifBlank { fallback }
            }
            // Fallback to legacy plain settings for migration
            val plainPrefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            val legacy = plainPrefs.getString(key, null)
            if (!legacy.isNullOrBlank()) {
                putSecret(context, key, legacy)
                return@runCatching legacy
            }
            fallback
        }.getOrDefault(fallback)
    }

    fun removeSecret(context: Context, key: String) {
        runCatching {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .remove(key)
                .apply()
            context.getSharedPreferences("settings", Context.MODE_PRIVATE)
                .edit()
                .remove(key)
                .apply()
        }
    }
}
