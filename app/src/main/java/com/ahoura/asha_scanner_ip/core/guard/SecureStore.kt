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
    private const val KEY_ALIAS = "asha_guard_credential_key"
    private const val PREFS_NAME = "secure_settings"
    private const val ENVELOPE_PREFIX = "enc:v1:"
    private const val GCM_IV_LENGTH = 12
    private const val GCM_TAG_LENGTH = 128

    private fun getOrCreateKey(): SecretKey? = runCatching {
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
    }.getOrNull()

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
            ENVELOPE_PREFIX + Base64.encodeToString(combined, Base64.NO_WRAP)
        } catch (e: Throwable) {
            Log.e(TAG, "Keystore encryption failed; refusing plaintext fallback", e)
            null
        }
    }

    fun decrypt(storedValue: String): String {
        if (storedValue.isEmpty()) return ""
        return try {
            val payload = if (storedValue.startsWith(ENVELOPE_PREFIX)) {
                storedValue.removePrefix(ENVELOPE_PREFIX)
            } else {
                storedValue
            }
            val combined = Base64.decode(payload, Base64.NO_WRAP)
            if (combined.size <= GCM_IV_LENGTH) return ""
            val key = getOrCreateKey() ?: return ""
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val spec = GCMParameterSpec(GCM_TAG_LENGTH, combined, 0, GCM_IV_LENGTH)
            cipher.init(Cipher.DECRYPT_MODE, key, spec)
            val plainBytes = cipher.doFinal(combined, GCM_IV_LENGTH, combined.size - GCM_IV_LENGTH)
            String(plainBytes, Charsets.UTF_8)
        } catch (e: Throwable) {
            Log.w(TAG, "Failed to decrypt stored secret", e)
            ""
        }
    }

    fun putSecret(context: Context, key: String, value: String) {
        runCatching {
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            if (value.isBlank()) {
                prefs.edit().remove(key).apply()
            } else {
                val encrypted = encrypt(value)
                if (encrypted != null) {
                    prefs.edit().putString(key, encrypted).apply()
                } else {
                    Log.e(TAG, "Refusing to store secret '$key' without Keystore encryption")
                }
            }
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
            val encrypted = securePrefs.getString(key, null)
            if (encrypted != null) {
                return@runCatching decrypt(encrypted).ifBlank { fallback }
            }
            // Fallback to legacy plain settings for one-time migration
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
