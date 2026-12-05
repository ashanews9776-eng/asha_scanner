package com.ahoura.asha_scanner_ip.core.vault

import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

data class AshaVaultMetadata(
    val title: String,
    val note: String,
    val creator: String,
    val isPasswordProtected: Boolean,
    val createdAt: Long,
    val expiresAt: Long?,
) {
    val isExpired: Boolean
        get() = expiresAt != null && System.currentTimeMillis() > expiresAt
}

data class AshaSealRequest(
    val configPayload: String,
    val title: String,
    val note: String = "",
    val creator: String = "Asha Scanner",
    val expiresAt: Long? = null,
    val password: String? = null,
)

sealed class AshaVaultException(message: String) : Exception(message)
class AshaVaultVersionException : AshaVaultException("Unsupported vault version")
class AshaVaultTamperException : AshaVaultException("Config file is corrupt or tampered with")
class AshaVaultWrongPasswordException : AshaVaultException("Incorrect password")
class AshaVaultExpiredException : AshaVaultException("This locked config has expired")
class AshaVaultPasswordRequiredException : AshaVaultException("A password is required to unlock this config")

@OptIn(ExperimentalEncodingApi::class)
object AshaVault {
    private val MAGIC = "ASHA".toByteArray(Charsets.US_ASCII)
    private const val VERSION: Byte = 1
    private const val NONCE_LEN = 12
    private const val TAG_BITS = 128
    private const val KEY_LEN = 32
    private const val PBKDF2_ITERATIONS = 10_000

    private const val CFG_AAD = "asha-vault-cfg-v1"

    private val openKey: ByteArray =
        MessageDigest.getInstance("SHA-256").digest("AshaScanner .asha v1 master".toByteArray(Charsets.US_ASCII))

    private val rng = SecureRandom()

    fun seal(request: AshaSealRequest): ByteArray {
        val cfgNonce = randomBytes(NONCE_LEN)
        val isProtected = !request.password.isNullOrEmpty()
        val salt: ByteArray?
        val configKey: ByteArray

        if (!isProtected) {
            salt = null
            configKey = openKey
        } else {
            val s = randomBytes(16)
            salt = s
            configKey = deriveKey(request.password!!, s)
        }

        val cfgCipher = aesGcmEncrypt(
            configKey,
            cfgNonce,
            CFG_AAD.toByteArray(Charsets.UTF_8),
            request.configPayload.toByteArray(Charsets.UTF_8)
        )

        val innerJson = JSONObject().apply {
            put("mode", if (isProtected) 1 else 0)
            put("title", request.title)
            put("note", request.note)
            put("creator", request.creator)
            put("createdAt", System.currentTimeMillis())
            if (request.expiresAt != null) put("expiresAt", request.expiresAt)
            if (salt != null) put("salt", Base64.encode(salt))
            put("cfgNonce", Base64.encode(cfgNonce))
            put("cfgCipher", Base64.encode(cfgCipher))
        }

        val innerBytes = innerJson.toString().toByteArray(Charsets.UTF_8)
        val outerNonce = randomBytes(NONCE_LEN)
        val outerCipher = aesGcmEncrypt(openKey, outerNonce, aad(), innerBytes)

        return MAGIC + byteArrayOf(VERSION) + outerNonce + outerCipher
    }

    fun peek(bytes: ByteArray): AshaVaultMetadata {
        val inner = readInner(bytes)
        return AshaVaultMetadata(
            title = inner.optString("title", "Encrypted Config"),
            note = inner.optString("note", ""),
            creator = inner.optString("creator", "Asha"),
            isPasswordProtected = inner.optInt("mode", 0) == 1,
            createdAt = inner.optLong("createdAt", 0L),
            expiresAt = if (inner.has("expiresAt")) inner.optLong("expiresAt") else null
        )
    }

    fun open(bytes: ByteArray, password: String?): String {
        val inner = readInner(bytes)
        if (inner.has("expiresAt")) {
            val exp = inner.getLong("expiresAt")
            if (exp > 0 && System.currentTimeMillis() > exp) {
                throw AshaVaultExpiredException()
            }
        }

        val mode = inner.optInt("mode", 0)
        val configKey: ByteArray = if (mode == 1) {
            if (password.isNullOrEmpty()) throw AshaVaultPasswordRequiredException()
            val saltStr = inner.optString("salt")
            if (saltStr.isNullOrEmpty()) throw AshaVaultTamperException()
            val salt = Base64.decode(saltStr)
            deriveKey(password, salt)
        } else {
            openKey
        }

        return try {
            val nonce = Base64.decode(inner.getString("cfgNonce"))
            val cipher = Base64.decode(inner.getString("cfgCipher"))
            val plain = aesGcmDecrypt(configKey, nonce, CFG_AAD.toByteArray(Charsets.UTF_8), cipher)
            String(plain, Charsets.UTF_8)
        } catch (e: AEADBadTagException) {
            if (mode == 1) throw AshaVaultWrongPasswordException() else throw AshaVaultTamperException()
        }
    }

    private fun readInner(bytes: ByteArray): JSONObject {
        if (bytes.size < MAGIC.size + 1 + NONCE_LEN + 16) throw AshaVaultTamperException()
        if (!bytes.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) throw AshaVaultTamperException()
        if (bytes[MAGIC.size] != VERSION) throw AshaVaultVersionException()

        val nonceStart = MAGIC.size + 1
        val outerNonce = bytes.copyOfRange(nonceStart, nonceStart + NONCE_LEN)
        val outerCipher = bytes.copyOfRange(nonceStart + NONCE_LEN, bytes.size)

        val innerBytes = try {
            aesGcmDecrypt(openKey, outerNonce, aad(), outerCipher)
        } catch (e: AEADBadTagException) {
            throw AshaVaultTamperException()
        }

        return try {
            JSONObject(String(innerBytes, Charsets.UTF_8))
        } catch (e: Exception) {
            throw AshaVaultTamperException()
        }
    }

    private fun aad(): ByteArray = MAGIC + byteArrayOf(VERSION)

    private fun aesGcmEncrypt(key: ByteArray, nonce: ByteArray, aad: ByteArray, plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(plain)
    }

    private fun aesGcmDecrypt(key: ByteArray, nonce: ByteArray, aad: ByteArray, cipherText: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(cipherText)
    }

    private fun deriveKey(password: String, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITERATIONS, KEY_LEN * 8)
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        return factory.generateSecret(spec).encoded
    }

    private fun randomBytes(n: Int): ByteArray = ByteArray(n).also { rng.nextBytes(it) }
}
