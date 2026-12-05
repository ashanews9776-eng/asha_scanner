package com.ahoura.asha_scanner_ip

import com.ahoura.asha_scanner_ip.core.vault.AshaSealRequest
import com.ahoura.asha_scanner_ip.core.vault.AshaVault
import com.ahoura.asha_scanner_ip.core.vault.AshaVaultExpiredException
import com.ahoura.asha_scanner_ip.core.vault.AshaVaultPasswordRequiredException
import com.ahoura.asha_scanner_ip.core.vault.AshaVaultTamperException
import com.ahoura.asha_scanner_ip.core.vault.AshaVaultWrongPasswordException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AshaVaultTest {

    @Test
    fun testUnprotectedSealAndOpen() {
        val payload = "vless://test-uuid@1.1.1.1:443?security=tls#TestServer"
        val sealed = AshaVault.seal(
            AshaSealRequest(
                configPayload = payload,
                title = "Fast Frankfurt VIP",
                note = "Cloudflare clean IP tunnel",
                creator = "Asha Core"
            )
        )

        val meta = AshaVault.peek(sealed)
        assertEquals("Fast Frankfurt VIP", meta.title)
        assertEquals("Cloudflare clean IP tunnel", meta.note)
        assertEquals("Asha Core", meta.creator)
        assertFalse(meta.isPasswordProtected)
        assertFalse(meta.isExpired)

        val decrypted = AshaVault.open(sealed, password = null)
        assertEquals(payload, decrypted)
    }

    @Test
    fun testPasswordProtectedSealAndOpen() {
        val payload = "trojan://secret@speed.cloudflare.com:443#TrojanNode"
        val password = "MySuperSecretPassword123"

        val sealed = AshaVault.seal(
            AshaSealRequest(
                configPayload = payload,
                title = "Protected Node",
                password = password
            )
        )

        val meta = AshaVault.peek(sealed)
        assertTrue(meta.isPasswordProtected)

        // Try open without password
        var reqPassCaught = false
        try {
            AshaVault.open(sealed, password = null)
        } catch (_: AshaVaultPasswordRequiredException) {
            reqPassCaught = true
        }
        assertTrue(reqPassCaught)

        // Try open with wrong password
        var wrongPassCaught = false
        try {
            AshaVault.open(sealed, password = "WrongPassword")
        } catch (_: AshaVaultWrongPasswordException) {
            wrongPassCaught = true
        }
        assertTrue(wrongPassCaught)

        // Open with correct password
        val opened = AshaVault.open(sealed, password = password)
        assertEquals(payload, opened)
    }

    @Test
    fun testExpiredSeal() {
        val payload = "vless://expired@example.com:443"
        // Expired 1 hour ago
        val past = System.currentTimeMillis() - 3600_000L

        val sealed = AshaVault.seal(
            AshaSealRequest(
                configPayload = payload,
                title = "Temporary Config",
                expiresAt = past
            )
        )

        val meta = AshaVault.peek(sealed)
        assertTrue(meta.isExpired)

        var expiredCaught = false
        try {
            AshaVault.open(sealed, password = null)
        } catch (_: AshaVaultExpiredException) {
            expiredCaught = true
        }
        assertTrue(expiredCaught)
    }

    @Test(expected = AshaVaultTamperException::class)
    fun testTamperedBytes() {
        val sealed = AshaVault.seal(
            AshaSealRequest(
                configPayload = "wireguard://test",
                title = "Tamper Test"
            )
        )
        // Corrupt a byte in ciphertext
        sealed[sealed.size - 5] = (sealed[sealed.size - 5].toInt() xor 0xFF).toByte()
        AshaVault.peek(sealed)
    }
}
