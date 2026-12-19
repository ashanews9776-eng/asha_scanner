package com.ahoura.asha_scanner_ip.core.guard

import android.content.Context
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import java.net.Inet6Address
import java.net.InetAddress

/**
 * Direct Iran IPv4 + IPv6 bypass helper ported from MSN-GUARD v3.5.
 *
 * Reads `assets/geoip-iran.cidr` and calls `VpnService.Builder.excludeRoute`
 * on Android 13+ (API 33+) while guarding against private/loopback/CGNAT/mapdns
 * prefixes that would blackhole the TUN interface itself.
 */
object IranBypassHelper {

    data class ParsedCidr(val address: InetAddress, val prefixLength: Int)

    fun parseCidr(rawLine: String): ParsedCidr? {
        val cidr = rawLine.trim()
        if (cidr.isEmpty() || cidr.startsWith('#')) return null
        val slash = cidr.indexOf('/')
        if (slash <= 0 || slash == cidr.lastIndex) return null
        val addrStr = cidr.substring(0, slash).trim()
        val prefix = cidr.substring(slash + 1).trim().toIntOrNull() ?: return null
        if (addrStr.isEmpty()) return null
        val address = runCatching { InetAddress.getByName(addrStr) }.getOrNull() ?: return null
        val maxPrefix = if (address.address.size == 4) 32 else 128
        if (prefix !in 0..maxPrefix) return null
        return ParsedCidr(address, prefix)
    }

    /**
     * Pure-JVM safety guard matching MSN-GUARD v3.5's `isNeverExcluded`:
     * prevents private/RFC1918, `100.64/10` (Hev mapdns!), loopback, link-local,
     * multicast, IPv6 ULA (`fc00::/7`), or overly broad `/0..7` prefixes from
     * ever becoming throw routes.
     */
    fun isNeverExcluded(raw: ByteArray, prefixLength: Int): Boolean {
        if (prefixLength <= 7) return true
        if (raw.size == 4) {
            val a = raw[0].toInt() and 0xFF
            val b = raw[1].toInt() and 0xFF
            return a == 0 ||
                a == 10 ||
                (a == 100 && b in 64..127) ||
                a == 127 ||
                (a == 169 && b == 254) ||
                (a == 172 && b in 16..31) ||
                (a == 192 && b == 168) ||
                (a == 198 && b in 18..19) || // RFC 2544 / Hev mapdns 198.18.0.2
                a >= 224
        }
        if (raw.size != 16) return false
        val first = raw[0].toInt() and 0xFF
        val second = raw[1].toInt() and 0xFF
        val isAllZero = raw.all { it == 0.toByte() }
        val isLoopback = raw.take(15).all { it == 0.toByte() } && raw[15] == 1.toByte()
        return when {
            prefixLength == 128 -> isAllZero || isLoopback
            (first and 0xFE) == 0xFC -> true             // fc00::/7 ULA
            first == 0xFE && (second and 0xC0) == 0x80 -> true // fe80::/10 link-local
            first == 0xFF -> true                        // ff00::/8 multicast
            first == 0x20 && second == 0x01 &&
                (raw[2].toInt() and 0xFF) == 0x0D &&
                (raw[3].toInt() and 0xFF) == 0xB8 -> true // 2001:db8::/32 docs
            else -> false
        }
    }

    fun applyTo(builder: VpnService.Builder, context: Context, enabled: Boolean = CoreConfig.iranBypassEnabled(context)): VpnService.Builder {
        if (!enabled) return builder
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            ConnectionLog.record("Iran bypass excludeRoute requires Android 13+ (skipped on API ${Build.VERSION.SDK_INT})")
            return builder
        }
        var appliedV4 = 0
        var appliedV6 = 0
        var skipped = 0
        runCatching {
            context.assets.open("geoip-iran.cidr").bufferedReader().use { reader ->
                reader.forEachLine { line ->
                    val parsed = parseCidr(line) ?: return@forEachLine
                    if (isNeverExcluded(parsed.address.address, parsed.prefixLength)) {
                        skipped++
                        return@forEachLine
                    }
                    try {
                        val prefixObj = IpPrefix(parsed.address, parsed.prefixLength)
                        builder.excludeRoute(prefixObj)
                        if (parsed.address is Inet6Address) appliedV6++ else appliedV4++
                    } catch (_: Exception) {
                        skipped++
                    }
                }
            }
        }.onFailure {
            ConnectionLog.record("Iran bypass list unavailable: ${it.message ?: it.javaClass.simpleName}")
        }
        ConnectionLog.record("Iran bypass active: $appliedV4 IPv4 + $appliedV6 IPv6 ranges excluded ($skipped skipped)")
        return builder
    }
}
