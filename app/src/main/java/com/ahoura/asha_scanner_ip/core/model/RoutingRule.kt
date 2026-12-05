package com.ahoura.asha_scanner_ip.core.model

import java.util.UUID

/** Target action for a routing rule inside Xray. */
enum class RoutingAction(val outboundTag: String) {
    PROXY("proxy"),
    DIRECT("direct"),
    BLOCK("block");

    companion object {
        fun fromTag(tag: String?): RoutingAction = when (tag?.trim()?.lowercase()) {
            "direct" -> DIRECT
            "block" -> BLOCK
            else -> PROXY
        }
    }
}

/**
 * A single custom routing rule injected into Xray's `routing.rules` block.
 * Ported and simplified from ZedSecure's RulesetItem for clarity.
 */
data class RoutingRule(
    val id: String = UUID.randomUUID().toString(),
    val label: String,
    val enabled: Boolean = true,
    val action: RoutingAction = RoutingAction.DIRECT,
    val domains: List<String> = emptyList(),
    val ips: List<String> = emptyList(),
    val port: String = "",
    val network: String = "",      // "", "tcp", "udp", "tcp,udp"
    val protocols: List<String> = emptyList(), // e.g. ["bittorrent"]
) {
    fun hasMatchers(): Boolean =
        domains.isNotEmpty() || ips.isNotEmpty() || port.isNotBlank() || network.isNotBlank() || protocols.isNotEmpty()

    /** Compact single-line summary shown under the rule title. */
    fun matcherSummary(): String {
        val parts = mutableListOf<String>()
        if (domains.isNotEmpty()) parts += domains.take(2).joinToString(", ") + if (domains.size > 2) " (+${domains.size - 2})" else ""
        if (ips.isNotEmpty()) parts += ips.take(2).joinToString(", ") + if (ips.size > 2) " (+${ips.size - 2})" else ""
        if (port.isNotBlank()) parts += "port:$port"
        if (network.isNotBlank()) parts += network.uppercase()
        if (protocols.isNotEmpty()) parts += protocols.joinToString(",")
        return parts.joinToString(" · ")
    }
}

/**
 * Built-in routing switches layered on top of user-defined [RoutingRule]s.
 * Kept as clean booleans so users can toggle common protection/bypass presets
 * in one tap without writing JSON or raw rule syntax.
 */
data class RoutingConfig(
    val bypassLan: Boolean = true,
    val blockAds: Boolean = false,
    val blockBitTorrent: Boolean = false,
    val blockQuic: Boolean = false,
    val customRules: List<RoutingRule> = emptyList(),
)

/**
 * Validation helpers for Xray routing rules (ported from ZedSecure's RuleValidation)
 * and safe filtering against our trimmed bundled `geosite.dat` / `geoip.dat` assets.
 */
object RuleValidation {
    // Tags verified present in app/src/main/assets/geosite.dat and geoip.dat.
    val BUNDLED_GEOSITE_TAGS: Set<String> = setOf(
        "category-ir",
        "whatsapp",
        "facebook",
        "google-deepmind",
        "telegram",
        "openai",
    )

    val BUNDLED_GEOIP_TAGS: Set<String> = setOf(
        "ir",
        "private",
        "telegram",
        "facebook",
    )

    /** Curated ad/tracker domains used by the 1-tap "Block Ads" preset (no missing geosite tag!). */
    val BUILTIN_AD_DOMAINS: List<String> = listOf(
        "domain:doubleclick.net",
        "domain:googlesyndication.com",
        "domain:googleadservices.com",
        "domain:adservice.google.com",
        "domain:pagead2.googlesyndication.com",
        "domain:ads.google.com",
        "domain:adnxs.com",
        "domain:adsrvr.org",
        "domain:app-measurement.com",
        "domain:applovin.com",
        "domain:appsflyer.com",
        "domain:adjust.com",
        "domain:branch.io",
        "domain:criteo.com",
        "domain:flurry.com",
        "domain:inmobi.com",
        "domain:ironsrc.com",
        "domain:mopub.com",
        "domain:outbrain.com",
        "domain:pubmatic.com",
        "domain:rubiconproject.com",
        "domain:scorecardresearch.com",
        "domain:taboola.com",
        "domain:unityads.unity3d.com",
        "domain:vungle.com",
        "domain:yektanet.com",
        "domain:sanjagh.pro",
        "domain:tapsell.ir",
        "domain:adad.ir",
        "domain:sabavision.com",
    )

    enum class Problem {
        GeoIpInDomainField,
        GeoSiteInIpField,
        NegationInDomainField,
        UnsupportedGeoTag,
        NotAnAddress,
        BadRegex,
        InvalidPort,
    }

    fun isGeoDomain(entry: String): Boolean {
        val e = entry.trim().lowercase()
        return e.startsWith("geosite:") || e.startsWith("ext:") || e.startsWith("ext-site:") || e.startsWith("ext-domain:")
    }

    fun isGeoIp(entry: String): Boolean {
        val e = entry.trim().trimStart('!').lowercase()
        return e.startsWith("geoip:") || e.startsWith("ext:") || e.startsWith("ext-ip:")
    }

    fun checkDomainEntry(entry: String): Problem? {
        val e = entry.trim()
        if (e.isEmpty()) return null
        if (e.startsWith("!")) return Problem.NegationInDomainField
        if (e.startsWith("geoip:", ignoreCase = true) || e.startsWith("ext-ip:", ignoreCase = true)) {
            return Problem.GeoIpInDomainField
        }
        if (e.startsWith("geosite:", ignoreCase = true)) {
            val tag = e.substringAfter(':').trim().lowercase()
            if (tag !in BUNDLED_GEOSITE_TAGS) return Problem.UnsupportedGeoTag
            return null
        }
        if (e.startsWith("regexp:", ignoreCase = true)) {
            val pattern = e.substringAfter(':')
            if (runCatching { Regex(pattern) }.isFailure) return Problem.BadRegex
        }
        return null
    }

    fun checkIpEntry(entry: String): Problem? {
        val e = entry.trim()
        if (e.isEmpty()) return null
        val bare = e.trimStart('!')
        if (bare.startsWith("geosite:", ignoreCase = true) || bare.startsWith("ext-site:", ignoreCase = true)) {
            return Problem.GeoSiteInIpField
        }
        if (bare.startsWith("geoip:", ignoreCase = true)) {
            val tag = bare.substringAfter(':').trim().lowercase()
            if (tag !in BUNDLED_GEOIP_TAGS) return Problem.UnsupportedGeoTag
            return null
        }
        if (bare.startsWith("domain:", ignoreCase = true) || bare.startsWith("full:", ignoreCase = true) || bare.startsWith("regexp:", ignoreCase = true)) {
            return Problem.NotAnAddress
        }
        return if (isAddressOrCidr(bare)) null else Problem.NotAnAddress
    }

    fun isAddressOrCidr(value: String): Boolean {
        val parts = value.split("/", limit = 2)
        val addr = parts[0]
        val maskPart = parts.getOrNull(1)
        if (maskPart != null) {
            val mask = maskPart.toIntOrNull() ?: return false
            val max = if (addr.contains(":")) 128 else 32
            if (mask !in 0..max) return false
        }
        if (addr.contains(":")) {
            return addr.isNotEmpty() && addr.all { it.isDigit() || it in "abcdefABCDEF:." }
        }
        val octets = addr.split(".")
        if (octets.size != 4) return false
        return octets.all { p -> p.isNotEmpty() && p.length <= 3 && p.all(Char::isDigit) && p.toInt() in 0..255 }
    }

    fun isValidPort(port: String): Boolean {
        val p = port.trim()
        if (p.isEmpty()) return true
        return p.split(",").all { part ->
            val t = part.trim()
            when {
                t.isEmpty() -> false
                t.contains("-") -> {
                    val (from, to) = t.split("-", limit = 2)
                    val f = from.trim().toIntOrNull()
                    val e = to.trim().toIntOrNull()
                    f != null && e != null && f in 1..65535 && e in 1..65535 && f <= e
                }
                else -> t.toIntOrNull()?.let { it in 1..65535 } == true
            }
        }
    }

    /** Returns only domains guaranteed safe for our bundled Xray assets. */
    fun usableDomains(domains: List<String>): List<String> =
        domains.map { it.trim() }.filter { it.isNotEmpty() && checkDomainEntry(it) == null }

    /** Returns only IPs/CIDRs/geoip tags guaranteed safe for our bundled Xray assets. */
    fun usableIps(ips: List<String>): List<String> =
        ips.map { it.trim() }.filter { it.isNotEmpty() && checkIpEntry(it) == null }
}
