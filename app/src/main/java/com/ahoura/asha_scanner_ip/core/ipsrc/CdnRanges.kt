package com.ahoura.asha_scanner_ip.core.ipsrc

/**
 * Curated IPv4 CIDR blocks for major global Content Delivery Networks (CDNs).
 * Ported and enhanced from Soldier-Client and public CDN IP allocations.
 * Used for multi-CDN clean IP scanning, domain fronting, and SNI spoofing.
 */
enum class CdnProvider(
    val id: String,
    val displayName: String,
    val defaultSni: String,
    val ranges: List<String>,
) {
    CLOUDFLARE(
        id = "cloudflare",
        displayName = "Cloudflare",
        defaultSni = "speed.cloudflare.com",
        ranges = CloudflareRanges.V4,
    ),
    GCORE(
        id = "gcore",
        displayName = "Gcore",
        defaultSni = "gcore.com",
        ranges = listOf(
            "92.223.64.0/19",
            "92.38.128.0/18",
            "195.181.160.0/19",
            "185.195.24.0/22",
            "146.185.200.0/21",
            "80.249.248.0/21",
            "185.80.220.0/22",
            "5.188.118.0/23",
        ),
    ),
    FASTLY(
        id = "fastly",
        displayName = "Fastly",
        defaultSni = "fastly.com",
        ranges = listOf(
            "151.101.0.0/16",
            "199.232.0.0/16",
            "146.75.0.0/16",
            "167.82.0.0/16",
            "199.27.72.0/21",
        ),
    ),
    BUNNY(
        id = "bunny",
        displayName = "Bunny CDN",
        defaultSni = "bunny.net",
        ranges = listOf(
            "84.17.32.0/19",
            "89.187.160.0/20",
            "169.150.192.0/19",
            "185.107.56.0/22",
            "185.180.12.0/22",
            "194.38.20.0/22",
        ),
    ),
    AKAMAI(
        id = "akamai",
        displayName = "Akamai",
        defaultSni = "www.akamai.com",
        ranges = listOf(
            "23.32.0.0/11",
            "23.64.0.0/14",
            "104.64.0.0/10",
            "184.24.0.0/13",
            "2.16.0.0/13",
            "96.16.0.0/15",
        ),
    ),
    EDGECENTER(
        id = "edgecenter",
        displayName = "EdgeCenter",
        defaultSni = "edgecenter.ru",
        ranges = listOf(
            "185.194.216.0/22",
            "185.194.218.0/23",
            "94.130.180.0/24",
        ),
    ),
    CLOUDFRONT(
        id = "cloudfront",
        displayName = "Amazon CloudFront",
        defaultSni = "aws.amazon.com",
        ranges = listOf(
            "13.32.0.0/15",
            "13.35.0.0/16",
            "13.224.0.0/14",
            "13.249.0.0/16",
            "52.84.0.0/15",
            "54.192.0.0/16",
            "54.230.0.0/16",
            "99.84.0.0/16",
        ),
    ),
    AZURE_FRONT_DOOR(
        id = "azure",
        displayName = "Azure Front Door",
        defaultSni = "azure.microsoft.com",
        ranges = listOf(
            "13.107.246.0/24",
            "13.107.213.0/24",
            "13.78.0.0/16",
            "20.150.0.0/16",
            "40.90.0.0/16",
        ),
    ),
    NETLIFY(
        id = "netlify",
        displayName = "Netlify",
        defaultSni = "www.netlify.com",
        ranges = listOf(
            "75.2.60.0/24",
            "99.83.231.0/24",
            "54.148.0.0/16",
            "52.38.0.0/16",
        ),
    ),
    VERCEL(
        id = "vercel",
        displayName = "Vercel",
        defaultSni = "vercel.com",
        ranges = listOf(
            "76.76.21.0/24",
            "76.223.126.0/24",
            "3.33.152.0/24",
            "15.197.142.0/24",
        ),
    );

    companion object {
        fun fromId(id: String): CdnProvider =
            entries.firstOrNull { it.id.equals(id, ignoreCase = true) } ?: CLOUDFLARE
    }
}
