package com.ahoura.asha_scanner_ip.core.guard

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.telephony.TelephonyManager

/**
 * Carrier classification for cellular and fixed networks.
 * Hamrah Aval (MCI, MCC 43211) blocks/throttles UDP WireGuard and HTTP/3;
 * it requires MASQUE over HTTP/2 TCP without H2 ClientHello fragmentation
 * (which MCI's DPI actively resets).
 */
object AshaCarrier {

    fun isMci(context: Context): Boolean = carrierClass(context) == "mci"

    fun carrierClass(context: Context): String {
        val connectivity = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val physicalCaps = resolvePhysicalCapabilities(connectivity)

        val isCellular = physicalCaps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true
        val isWifi = physicalCaps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        val isEthernet = physicalCaps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true

        if (isWifi || isEthernet) {
            // Wi-Fi / Ethernet uses the router's ISP, NOT the device's cellular SIM;
            // checking simOperator here misclassified home/office Wi-Fi users with
            // an MCI SIM as "mci".
            return "fixed"
        }

        if (isCellular) {
            return checkTelephony(context)
        }

        return checkTelephony(context)
    }

    /**
     * Finds the active physical (non-VPN) network's capabilities so reconnects
     * while a VPN interface is still up do not hide TRANSPORT_CELLULAR / WIFI.
     */
    private fun resolvePhysicalCapabilities(cm: ConnectivityManager?): NetworkCapabilities? {
        if (cm == null) return null
        val activeCaps = cm.activeNetwork?.let { runCatching { cm.getNetworkCapabilities(it) }.getOrNull() }
        if (activeCaps != null && !activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
            return activeCaps
        }
        var wifiFallback: NetworkCapabilities? = null
        var cellFallback: NetworkCapabilities? = null
        @Suppress("DEPRECATION")
        val all = runCatching { cm.allNetworks }.getOrNull().orEmpty()
        for (net in all) {
            val caps = runCatching { cm.getNetworkCapabilities(net) }.getOrNull() ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
            ) {
                wifiFallback = caps
            } else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                cellFallback = caps
            }
        }
        return wifiFallback ?: cellFallback ?: activeCaps
    }

    private fun checkTelephony(context: Context): String {
        val tm = resolveActiveTelephony(context) ?: return "unknown"
        val simOp = runCatching { tm.simOperator.orEmpty() }.getOrDefault("")
        val netOp = runCatching { tm.networkOperator.orEmpty() }.getOrDefault("")
        val simName = runCatching { tm.simOperatorName.orEmpty() }.getOrDefault("").lowercase()
        val netName = runCatching { tm.networkOperatorName.orEmpty() }.getOrDefault("").lowercase()

        return when {
            simOp == "43211" || netOp == "43211" ||
                listOf("mci", "ir-mci", "hamrah", "mobile communication company of iran").any {
                    simName.contains(it) || netName.contains(it)
                } -> "mci"

            simOp == "43235" || netOp == "43235" ||
                listOf("irancell", "mtn", "iran cell").any {
                    simName.contains(it) || netName.contains(it)
                } -> "irancell"

            simOp == "43220" || netOp == "43220" ||
                listOf("rightel", "right tel").any {
                    simName.contains(it) || netName.contains(it)
                } -> "rightel"

            else -> "unknown"
        }
    }

    private fun resolveActiveTelephony(context: Context): TelephonyManager? {
        val defaultTm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
        val dataSubId = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.R) {
            runCatching { android.telephony.SubscriptionManager.getActiveDataSubscriptionId() }.getOrDefault(-1)
        } else {
            runCatching { android.telephony.SubscriptionManager.getDefaultDataSubscriptionId() }.getOrDefault(-1)
        }
        if (dataSubId >= 0 && defaultTm != null) {
            val subTm = runCatching { defaultTm.createForSubscriptionId(dataSubId) }.getOrNull()
            if (subTm != null) return subTm
        }
        return defaultTm
    }
}
