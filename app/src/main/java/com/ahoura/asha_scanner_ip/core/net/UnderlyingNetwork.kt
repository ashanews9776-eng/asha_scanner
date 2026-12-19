package com.ahoura.asha_scanner_ip.core.net

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.HandlerThread

/**
 * Watches the underlying physical network (Wi-Fi / cellular / ethernet) rather
 * than the app's own VPN interface (`NET_CAPABILITY_NOT_VPN`).
 *
 * Ported from ZedSecure (`UnderlyingNetwork.kt`) so network handoffs (e.g.
 * Wi-Fi <-> 4G/5G) reliably trigger Xray core socket refreshes and auto-reconnect.
 */
object UnderlyingNetwork {
    private val handler by lazy {
        Handler(HandlerThread("asha-networks").apply { start() }.looper)
    }

    val request: NetworkRequest
        get() = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()

    fun watch(context: Context, callback: ConnectivityManager.NetworkCallback): Result<Unit> = runCatching {
        val cm = checkNotNull(context.getSystemService(ConnectivityManager::class.java)) {
            "ConnectivityManager unavailable"
        }
        when {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.S ->
                cm.registerBestMatchingNetworkCallback(request, callback, handler)
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.P ->
                cm.requestNetwork(request, callback, handler)
            else ->
                cm.registerDefaultNetworkCallback(callback)
        }
    }

    fun unwatch(context: Context, callback: ConnectivityManager.NetworkCallback) {
        runCatching {
            context.getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(callback)
        }
    }
}
