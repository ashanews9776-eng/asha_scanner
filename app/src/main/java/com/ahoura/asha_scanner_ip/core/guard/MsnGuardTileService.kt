package com.ahoura.asha_scanner_ip.core.guard

import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.net.VpnService
import android.annotation.SuppressLint
import androidx.core.content.ContextCompat
import com.ahoura.asha_scanner_ip.MainActivity
import com.ahoura.asha_scanner_ip.R

class GuardTileService : TileService() {

    override fun onTileAdded() {
        super.onTileAdded()
        updateTile()
    }

    override fun onTileRemoved() {
        super.onTileRemoved()
    }

    override fun onStartListening() {
        super.onStartListening()
        updateTile()
    }

    override fun onClick() {
        super.onClick()
        // toggleConnection() reports whether it already dealt with the shade —
        // the consent path opens the app, which collapses it. Starting a second
        // activity on top of that would cover Android's consent dialog.
        if (!toggleConnection()) collapseShade()
    }

    private fun updateTile() {
        val tile = qsTile ?: return
        val isConnected = TunnelStatus.isActive()
        val state = if (isConnected) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE

        tile.state = state
        tile.icon = Icon.createWithResource(
            this,
            R.drawable.ic_notification
        )
        tile.label = getString(R.string.vpn_tile_label)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = if (isConnected) getString(R.string.vpn_connected) else getString(R.string.vpn_disconnected)
        }
        tile.updateTile()
    }

    /**
     * Applies the tap.
     *
     * @return true when this call already started an activity (and therefore
     *   collapsed the shade itself), so the caller must not start another.
     */
    private fun toggleConnection(): Boolean {
        val tile = qsTile ?: return false
        val isConnected = TunnelStatus.isActive()

        if (isConnected) {
            // Disconnect via AshaVpnService.ACTION_STOP so custom VPN, env vars, and guard transports tear down cleanly
            startService(
                Intent(this, com.ahoura.asha_scanner_ip.core.vpn.AshaVpnService::class.java)
                    .setAction(com.ahoura.asha_scanner_ip.core.vpn.AshaVpnService.ACTION_STOP)
            )
            tile.state = Tile.STATE_INACTIVE
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                tile.subtitle = getString(R.string.vpn_disconnected)
            }
            tile.updateTile()
            return false
        }

        // Connect. Proxy mode builds no TUN, so it needs no VPN consent — asking
        // would send the user to the app for a permission the session never uses.
        // VPN mode still always asks; it is the only mode that establishes a TUN.
        val permissionIntent =
            if (CoreConfig.proxyOnly(this)) null else VpnService.prepare(this)
        if (permissionIntent == null) {
            val prefs = getSharedPreferences(SETTINGS, MODE_PRIVATE)
            val transport = prefs.getString(DEFAULT_PROTOCOL, "wireguard")
                ?.trim()?.lowercase()?.ifBlank { "wireguard" } ?: "wireguard"
            val armed = prefs.getBoolean(CHAIN_ARMED, CHAIN_ARMED_DEFAULT)
            ContextCompat.startForegroundService(
                this,
                Intent(this, com.ahoura.asha_scanner_ip.core.vpn.AshaVpnService::class.java)
                    .setAction(com.ahoura.asha_scanner_ip.core.vpn.AshaVpnService.ACTION_START)
                    .putExtra(com.ahoura.asha_scanner_ip.core.vpn.AshaVpnService.EXTRA_TRANSPORT, transport)
                    .putExtra(
                        com.ahoura.asha_scanner_ip.core.vpn.AshaVpnService.EXTRA_CHAINED,
                        if (transport == "tor") TorManager.chainArmed(this) else (transport == "pow" || armed),
                    )
            )
            tile.state = Tile.STATE_ACTIVE
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                tile.subtitle = getString(R.string.vpn_connecting)
            }
            tile.updateTile()
            return false
        }

        // No VPN consent yet. A TileService cannot host the consent dialog, so
        // open the app and let it ask — silently logging left the user tapping a
        // tile that visibly did nothing.
        android.util.Log.w(LOG_TAG, "VPN permission required; opening the app to ask")
        openApp()
        return true
    }

    /**
     * Collapses the Quick Settings shade after a toggle.
     *
     * `startActivityAndCollapse` is the only supported way to do this, and it
     * insists on a real activity — hence [ShadeCollapseActivity], which finishes
     * immediately and draws nothing.
     *
     * Skipped when the consent path already ran: that path calls [openApp], which
     * collapses the shade itself, and starting a second activity on top would
     * cover the consent dialog.
     */
    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun collapseShade() {
        val intent = Intent(this, ShadeCollapseActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_NO_ANIMATION)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startActivityAndCollapse(
                    PendingIntent.getActivity(
                        this,
                        1,
                        intent,
                        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                    )
                )
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(intent)
            }
        } catch (error: Exception) {
            // Never let a cosmetic shade animation break the toggle: some OEM
            // shells restrict activity starts from a tile. The connect/disconnect
            // has already been issued by this point.
            android.util.Log.w(LOG_TAG, "Could not collapse the shade: ${error.message}")
        }
    }

    /**
     * Brings the app up so it can ask for VPN consent, and closes the shade.
     *
     * The `Intent` overload of `startActivityAndCollapse` throws on API 34+, and
     * the `PendingIntent` overload does not exist below it, so both are needed.
     */
    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun openApp() {
        val intent = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startActivityAndCollapse(
                PendingIntent.getActivity(
                    this,
                    0,
                    intent,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
            )
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }

    companion object {
        private const val LOG_TAG = "AetherTile"
        const val SETTINGS = "settings"
        const val DEFAULT_PROTOCOL = "default_protocol"
        const val CHAIN_ARMED = "chain_armed"
        const val CHAIN_ARMED_DEFAULT = false
    }
}
