package com.ahoura.asha_scanner_ip.core.guard

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Log
import android.widget.RemoteViews
import com.ahoura.asha_scanner_ip.MainActivity
import com.ahoura.asha_scanner_ip.R
import com.ahoura.asha_scanner_ip.core.vpn.VpnManager
import com.ahoura.asha_scanner_ip.core.vpn.VpnStatus

/**
 * 1-tap Home-Screen Connect Widget (inspired by Arman VPN's ConnectWidget).
 *
 * Displays live connection state (emerald = connected, amber = connecting,
 * slate = off) and toggles Asha VPN with a single tap without opening the app
 * once VPN permission has been granted.
 */
class AshaConnectWidget : AppWidgetProvider() {

    override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) {
        val state = currentState(context)
        synchronized(Companion) { lastState = state }
        manager.updateAppWidget(ids, buildViews(context, state))
    }

    class ToggleReceiver : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action != ACTION_TOGGLE) return
            val status = VpnManager.stats.value.status
            if (status.isActive) {
                VpnManager.stop(context)
            } else if (VpnService.prepare(context) != null) {
                openApp(context)
            } else {
                val transport = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
                    .getString("selected_transport", "pow")
                    ?.trim()
                    .orEmpty()
                    .ifBlank { "pow" }
                if (transport == "custom") {
                    openApp(context)
                } else {
                    try {
                        VpnManager.startTransport(context, transport)
                    } catch (e: Exception) {
                        Log.w(TAG, "Widget start failed, opening app: ${e.message}")
                        openApp(context)
                    }
                }
            }
            updateAll(context)
        }

        private fun openApp(context: Context) {
            runCatching {
                context.startActivity(
                    Intent(context, MainActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                )
            }
        }
    }

    private data class WidgetState(val phase: Int, val needsApp: Boolean)

    companion object {
        private const val TAG = "AshaConnectWidget"
        const val ACTION_TOGGLE = "com.ahoura.asha_scanner_ip.WIDGET_TOGGLE"
        private const val PHASE_OFF = 0
        private const val PHASE_CONNECTING = 1
        private const val PHASE_CONNECTED = 2

        private var lastState: WidgetState? = null

        fun updateAll(context: Context) {
            val app = context.applicationContext
            val state = currentState(app)
            synchronized(this) {
                if (state == lastState) return
                lastState = state
            }
            runCatching {
                val manager = AppWidgetManager.getInstance(app) ?: return
                val ids = manager.getAppWidgetIds(ComponentName(app, AshaConnectWidget::class.java))
                if (ids.isNotEmpty()) {
                    manager.updateAppWidget(ids, buildViews(app, state))
                }
            }
        }

        private fun currentState(context: Context): WidgetState {
            val status = VpnManager.stats.value.status
            val phase = when (status) {
                VpnStatus.CONNECTED -> PHASE_CONNECTED
                VpnStatus.CONNECTING, VpnStatus.DISCONNECTING -> PHASE_CONNECTING
                else -> PHASE_OFF
            }
            val needsApp = phase == PHASE_OFF && VpnService.prepare(context) != null
            return WidgetState(phase, needsApp)
        }

        private fun buildViews(context: Context, state: WidgetState): RemoteViews {
            val views = RemoteViews(context.packageName, R.layout.widget_asha_connect)
            val bgRes = when (state.phase) {
                PHASE_CONNECTED -> R.drawable.widget_btn_on
                PHASE_CONNECTING -> R.drawable.widget_btn_connecting
                else -> R.drawable.widget_btn_off
            }
            views.setInt(R.id.widget_button, "setBackgroundResource", bgRes)
            views.setContentDescription(
                R.id.widget_button,
                context.getString(
                    if (state.phase == PHASE_OFF) R.string.widget_connect else R.string.widget_disconnect
                ),
            )
            val pendingIntent = if (state.needsApp) {
                PendingIntent.getActivity(
                    context,
                    0,
                    Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
            } else {
                PendingIntent.getBroadcast(
                    context,
                    0,
                    Intent(context, ToggleReceiver::class.java).setAction(ACTION_TOGGLE),
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
            }
            views.setOnClickPendingIntent(R.id.widget_button, pendingIntent)
            return views
        }
    }
}
