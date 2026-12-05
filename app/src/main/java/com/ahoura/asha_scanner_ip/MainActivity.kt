package com.ahoura.asha_scanner_ip

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import com.ahoura.asha_scanner_ip.ui.AshaApp
import com.ahoura.asha_scanner_ip.ui.ScanViewModel
import com.ahoura.asha_scanner_ip.ui.theme.Asha_scanner_ipTheme

class MainActivity : ComponentActivity() {

    private val viewModel: ScanViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        runCatching {
            enableEdgeToEdge()
        }
        setContent {
            AshaApp(viewModel)
        }
    }

    override fun onResume() {
        super.onResume()
        // Foreground refresh, as ShardRefreshJob/ShardSubscription document:
        // both calls are rate-limited (6 h floor, ETag) and return immediately,
        // so opening the app repeatedly costs at most one small request.
        runCatching { com.ahoura.asha_scanner_ip.core.guard.ShardSubscription.refreshIfDue(applicationContext) }
        runCatching { com.ahoura.asha_scanner_ip.core.guard.RemotePolicy.refreshIfDue(applicationContext) }
    }
}
