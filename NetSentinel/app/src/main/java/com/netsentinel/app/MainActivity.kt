package com.netsentinel.app

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.lifecycle.lifecycleScope
import com.netsentinel.app.ui.MainViewModel
import com.netsentinel.app.ui.navigation.AppRoot
import com.netsentinel.app.ui.theme.NetSentinelTheme
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private val vm: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT), navigationBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT))
        super.onCreate(savedInstanceState)
        // Scan results are sensitive: hide content in the recents screen and block screenshots of other apps.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        lifecycleScope.launch { vm.intents.collect { runCatching { startActivity(it) } } }
        setContent { NetSentinelTheme { AppRoot(vm) } }
    }

    override fun onResume() {
        super.onResume()
        vm.refreshNetwork()
    }
}
