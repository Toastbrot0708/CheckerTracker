package com.netsentinel.app.ui.navigation

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.Dashboard
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.Handyman
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.WifiFind
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavHostController
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.netsentinel.app.ui.MainViewModel
import com.netsentinel.app.ui.screens.AuditLogScreen
import com.netsentinel.app.ui.screens.AuthorizationsScreen
import com.netsentinel.app.ui.screens.BtDeviceDetailScreen
import com.netsentinel.app.ui.screens.EnvironmentScreen
import com.netsentinel.app.ui.screens.WifiApDetailScreen
import com.netsentinel.app.ui.tools.ToolScreen
import com.netsentinel.app.ui.tools.ToolsScreen
import com.netsentinel.app.ui.screens.CompareScreen
import com.netsentinel.app.ui.screens.DashboardScreen
import com.netsentinel.app.ui.screens.DatabaseScreen
import com.netsentinel.app.ui.screens.DeviceDetailScreen
import com.netsentinel.app.ui.screens.DevicesScreen
import com.netsentinel.app.ui.screens.FindingDetailScreen
import com.netsentinel.app.ui.screens.FindingsScreen
import com.netsentinel.app.ui.screens.HistoryScreen
import com.netsentinel.app.ui.screens.LicensesScreen
import com.netsentinel.app.ui.screens.OnboardingScreen
import com.netsentinel.app.ui.screens.ReportsScreen
import com.netsentinel.app.ui.screens.ScanScreen
import com.netsentinel.app.ui.screens.SettingsScreen
import com.netsentinel.app.ui.screens.TopologyScreen
import com.netsentinel.app.ui.theme.NsColors

object Routes {
    const val ONBOARDING = "onboarding"
    const val DASHBOARD = "dashboard"
    const val TOPOLOGY = "topology"
    const val DEVICES = "devices"
    const val FINDINGS = "findings"
    const val REPORTS = "reports"
    const val SCAN = "scan"
    const val DEVICE = "device/{key}"
    const val FINDING = "finding/{id}"
    const val HISTORY = "history"
    const val COMPARE = "compare/{a}/{b}"
    const val SETTINGS = "settings"
    const val AUDIT = "audit"
    const val DATABASE = "database"
    const val LICENSES = "licenses"
    const val TOOLS = "tools"
    const val TOOL = "tool/{id}"
    const val AUTHORIZATIONS = "authorizations"
    const val ENVIRONMENT = "environment"
    const val WIFI_AP = "wifi/{bssid}"
    const val BT_DEVICE = "bt/{address}"

    fun tool(id: String) = "tool/$id"
    fun authorizations(ssid: String? = null) = "authorizations" + (ssid?.let { "?ssid=${android.net.Uri.encode(it)}" } ?: "")
    fun wifiAp(bssid: String) = "wifi/${android.net.Uri.encode(bssid)}"
    fun btDevice(address: String) = "bt/${android.net.Uri.encode(address)}"

    fun device(key: String) = "device/${android.net.Uri.encode(key)}"
    fun finding(id: String) = "finding/$id"
    fun compare(a: Long, b: Long) = "compare/$a/$b"
    fun scan(mode: String? = null, baseline: Long? = null) = "scan?mode=${mode ?: ""}&baseline=${baseline ?: -1}&target="
    fun scanTarget(ip: String) = "scan?mode=SINGLE_DEVICE&baseline=-1&target=${android.net.Uri.encode(ip)}"
}

private data class Tab(val route: String, val label: String, val icon: ImageVector)

private val tabs = listOf(
    Tab(Routes.DASHBOARD, "Übersicht", Icons.Rounded.Dashboard),
    Tab(Routes.TOPOLOGY, "Netzwerk", Icons.Rounded.Hub),
    Tab(Routes.DEVICES, "Geräte", Icons.Rounded.Devices),
    Tab(Routes.FINDINGS, "Befunde", Icons.Rounded.BugReport),
    Tab(Routes.REPORTS, "Berichte", Icons.Rounded.Description),
)

private val titles = mapOf(
    Routes.DASHBOARD to "NetSentinel", Routes.TOPOLOGY to "Netzwerktopologie", Routes.DEVICES to "Geräte", Routes.FINDINGS to "Schwachstellen & Befunde",
    Routes.REPORTS to "Berichte & Export", Routes.HISTORY to "Scan-Verlauf", Routes.SETTINGS to "Einstellungen", Routes.AUDIT to "Protokoll",
    Routes.DATABASE to "Schwachstellendatenbank", Routes.LICENSES to "Lizenzen & Quellen", Routes.DEVICE to "Gerätedetails", Routes.FINDING to "Befunddetails",
    Routes.COMPARE to "Scan-Vergleich", Routes.TOOLS to "Werkzeuge", Routes.TOOL to "Werkzeug", Routes.AUTHORIZATIONS to "Aufträge & Freigaben",
    Routes.ENVIRONMENT to "Umgebung", Routes.WIFI_AP to "WLAN-Netz", Routes.BT_DEVICE to "Bluetooth-Gerät",
)

@Composable
fun AppRoot(vm: MainViewModel) {
    val settings by vm.settings.collectAsStateWithLifecycle()
    val nav = rememberNavController()
    val snackbar = remember { SnackbarHostState() }
    LaunchedEffect(Unit) { vm.messages.collect { snackbar.showSnackbar(it) } }
    val entry by nav.currentBackStackEntryAsState()
    val route = entry?.destination?.route ?: Routes.DASHBOARD
    val baseRoute = route.substringBefore('?')
    val isTab = tabs.any { it.route == baseRoute }
    val start = if (settings.onboardingDone) Routes.DASHBOARD else Routes.ONBOARDING

    Scaffold(
        containerColor = NsColors.Background,
        snackbarHost = { SnackbarHost(snackbar) },
        topBar = {
            if (baseRoute != Routes.ONBOARDING && baseRoute != "scan") {
                TopAppBar(
                    title = { Text(titles[baseRoute] ?: "NetSentinel", fontWeight = FontWeight.Bold) },
                    navigationIcon = {
                        if (!isTab) IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Zurück") }
                    },
                    actions = {
                        if (isTab) {
                            IconButton(onClick = { nav.navigate(Routes.ENVIRONMENT) }) { Icon(Icons.Rounded.WifiFind, "Umgebung") }
                            IconButton(onClick = { nav.navigate(Routes.TOOLS) }) { Icon(Icons.Rounded.Handyman, "Werkzeuge") }
                            IconButton(onClick = { nav.navigate(Routes.HISTORY) }) { Icon(Icons.Rounded.History, "Verlauf") }
                            IconButton(onClick = { nav.navigate(Routes.SETTINGS) }) { Icon(Icons.Rounded.Settings, "Einstellungen") }
                        }
                    },
                    colors = TopAppBarDefaults.topAppBarColors(containerColor = NsColors.Background, scrolledContainerColor = NsColors.Surface),
                )
            }
        },
        bottomBar = {
            AnimatedVisibility(isTab, enter = fadeIn(), exit = fadeOut()) {
                NavigationBar(containerColor = NsColors.Surface, tonalElevation = 0.dp) {
                    tabs.forEach { t ->
                        NavigationBarItem(
                            selected = baseRoute == t.route,
                            onClick = { nav.navigateTab(t.route) },
                            icon = { Icon(t.icon, t.label) },
                            label = { Text(t.label, maxLines = 1) },
                            colors = NavigationBarItemDefaults.colors(selectedIconColor = NsColors.Cyan, selectedTextColor = NsColors.Cyan, indicatorColor = NsColors.Cyan.copy(alpha = 0.14f),
                                unselectedIconColor = NsColors.Muted, unselectedTextColor = NsColors.Muted),
                        )
                    }
                }
            }
        },
    ) { padding ->
        Box(Modifier.padding(padding)) {
            NavHost(nav, startDestination = start,
                enterTransition = { fadeIn() + slideInHorizontally { it / 12 } }, exitTransition = { fadeOut() },
                popEnterTransition = { fadeIn() }, popExitTransition = { fadeOut() + slideOutHorizontally { it / 12 } }) {
                composable(Routes.ONBOARDING) { OnboardingScreen(vm) { nav.navigate(Routes.DASHBOARD) { popUpTo(Routes.ONBOARDING) { inclusive = true } } } }
                composable(Routes.DASHBOARD) { DashboardScreen(vm, nav) }
                composable(Routes.TOPOLOGY) { TopologyScreen(vm, nav) }
                composable(Routes.DEVICES) { DevicesScreen(vm, nav) }
                composable(Routes.FINDINGS) { FindingsScreen(vm, nav) }
                composable(Routes.REPORTS) { ReportsScreen(vm, nav) }
                composable("scan?mode={mode}&baseline={baseline}&target={target}", arguments = listOf(
                    navArgument("mode") { type = NavType.StringType; defaultValue = "" },
                    navArgument("baseline") { type = NavType.LongType; defaultValue = -1L },
                    navArgument("target") { type = NavType.StringType; defaultValue = "" },
                )) { e ->
                    ScanScreen(vm, nav, e.arguments?.getString("mode").orEmpty(), e.arguments?.getLong("baseline")?.takeIf { it > 0 }, e.arguments?.getString("target").orEmpty())
                }
                composable(Routes.DEVICE, arguments = listOf(navArgument("key") { type = NavType.StringType })) { e -> DeviceDetailScreen(vm, nav, android.net.Uri.decode(e.arguments?.getString("key").orEmpty())) }
                composable(Routes.FINDING, arguments = listOf(navArgument("id") { type = NavType.StringType })) { e -> FindingDetailScreen(vm, nav, e.arguments?.getString("id").orEmpty()) }
                composable(Routes.HISTORY) { HistoryScreen(vm, nav) }
                composable(Routes.COMPARE, arguments = listOf(navArgument("a") { type = NavType.LongType }, navArgument("b") { type = NavType.LongType })) { e ->
                    CompareScreen(vm, nav, e.arguments!!.getLong("a"), e.arguments!!.getLong("b"))
                }
                composable(Routes.SETTINGS) { SettingsScreen(vm, nav) }
                composable(Routes.AUDIT) { AuditLogScreen(vm) }
                composable(Routes.DATABASE) { DatabaseScreen(vm) }
                composable(Routes.LICENSES) { LicensesScreen() }
                composable(Routes.TOOLS) { ToolsScreen(nav) }
                composable(Routes.ENVIRONMENT) { EnvironmentScreen(nav, vm) }
                composable(Routes.WIFI_AP, arguments = listOf(navArgument("bssid") { type = NavType.StringType })) { e ->
                    WifiApDetailScreen(android.net.Uri.decode(e.arguments?.getString("bssid").orEmpty()), nav, vm)
                }
                composable(Routes.BT_DEVICE, arguments = listOf(navArgument("address") { type = NavType.StringType })) { e ->
                    BtDeviceDetailScreen(android.net.Uri.decode(e.arguments?.getString("address").orEmpty()))
                }
                composable(Routes.TOOL, arguments = listOf(navArgument("id") { type = NavType.StringType })) { e -> ToolScreen(e.arguments?.getString("id").orEmpty(), vm) }
                composable("authorizations?ssid={ssid}", arguments = listOf(navArgument("ssid") { type = NavType.StringType; nullable = true; defaultValue = null })) { e ->
                    AuthorizationsScreen(vm, e.arguments?.getString("ssid"))
                }
            }
        }
    }
}

fun NavHostController.navigateTab(route: String) = navigate(route) {
    popUpTo(Routes.DASHBOARD) { saveState = true }
    launchSingleTop = true
    restoreState = true
}
