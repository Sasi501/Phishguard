package com.phishguard.aegis.ui.navigation

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.navigation.NavHostController
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.phishguard.aegis.ScanNavIntake
import com.phishguard.aegis.ShareIntake
import com.phishguard.aegis.data.api.AnalyzeResponse
import com.phishguard.aegis.data.api.Phase2ScanResponse
import com.phishguard.aegis.ui.browser.BrowserScreen
import com.phishguard.aegis.ui.deepscan.DeepScanScreen
import com.phishguard.aegis.ui.document.DocumentScreen
import com.phishguard.aegis.ui.investigations.InvestigationsScreen
import com.phishguard.aegis.ui.history.HistoryItem
import com.phishguard.aegis.ui.history.HistoryResultScreen
import com.phishguard.aegis.ui.history.HistoryScreen
import com.phishguard.aegis.ui.home.HomeScreen
import com.phishguard.aegis.ui.message.MessageScanScreen
import com.phishguard.aegis.ui.qr.QrScanScreen
import com.phishguard.aegis.ui.result.DeepResultScreen
import com.phishguard.aegis.ui.result.ScanResultScreen
import com.phishguard.aegis.ui.scan.ScanScreen
import com.phishguard.aegis.ui.settings.SettingsScreen
import com.phishguard.aegis.ui.share.ShareScanScreen

object Routes {
    const val HOME = "home"
    const val SCAN = "scan"
    const val DEEP_SCAN = "deep_scan"
    const val RESULT = "result"
    const val DEEP_RESULT = "deep_result"
    const val HISTORY = "history"
    const val SETTINGS = "settings"
    const val SHARE = "share"
    const val MESSAGE = "message"
    const val QR = "qr"
    const val DOCUMENT = "document"
    const val INVESTIGATIONS = "investigations"
    const val HISTORY_RESULT = "history_result/{historyId}"
    const val BROWSER = "browser?url={url}"
}

/**
 * Holds the most recent scan payloads for result screens. Scan payloads never
 * contain HTML or credential values, so keeping them in memory is safe.
 */
object ResultHolder {
    var scanUrl: String? = null
    var scanResult: AnalyzeResponse? = null
    /** Real (unmasked) scan destination — used only for browser/external open. */
    var scanTargetUrl: String? = null
    var deepUrl: String? = null
    var deepResult: Phase2ScanResponse? = null
    /** Real deep-scan destination — used only for browser/external open. */
    var deepTargetUrl: String? = null

    fun setScan(displayUrl: String, result: AnalyzeResponse, targetUrl: String? = null) {
        scanUrl = displayUrl; scanResult = result
        scanTargetUrl = targetUrl ?: displayUrl
    }

    fun setDeep(displayUrl: String, result: Phase2ScanResponse, targetUrl: String? = null) {
        deepUrl = displayUrl; deepResult = result
        deepTargetUrl = targetUrl ?: displayUrl
    }
}

@Composable
fun AegisNavHost(navController: NavHostController = rememberNavController()) {
    // Shared links delivered via ACTION_SEND / ACTION_VIEW intents.
    val sharePayload by ShareIntake.pending.collectAsState()
    LaunchedEffect(sharePayload?.id) {
        if (sharePayload != null) {
            navController.navigate(Routes.SHARE) { launchSingleTop = true }
        }
    }
    // Notification tap-throughs: resolve a history id to its stored result.
    val scanNav by ScanNavIntake.pending.collectAsState()
    LaunchedEffect(scanNav?.nonce) {
        scanNav?.let { navController.navigate("history_result/${it.historyId}") }
    }
    NavHost(navController = navController, startDestination = Routes.HOME) {
        composable(Routes.HOME) {
            HomeScreen(
                onScan = { navController.navigate(Routes.SCAN) },
                onDeepScan = { navController.navigate(Routes.DEEP_SCAN) },
                onMessage = { navController.navigate(Routes.MESSAGE) },
                onQr = { navController.navigate(Routes.QR) },
                onDocument = { navController.navigate(Routes.DOCUMENT) },
                onInvestigations = { navController.navigate(Routes.INVESTIGATIONS) },
                onHistory = { navController.navigate(Routes.HISTORY) },
                onSettings = { navController.navigate(Routes.SETTINGS) },
            )
        }
        composable(Routes.SCAN) {
            ScanScreen(
                onBack = { navController.popBackStack() },
                onResult = { display, target, res ->
                    ResultHolder.setScan(display, res, target)
                    navController.navigate(Routes.RESULT)
                },
            )
        }
        composable(Routes.DEEP_SCAN) {
            DeepScanScreen(
                onBack = { navController.popBackStack() },
                onResult = { display, target, res ->
                    ResultHolder.setDeep(display, res, target)
                    navController.navigate(Routes.DEEP_RESULT)
                },
            )
        }
        composable(Routes.RESULT) {
            ScanResultScreen(
                onBack = { navController.popBackStack() },
                onBrowse = { target ->
                    navController.navigate("browser?url=${android.net.Uri.encode(target)}")
                },
            )
        }
        composable(Routes.DEEP_RESULT) {
            DeepResultScreen(
                onBack = { navController.popBackStack() },
                onBrowse = { target ->
                    navController.navigate("browser?url=${android.net.Uri.encode(target)}")
                },
            )
        }
        composable(Routes.SHARE) {
            ShareScanScreen(
                onBack = { navController.popBackStack() },
                onScanResult = { display, target, res ->
                    ResultHolder.setScan(display, res, target)
                    navController.navigate(Routes.RESULT)
                },
                onDeepResult = { display, target, res ->
                    ResultHolder.setDeep(display, res, target)
                    navController.navigate(Routes.DEEP_RESULT)
                },
            )
        }
        composable(Routes.MESSAGE) {
            MessageScanScreen(
                onBack = { navController.popBackStack() },
                onScanResult = { display, target, res ->
                    ResultHolder.setScan(display, res, target)
                    navController.navigate(Routes.RESULT)
                },
            )
        }
        composable(Routes.QR) {
            QrScanScreen(
                onBack = { navController.popBackStack() },
                onScanResult = { display, target, res ->
                    ResultHolder.setScan(display, res, target)
                    navController.navigate(Routes.RESULT)
                },
            )
        }
        composable(Routes.HISTORY) {
            HistoryScreen(
                onBack = { navController.popBackStack() },
                onOpenScan = { item ->
                    item.scanResult?.let { res ->
                        ResultHolder.setScan(item.url, res)
                        navController.navigate(Routes.RESULT)
                    }
                },
                onOpenDeep = { item ->
                    item.deepResult?.let { res ->
                        ResultHolder.setDeep(item.url, res)
                        navController.navigate(Routes.DEEP_RESULT)
                    }
                },
            )
        }
        composable(
            route = Routes.HISTORY_RESULT,
            arguments = listOf(navArgument("historyId") { type = NavType.LongType }),
        ) { entry ->
            val id = entry.arguments?.getLong("historyId") ?: -1L
            HistoryResultScreen(
                historyId = id,
                onBack = { navController.popBackStack() },
                onItem = { item: HistoryItem ->
                    ScanNavIntake.consume()
                    item.deepResult?.let { res ->
                        ResultHolder.setDeep(item.url, res)
                        navController.navigate(Routes.DEEP_RESULT)
                    } ?: item.scanResult?.let { res ->
                        ResultHolder.setScan(item.url, res)
                        navController.navigate(Routes.RESULT)
                    } ?: navController.popBackStack()
                },
            )
        }
        composable(
            route = Routes.BROWSER,
            arguments = listOf(
                navArgument("url") {
                    type = NavType.StringType
                    nullable = true
                    defaultValue = null
                },
            ),
        ) { entry ->
            BrowserScreen(
                initialUrl = entry.arguments?.getString("url"),
                onBack = { navController.popBackStack() },
            )
        }
        composable(Routes.DOCUMENT) {
            DocumentScreen(onBack = { navController.popBackStack() })
        }
        composable(Routes.INVESTIGATIONS) {
            InvestigationsScreen(onBack = { navController.popBackStack() })
        }
        composable(Routes.SETTINGS) {
            SettingsScreen(onBack = { navController.popBackStack() })
        }
    }
}
