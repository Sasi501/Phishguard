package com.phishguard.aegis.ui.browser

import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.webkit.SslErrorHandler
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.phishguard.aegis.PhisGuardApp
import com.phishguard.aegis.ui.PhisGuardColors
import com.phishguard.aegis.data.ApiResult
import com.phishguard.aegis.data.ScanGateway
import com.phishguard.aegis.data.ScanResultNotifier
import com.phishguard.aegis.util.UrlValidator
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import java.net.URI

/** A URL cleared for display/navigation: sanitized label + real target. */
data class BrowserNav(val display: String, val target: String, val level: String?)

sealed interface BrowserPhase {
    data object Idle : BrowserPhase
    data class Checking(val display: String) : BrowserPhase
    data class Blocked(val nav: BrowserNav) : BrowserPhase
    data class Confirm(val nav: BrowserNav) : BrowserPhase
    data class Browsing(val nav: BrowserNav) : BrowserPhase
    data class Failed(val message: String, val display: String?) : BrowserPhase
    data class Invalid(val message: String) : BrowserPhase
}

data class BrowserUiState(
    val phase: BrowserPhase = BrowserPhase.Idle,
    /** Cross-host navigation awaiting user confirmation + rescan. */
    val pendingNav: String? = null,
    /** "RETURN TO PREVIOUS PAGE" is meaningful only mid-session. */
    val canReturn: Boolean = false,
    /** Last main-frame load error shown as a banner over the WebView. */
    val webError: String? = null,
)

/**
 * Opt-in in-app browser gate. Every destination — initial URL and every
 * cross-host navigation/redirect — goes through the backend scan pipeline
 * before the WebView is allowed to load it. Network/backend failure is never
 * treated as safe.
 */
class BrowserViewModel(
    private val repo: ScanGateway,
    private val notifier: ScanResultNotifier = ScanResultNotifier.NONE,
) : ViewModel() {

    private val _state = MutableStateFlow(BrowserUiState())
    val state: StateFlow<BrowserUiState> = _state

    /** Host of the page currently loaded in the WebView (last scanned target). */
    private var currentHost: String? = null
    /** Previous browsing context, restored when a pending-nav scan blocks. */
    private var lastBrowsing: BrowserNav? = null
    private var lastAttempted: String? = null

    fun start(rawUrl: String?) {
        if (_state.value.phase is BrowserPhase.Checking) return
        when (val v = UrlValidator.validate(rawUrl.orEmpty())) {
            is UrlValidator.Result.Invalid ->
                _state.value = BrowserUiState(phase = BrowserPhase.Invalid(v.reason))
            is UrlValidator.Result.Valid -> runScan(v.displayUrl, v.url)
        }
    }

    /** User accepted the suspicious/unknown warning — load the scanned page. */
    fun proceed() {
        val p = _state.value.phase
        if (p is BrowserPhase.Confirm) {
            currentHost = hostOf(p.nav.target)
            lastBrowsing = p.nav
            _state.value = _state.value.copy(phase = BrowserPhase.Browsing(p.nav), canReturn = false)
        }
    }

    /** "Scan & continue" on the cross-host navigation dialog. */
    fun confirmPendingNav() {
        val pending = _state.value.pendingNav ?: return
        _state.value = _state.value.copy(pendingNav = null)
        when (val v = UrlValidator.validate(pending)) {
            is UrlValidator.Result.Invalid -> Unit // unsafe schemes never reach here
            is UrlValidator.Result.Valid -> runScan(v.displayUrl, v.url, fromPendingNav = true)
        }
    }

    fun cancelPendingNav() {
        _state.value = _state.value.copy(pendingNav = null)
    }

    /** Return to the previously loaded page after a blocked pending-nav scan. */
    fun returnToSite() {
        val b = lastBrowsing
        _state.value = if (b != null) {
            _state.value.copy(phase = BrowserPhase.Browsing(b), canReturn = false)
        } else {
            _state.value.copy(phase = BrowserPhase.Idle)
        }
    }

    fun retry() {
        lastAttempted?.let { start(it) }
    }

    private fun runScan(display: String, target: String, fromPendingNav: Boolean = false) {
        lastAttempted = target
        _state.value = _state.value.copy(
            phase = BrowserPhase.Checking(display),
            pendingNav = null,
            webError = null,
        )
        viewModelScope.launch {
            when (val r = repo.scan(target)) {
                is ApiResult.Error -> {
                    _state.value = if (fromPendingNav && lastBrowsing != null) {
                        // Keep the user on their current page; surface the failure.
                        _state.value.copy(
                            phase = BrowserPhase.Browsing(lastBrowsing!!),
                            canReturn = false,
                            webError = "Couldn't scan the new site (${r.message}) — navigation blocked.",
                        )
                    } else {
                        _state.value.copy(phase = BrowserPhase.Failed(r.message, display))
                    }
                }
                is ApiResult.Success -> {
                    notifier.onScanResult(target, r.data, r.historyId)
                    val level = r.data.ensembleRiskLevel?.lowercase()
                    val nav = BrowserNav(
                        display = UrlValidator.sanitizeForStorage(display),
                        target = target,
                        level = r.data.ensembleRiskLevel,
                    )
                    _state.value = when (level) {
                        "phishing" -> _state.value.copy(
                            phase = BrowserPhase.Blocked(nav),
                            canReturn = fromPendingNav && lastBrowsing != null,
                        )
                        "safe", "low" -> {
                            currentHost = hostOf(target)
                            lastBrowsing = nav
                            _state.value.copy(phase = BrowserPhase.Browsing(nav), canReturn = false)
                        }
                        else -> _state.value.copy(
                            phase = BrowserPhase.Confirm(nav),
                            canReturn = fromPendingNav && lastBrowsing != null,
                        )
                    }
                }
            }
        }
    }

    /**
     * WebViewClient gate. Returns true when the WebView must NOT load [url].
     * - Non-http(s) schemes are always blocked (no external intent launch).
     * - Same-host main-frame navigations are allowed.
     * - Cross-host main-frame navigations (incl. redirects) are blocked and
     *   surfaced for explicit scan-and-confirm.
     */
    fun onNavigationRequest(url: String, isForMainFrame: Boolean): Boolean {
        val scheme = try { URI(url).scheme?.lowercase() } catch (e: Exception) { null }
        if (scheme != "http" && scheme != "https") return true
        if (!isForMainFrame) return false
        val host = hostOf(url) ?: return true // unparsable authority → block
        val current = currentHost ?: return true // no verified origin → block
        if (host == current) return false
        _state.value = _state.value.copy(pendingNav = url)
        return true
    }

    fun onMainFrameError(description: String?) {
        _state.value = _state.value.copy(
            webError = description ?: "This page failed to load.",
        )
    }

    fun clearWebError() {
        _state.value = _state.value.copy(webError = null)
    }

    private fun hostOf(url: String): String? =
        try { URI(url).host?.lowercase() } catch (e: Exception) { null }

    companion object {
        fun factory(repo: ScanGateway, notifier: ScanResultNotifier = ScanResultNotifier.NONE) =
            viewModelFactory { initializer { BrowserViewModel(repo, notifier) } }
    }
}

@SuppressLint("SetJavaScriptEnabled")
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BrowserScreen(initialUrl: String?, onBack: () -> Unit) {
    val context = LocalContext.current
    val app = context.applicationContext as PhisGuardApp
    val vm: BrowserViewModel = viewModel(
        factory = BrowserViewModel.factory(app.container.repository, app.container.scanNotifier),
    )
    val state by vm.state.collectAsState()

    LaunchedEffect(Unit) { vm.start(initialUrl) }

    fun openExternal(url: String) {
        try {
            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (e: ActivityNotFoundException) {
            // No handler — the in-app gate remains the safe path.
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("IN APP BROWSER", color = PhisGuardColors.Cyan) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface),
            )
        }
    ) { padding ->
        Column(modifier = Modifier.fillMaxSize().padding(padding)) {
            when (val p = state.phase) {
                is BrowserPhase.Checking -> GateCard(
                    title = "SCANNING WITH PHISHGUARD",
                    body = "Checking ${p.display} before opening…",
                    color = PhisGuardColors.Cyan,
                ) {
                    CircularProgressIndicator(strokeWidth = 2.dp)
                }

                is BrowserPhase.Invalid -> GateCard(
                    title = "INVALID LINK",
                    body = p.message,
                    color = MaterialTheme.colorScheme.error,
                ) {
                    OutlinedButton(onClick = onBack, modifier = Modifier.fillMaxWidth()) {
                        Text("GO BACK")
                    }
                }

                is BrowserPhase.Failed -> GateCard(
                    title = "SCAN UNAVAILABLE",
                    body = "PhishGuard could not verify this link (${p.message}). " +
                        "The page will not be opened in-app.",
                    color = MaterialTheme.colorScheme.error,
                ) {
                    Button(onClick = { vm.retry() }, modifier = Modifier.fillMaxWidth()) {
                        Text("RETRY SCAN")
                    }
                    p.display?.let { d ->
                        OutlinedButton(
                            onClick = { openExternal(d) },
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text("OPEN EXTERNALLY") }
                    }
                    OutlinedButton(onClick = onBack, modifier = Modifier.fillMaxWidth()) {
                        Text("GO BACK")
                    }
                }

                is BrowserPhase.Blocked -> GateCard(
                    title = "PHISHING SITE BLOCKED",
                    body = "PhishGuard flagged ${p.nav.display} as phishing " +
                        "(risk: ${p.nav.level ?: "unknown"}). It will not be opened in-app.",
                    color = PhisGuardColors.Red,
                ) {
                    OutlinedButton(
                        onClick = { openExternal(p.nav.target) },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("OPEN EXTERNALLY ANYWAY") }
                    if (state.canReturn) {
                        OutlinedButton(
                            onClick = { vm.returnToSite() },
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text("RETURN TO PREVIOUS PAGE") }
                    }
                    OutlinedButton(onClick = onBack, modifier = Modifier.fillMaxWidth()) {
                        Text("GO BACK")
                    }
                }

                is BrowserPhase.Confirm -> GateCard(
                    title = "SUSPICIOUS SITE",
                    body = "PhishGuard flagged ${p.nav.display} as suspicious " +
                        "(risk: ${p.nav.level ?: "unknown"}). Proceed only if you trust this site.",
                    color = PhisGuardColors.Amber,
                ) {
                    Button(onClick = { vm.proceed() }, modifier = Modifier.fillMaxWidth()) {
                        Text("PROCEED ANYWAY")
                    }
                    OutlinedButton(
                        onClick = { openExternal(p.nav.target) },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("OPEN EXTERNALLY") }
                    if (state.canReturn) {
                        OutlinedButton(
                            onClick = { vm.returnToSite() },
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text("RETURN TO PREVIOUS PAGE") }
                    }
                    OutlinedButton(onClick = onBack, modifier = Modifier.fillMaxWidth()) {
                        Text("GO BACK")
                    }
                }

                is BrowserPhase.Browsing -> BrowsingPane(
                    nav = p.nav,
                    vm = vm,
                    webError = state.webError,
                    modifier = Modifier.fillMaxSize(),
                )

                BrowserPhase.Idle -> GateCard(
                    title = "NOTHING TO OPEN",
                    body = "No link was provided for the in-app browser.",
                    color = MaterialTheme.colorScheme.onSurface,
                ) {
                    OutlinedButton(onClick = onBack, modifier = Modifier.fillMaxWidth()) {
                        Text("GO BACK")
                    }
                }
            }
        }
    }

    // Cross-host navigation: scan the destination before allowing it.
    state.pendingNav?.let { pending ->
        AlertDialog(
            onDismissRequest = { vm.cancelPendingNav() },
            title = { Text("LEAVE SCANNED SITE?") },
            text = {
                Text(
                    "This page wants to open a different site:\n\n" +
                        UrlValidator.sanitizeForStorage(pending) + "\n\n" +
                        "PhishGuard will scan it first. Unsafe destinations stay blocked.",
                )
            },
            confirmButton = {
                TextButton(onClick = { vm.confirmPendingNav() }) { Text("SCAN & CONTINUE") }
            },
            dismissButton = {
                TextButton(onClick = { vm.cancelPendingNav() }) { Text("STAY HERE") }
            },
        )
    }
}

@SuppressLint("SetJavaScriptEnabled")
@Composable
private fun BrowsingPane(
    nav: BrowserNav,
    vm: BrowserViewModel,
    webError: String?,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val webView = remember {
        WebView(context).apply {
            settings.javaScriptEnabled = true // required for real pages; no JS bridge added
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            settings.javaScriptCanOpenWindowsAutomatically = false
            settings.setSupportMultipleWindows(false)
            settings.mediaPlaybackRequiresUserGesture = true
            settings.safeBrowsingEnabled = true
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(
                    view: WebView,
                    request: WebResourceRequest,
                ): Boolean = vm.onNavigationRequest(request.url.toString(), request.isForMainFrame)

                override fun onReceivedSslError(
                    view: WebView,
                    handler: SslErrorHandler,
                    error: android.net.http.SslError,
                ) {
                    handler.cancel() // never bypass TLS errors
                }

                override fun onReceivedError(
                    view: WebView,
                    request: WebResourceRequest,
                    error: WebResourceError,
                ) {
                    if (request.isForMainFrame) {
                        vm.onMainFrameError(error.description?.toString())
                    }
                }

                override fun onPageStarted(
                    view: WebView,
                    url: String?,
                    favicon: android.graphics.Bitmap?,
                ) {
                    vm.clearWebError()
                }
            }
            webChromeClient = object : android.webkit.WebChromeClient() {
                override fun onCreateWindow(
                    view: WebView,
                    isDialog: Boolean,
                    isUserGesture: Boolean,
                    resultMsg: android.os.Message,
                ): Boolean = false // window.open / target=_blank stay blocked
            }
        }
    }
    DisposableEffect(Unit) {
        onDispose { webView.destroy() }
    }
    LaunchedEffect(nav.target) { webView.loadUrl(nav.target) }

    Column(modifier = modifier) {
        Card(
            colors = CardDefaults.cardColors(
                containerColor = PhisGuardColors.Cyan.copy(alpha = 0.12f),
            ),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 6.dp),
        ) {
            Text(
                "PhishGuard scan: ${nav.level ?: "checked"} — new sites are scanned before opening.",
                style = MaterialTheme.typography.labelSmall,
                color = PhisGuardColors.Cyan,
                modifier = Modifier.padding(8.dp),
            )
        }
        webError?.let {
            Text(
                it,
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(horizontal = 16.dp),
            )
        }
        AndroidView(
            factory = { webView },
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f),
        )
    }
}

@Composable
private fun GateCard(
    title: String,
    body: String,
    color: Color,
    actions: @Composable () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Card(
            colors = CardDefaults.cardColors(containerColor = color.copy(alpha = 0.12f)),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(title, color = color, fontWeight = FontWeight.Bold,
                    style = MaterialTheme.typography.titleMedium)
                Text(body, style = MaterialTheme.typography.bodyMedium)
            }
        }
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) { actions() }
    }
}
