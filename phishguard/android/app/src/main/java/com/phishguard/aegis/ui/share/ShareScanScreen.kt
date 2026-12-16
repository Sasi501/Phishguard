package com.phishguard.aegis.ui.share

import com.phishguard.aegis.ui.PhisGuardColors
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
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
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.phishguard.aegis.PhisGuardApp
import com.phishguard.aegis.ShareIntake
import com.phishguard.aegis.data.ApiResult
import com.phishguard.aegis.data.ScanGateway
import com.phishguard.aegis.data.ScanResultNotifier
import com.phishguard.aegis.data.api.AnalyzeResponse
import com.phishguard.aegis.data.api.Phase2ScanResponse
import com.phishguard.aegis.util.ShareTextParser
import com.phishguard.aegis.util.UrlValidator
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch

/** A validated shared link: display value (sanitized) vs. real scan target. */
data class ShareUrl(val display: String, val target: String)

data class ShareUiState(
    val loaded: Boolean = false,
    val urls: List<ShareUrl> = emptyList(),
    val selected: Int = 0,
    val loading: Boolean = false,
    val error: String? = null,
    val notice: String? = null,
)

class ShareScanViewModel(
    private val repo: ScanGateway,
    private val notifier: ScanResultNotifier = ScanResultNotifier.NONE,
) : ViewModel() {
    private val _state = MutableStateFlow(ShareUiState())
    val state: StateFlow<ShareUiState> = _state

    /** Id of the payload already loaded — a NEW share must reload the screen. */
    private var loadedId: Long? = null

    /** Parse shared text once per payload; invalid candidates dropped conservatively. */
    fun load(payload: ShareIntake.Payload?) {
        if (payload == null) {
            if (!_state.value.loaded) {
                _state.value = ShareUiState(
                    loaded = true,
                    notice = "No shared content was received.",
                )
            }
            return
        }
        if (payload.id == loadedId) return
        loadedId = payload.id
        if (payload?.isUnsupported == true) {
            _state.value = ShareUiState(
                loaded = true,
                notice = when (payload.unsupportedKind) {
                    "image" -> "Shared images can't be scanned for links. " +
                        "Please share the URL as text instead."
                    else -> "This shared content type isn't supported. " +
                        "Please share a link as text."
                },
            )
            return
        }
        val candidates = ShareTextParser.extract(payload?.text)
        val valid = candidates.mapNotNull { raw ->
            when (val v = UrlValidator.validate(raw)) {
                is UrlValidator.Result.Valid -> ShareUrl(v.displayUrl, v.url)
                is UrlValidator.Result.Invalid -> null
            }
        }.distinctBy { it.target }
        _state.value = ShareUiState(
            loaded = true,
            urls = valid,
            selected = 0,
            notice = when {
                candidates.isEmpty() -> "No URL was found in the shared content."
                valid.isEmpty() -> "The shared content did not contain a valid http(s) URL."
                valid.size > 1 -> "Multiple links found — select one to scan. Nothing is scanned automatically."
                else -> null
            },
        )
    }

    fun select(index: Int) {
        if (!_state.value.loading) {
            _state.value = _state.value.copy(selected = index, error = null)
        }
    }

    fun scan(deep: Boolean, onScan: (String, String, AnalyzeResponse) -> Unit, onDeep: (String, String, Phase2ScanResponse) -> Unit) {
        val s = _state.value
        if (s.loading || s.urls.isEmpty()) return
        val sel = s.urls[s.selected]
        // Set loading synchronously so a rapid second tap cannot double-submit.
        _state.value = _state.value.copy(loading = true, error = null)
        viewModelScope.launch {
            try {
                if (deep) {
                    when (val r = repo.deepScan(sel.target)) {
                        is ApiResult.Success -> {
                            notifier.onDeepResult(sel.target, r.data, r.historyId)
                            onDeep(sel.display, sel.target, r.data)
                        }
                        is ApiResult.Error -> _state.value = _state.value.copy(error = r.message)
                    }
                } else {
                    when (val r = repo.scan(sel.target)) {
                        is ApiResult.Success -> {
                            notifier.onScanResult(sel.target, r.data, r.historyId)
                            onScan(sel.display, sel.target, r.data)
                        }
                        is ApiResult.Error -> _state.value = _state.value.copy(error = r.message)
                    }
                }
            } finally {
                // M78 — loading must reset on success, error, timeout AND
                // coroutine cancellation so the button can never wedge.
                _state.value = _state.value.copy(loading = false)
            }
        }
    }

    companion object {
        fun factory(repo: ScanGateway, notifier: ScanResultNotifier = ScanResultNotifier.NONE) = viewModelFactory {
            initializer { ShareScanViewModel(repo, notifier) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ShareScanScreen(
    onBack: () -> Unit,
    onScanResult: (String, String, AnalyzeResponse) -> Unit,
    onDeepResult: (String, String, Phase2ScanResponse) -> Unit,
) {
    val context = LocalContext.current
    val app = context.applicationContext as PhisGuardApp
    val vm: ShareScanViewModel = viewModel(factory = ShareScanViewModel.factory(app.container.repository, app.container.scanNotifier))
    val state by vm.state.collectAsState()
    // Capture the payload once — ShareIntake is cleared when leaving.
    val payload = remember { ShareIntake.pending.value }
    LaunchedEffect(Unit) { vm.load(payload) }

    fun dismiss() {
        ShareIntake.consume()
        onBack()
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("SHARED LINK", color = PhisGuardColors.Cyan) },
                navigationIcon = {
                    IconButton(onClick = ::dismiss) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface),
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            state.notice?.let {
                Text(it, style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.8f))
            }
            if (state.urls.size > 1) {
                Text("Select the link you want PhishGuard to analyze:",
                    style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
            }
            state.urls.forEachIndexed { i, su ->
                val selected = i == state.selected
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(enabled = !state.loading) { vm.select(i) },
                    colors = CardDefaults.cardColors(
                        containerColor = if (selected) PhisGuardColors.Cyan.copy(alpha = 0.15f)
                        else MaterialTheme.colorScheme.surface,
                    ),
                ) {
                    Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(su.display, maxLines = 2, style = MaterialTheme.typography.bodyMedium)
                            if (selected) {
                                Text("SELECTED", color = PhisGuardColors.Cyan,
                                    style = MaterialTheme.typography.labelSmall)
                            }
                        }
                    }
                }
            }
            state.error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            if (state.urls.isNotEmpty()) {
                Button(
                    onClick = {
                        ShareIntake.consume()
                        vm.scan(deep = false, onScan = onScanResult, onDeep = onDeepResult)
                    },
                    enabled = !state.loading,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    if (state.loading) {
                        CircularProgressIndicator(modifier = Modifier.padding(4.dp), strokeWidth = 2.dp)
                        Text("  Analyzing…")
                    } else {
                        Text("SCAN LINK")
                    }
                }
                OutlinedButton(
                    onClick = {
                        ShareIntake.consume()
                        vm.scan(deep = true, onScan = onScanResult, onDeep = onDeepResult)
                    },
                    enabled = !state.loading,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("DEEP SCAN (PHASE II)")
                }
            }
        }
    }
}
