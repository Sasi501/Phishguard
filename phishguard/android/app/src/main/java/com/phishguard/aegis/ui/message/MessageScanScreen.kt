package com.phishguard.aegis.ui.message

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
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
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
import com.phishguard.aegis.data.ApiResult
import com.phishguard.aegis.data.ScanGateway
import com.phishguard.aegis.data.ScanResultNotifier
import com.phishguard.aegis.data.api.AnalyzeResponse
import com.phishguard.aegis.ui.share.ShareUrl
import com.phishguard.aegis.util.ShareTextParser
import com.phishguard.aegis.util.UrlValidator
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch

/** Per-link outcome of a scan (single or batch). */
data class LinkOutcome(
    val url: ShareUrl,
    val status: Status = Status.PENDING,
    val riskLevel: String? = null,
    val scorePercent: Double? = null,
    val error: String? = null,
    val result: AnalyzeResponse? = null,
) {
    enum class Status { PENDING, SCANNING, DONE, FAILED }
}

data class MessageUiState(
    val message: String = "",
    val extracted: Boolean = false,
    val urls: List<ShareUrl> = emptyList(),
    val outcomes: List<LinkOutcome> = emptyList(),
    val notice: String? = null,
    val scanningAll: Boolean = false,
    val scanningIndex: Int = -1,
    val scanningOne: Int = -1,
)

/**
 * Manual message intake: the user pastes an SMS/email body (or the share
 * sheet delivers one — same parser). Extraction is purely textual; every
 * candidate passes [UrlValidator] and the existing scan pipeline. Nothing
 * is opened, fetched or executed automatically.
 */
class MessageScanViewModel(
    private val repo: ScanGateway,
    private val notifier: ScanResultNotifier = ScanResultNotifier.NONE,
) : ViewModel() {
    private val _state = MutableStateFlow(MessageUiState())
    val state: StateFlow<MessageUiState> = _state

    fun onMessageChange(value: String) {
        _state.value = MessageUiState(message = value)
    }

    /** Extract candidate links from the pasted message. No network calls. */
    fun extract() {
        val s = _state.value
        if (s.scanningAll || s.scanningOne >= 0) return
        val candidates = ShareTextParser.extract(s.message)
        val valid = candidates.mapNotNull { raw ->
            when (val v = UrlValidator.validate(raw)) {
                is UrlValidator.Result.Valid -> ShareUrl(v.displayUrl, v.url)
                is UrlValidator.Result.Invalid -> null
            }
        }.distinctBy { it.target }
        _state.value = s.copy(
            extracted = true,
            urls = valid,
            outcomes = valid.map { LinkOutcome(it) },
            notice = when {
                candidates.isEmpty() ->
                    "No links found in this message. Paste the full message text."
                valid.isEmpty() ->
                    "No valid http(s) links found. Only web URLs can be scanned."
                valid.size > 1 ->
                    "${valid.size} links found — scan individually or scan all. " +
                        "Shortened links are flagged for extra scrutiny by the backend."
                else -> null
            },
        )
    }

    /**
     * Scan one extracted link, then hand the response to the caller for
     * navigation to the standard result screen.
     */
    fun scanOne(index: Int, onResult: (String, String, AnalyzeResponse) -> Unit) {
        val s = _state.value
        if (s.scanningAll || s.scanningOne >= 0 || index !in s.urls.indices) return
        _state.value = s.copy(scanningOne = index)
        viewModelScope.launch {
            val target = s.urls[index]
            val response = performScan(index)
            _state.value = _state.value.copy(scanningOne = -1)
            if (response != null) onResult(target.display, target.target, response)
        }
    }

    /**
     * Sequentially scan every extracted link. Per-link results land in
     * [MessageUiState.outcomes]; the UI stays responsive and duplicate
     * submissions are impossible while a batch is running.
     */
    fun scanAll() {
        val s = _state.value
        if (s.scanningAll || s.scanningOne >= 0 || s.urls.isEmpty()) return
        _state.value = s.copy(scanningAll = true, scanningIndex = -1)
        viewModelScope.launch {
            s.urls.indices.forEach { i ->
                _state.value = _state.value.copy(scanningIndex = i)
                performScan(i)
            }
            _state.value = _state.value.copy(scanningAll = false, scanningIndex = -1)
        }
    }

    /** Full result for a completed scan, for tap-through to the result screen. */
    fun resultFor(index: Int): Triple<String, String, AnalyzeResponse>? {
        val o = _state.value.outcomes.getOrNull(index) ?: return null
        val r = o.result ?: return null
        return Triple(o.url.display, o.url.target, r)
    }

    /** Runs one scan and records its outcome. Returns the response on success. */
    private suspend fun performScan(index: Int): AnalyzeResponse? {
        val target = _state.value.urls.getOrNull(index) ?: return null
        updateOutcome(index) { it.copy(status = LinkOutcome.Status.SCANNING, error = null) }
        return when (val r = repo.scan(target.target)) {
            is ApiResult.Success -> {
                notifier.onScanResult(target.target, r.data, r.historyId)
                updateOutcome(index) {
                    it.copy(
                        status = LinkOutcome.Status.DONE,
                        riskLevel = r.data.ensembleRiskLevel,
                        scorePercent = r.data.ensembleScorePercent,
                        result = r.data,
                    )
                }
                r.data
            }
            is ApiResult.Error -> {
                updateOutcome(index) {
                    it.copy(status = LinkOutcome.Status.FAILED, error = r.message)
                }
                null
            }
        }
    }

    private fun updateOutcome(index: Int, transform: (LinkOutcome) -> LinkOutcome) {
        val list = _state.value.outcomes.toMutableList()
        if (index in list.indices) {
            list[index] = transform(list[index])
            _state.value = _state.value.copy(outcomes = list)
        }
    }

    companion object {
        fun factory(repo: ScanGateway, notifier: ScanResultNotifier = ScanResultNotifier.NONE) =
            viewModelFactory { initializer { MessageScanViewModel(repo, notifier) } }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MessageScanScreen(
    onBack: () -> Unit,
    onScanResult: (String, String, AnalyzeResponse) -> Unit,
) {
    val context = LocalContext.current
    val app = context.applicationContext as PhisGuardApp
    val vm: MessageScanViewModel =
        viewModel(factory = MessageScanViewModel.factory(app.container.repository, app.container.scanNotifier))
    val state by vm.state.collectAsState()
    val busy = state.scanningAll || state.scanningOne >= 0

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("MESSAGE SCANNER", color = PhisGuardColors.Cyan) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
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
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                "Paste a suspicious SMS or email. PhishGuard finds web links " +
                    "and checks each one — links are never opened automatically.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.8f),
            )
            OutlinedTextField(
                value = state.message,
                onValueChange = vm::onMessageChange,
                label = { Text("Paste message text here") },
                minLines = 4,
                modifier = Modifier.fillMaxWidth(),
                enabled = !busy,
            )
            Button(
                onClick = vm::extract,
                enabled = !busy && state.message.isNotBlank(),
                modifier = Modifier.fillMaxWidth(),
            ) { Text("FIND LINKS") }

            state.notice?.let {
                Text(it, style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.8f))
            }

            if (state.urls.isNotEmpty()) {
                Text(
                    "${state.urls.size} LINK${if (state.urls.size == 1) "" else "S"} FOUND",
                    style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold,
                )
                if (state.scanningAll) {
                    LinearProgressIndicator(
                        progress = {
                            if (state.urls.isEmpty()) 0f
                            else (state.scanningIndex + 1).toFloat() / state.urls.size
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Text(
                        "Scanning ${state.scanningIndex + 1} of ${state.urls.size}…",
                        style = MaterialTheme.typography.bodySmall,
                        color = PhisGuardColors.Cyan,
                    )
                }
                state.outcomes.forEachIndexed { i, o ->
                    OutcomeCard(
                        outcome = o,
                        index = i,
                        enabled = !busy,
                        onScan = { vm.scanOne(i, onScanResult) },
                        onView = {
                            vm.resultFor(i)?.let { (d, t, r) -> onScanResult(d, t, r) }
                        },
                    )
                }
                OutlinedButton(
                    onClick = vm::scanAll,
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(if (state.scanningAll) "SCANNING ALL…" else "SCAN ALL LINKS")
                }
            }
        }
    }
}

@Composable
private fun OutcomeCard(
    outcome: LinkOutcome,
    index: Int,
    enabled: Boolean,
    onScan: () -> Unit,
    onView: () -> Unit,
) {
    val accent = when (outcome.status) {
        LinkOutcome.Status.DONE -> when (outcome.riskLevel?.lowercase()) {
            "safe", "low" -> PhisGuardColors.Green
            "suspicious", "medium" -> PhisGuardColors.Amber
            "phishing", "high" -> PhisGuardColors.Red
            else -> PhisGuardColors.Muted
        }
        LinkOutcome.Status.FAILED -> PhisGuardColors.Red
        else -> PhisGuardColors.Cyan
    }
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier
            .fillMaxWidth()
            .then(
                if (outcome.status == LinkOutcome.Status.DONE) {
                    Modifier.clickable(enabled = enabled, onClick = onView)
                } else Modifier
            ),
    ) {
        Row(
            modifier = Modifier.padding(12.dp).fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text("${index + 1}. ${outcome.url.display}",
                    maxLines = 2, style = MaterialTheme.typography.bodyMedium)
                Text(
                    when (outcome.status) {
                        LinkOutcome.Status.PENDING -> "Ready to scan"
                        LinkOutcome.Status.SCANNING -> "Scanning…"
                        LinkOutcome.Status.DONE ->
                            "${outcome.riskLevel ?: "done"}" +
                                (outcome.scorePercent?.let { " · ${"%.1f".format(it)}%" } ?: "")
                        LinkOutcome.Status.FAILED -> outcome.error ?: "Scan failed"
                    },
                    color = accent,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            if (outcome.status == LinkOutcome.Status.PENDING || outcome.status == LinkOutcome.Status.FAILED) {
                Button(onClick = onScan, enabled = enabled) { Text("SCAN") }
            }
            if (outcome.status == LinkOutcome.Status.SCANNING) {
                CircularProgressIndicator(modifier = Modifier.padding(4.dp), strokeWidth = 2.dp)
            }
        }
    }
}
