package com.phishguard.aegis.ui.deepscan

import com.phishguard.aegis.ui.PhisGuardColors
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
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
import com.phishguard.aegis.data.api.Phase2ScanResponse
import com.phishguard.aegis.util.UrlValidator
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch

data class DeepScanUiState(
    val url: String = "",
    val loading: Boolean = false,
    val error: String? = null,
    val validationError: String? = null,
)

class DeepScanViewModel(
    private val repo: ScanGateway,
    private val notifier: ScanResultNotifier = ScanResultNotifier.NONE,
) : ViewModel() {
    private val _state = MutableStateFlow(DeepScanUiState())
    val state: StateFlow<DeepScanUiState> = _state

    fun onUrlChange(value: String) {
        _state.value = _state.value.copy(url = value, validationError = null, error = null)
    }

    fun scan(onResult: (String, String, Phase2ScanResponse) -> Unit) {
        if (_state.value.loading) return // no duplicate submissions
        val input = _state.value.url.trim()
        val valid = when (val v = UrlValidator.validate(input)) {
            is UrlValidator.Result.Invalid -> {
                _state.value = _state.value.copy(validationError = v.reason)
                return
            }
            is UrlValidator.Result.Valid -> v
        }
        // Set loading synchronously so a rapid second tap cannot double-submit.
        _state.value = _state.value.copy(loading = true, error = null)
        viewModelScope.launch {
            try {
                when (val r = repo.deepScan(valid.url)) {
                    is ApiResult.Success -> {
                        notifier.onDeepResult(valid.url, r.data, r.historyId)
                        onResult(valid.displayUrl, valid.url, r.data)
                    }
                    is ApiResult.Error -> _state.value = _state.value.copy(error = r.message)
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
            initializer { DeepScanViewModel(repo, notifier) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DeepScanScreen(onBack: () -> Unit, onResult: (String, String, Phase2ScanResponse) -> Unit) {
    val context = LocalContext.current
    val app = context.applicationContext as PhisGuardApp
    val vm: DeepScanViewModel = viewModel(factory = DeepScanViewModel.factory(app.container.repository, app.container.scanNotifier))
    val state by vm.state.collectAsState()

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("DEEP SCAN — PHASE II", color = PhisGuardColors.Cyan) },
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
            modifier = Modifier.fillMaxSize().padding(padding).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text(
                "Runs campaign correlation, behaviour-change detection, predictive " +
                    "risk and forensic reporting. This can take up to a minute.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.8f),
            )
            OutlinedTextField(
                value = state.url,
                onValueChange = vm::onUrlChange,
                label = { Text("https://example.com") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                enabled = !state.loading,
            )
            state.validationError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            state.error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            Button(
                onClick = { vm.scan(onResult) },
                enabled = !state.loading && state.url.isNotBlank(),
                modifier = Modifier.fillMaxWidth(),
            ) {
                if (state.loading) {
                    CircularProgressIndicator(modifier = Modifier.padding(4.dp), strokeWidth = 2.dp)
                    Text("  Deep analysis running…")
                } else {
                    Text("RUN DEEP SCAN")
                }
            }
        }
    }
}
