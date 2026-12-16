package com.phishguard.aegis.ui.document

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material.icons.filled.Description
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
import com.phishguard.aegis.data.api.InvestigationSubmitResponse
import com.phishguard.aegis.ui.PhisGuardColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class DocumentUiState(
    val busy: Boolean = false,
    val fileName: String? = null,
    val result: InvestigationSubmitResponse? = null,
    val error: String? = null,
)

class DocumentViewModel(private val repo: ScanGateway) : ViewModel() {
    private val _state = MutableStateFlow(DocumentUiState())
    val state: StateFlow<DocumentUiState> = _state

    fun submit(uri: Uri, displayName: String?, mimeType: String?, context: android.content.Context) {
        _state.value = DocumentUiState(busy = true)
        viewModelScope.launch {
            val bytes = withContext(Dispatchers.IO) {
                try {
                    context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                } catch (_: Exception) { null }
            }
            if (bytes == null || bytes.isEmpty()) {
                _state.value = DocumentUiState(error = "Could not read the selected file.")
                return@launch
            }
            val name = displayName?.takeIf { it.isNotBlank() } ?: uri.lastPathSegment ?: "document.bin"
            when (val r = repo.submitInvestigation(
                kind = "document",
                target = null,
                fileBytes = bytes,
                fileName = name,
                mimeType = mimeType,
            )) {
                is ApiResult.Success -> _state.value = DocumentUiState(
                    fileName = name,
                    result = r.data,
                )
                is ApiResult.Error -> _state.value = DocumentUiState(
                    fileName = name,
                    error = r.message,
                )
            }
        }
    }

    companion object {
        fun factory(repo: ScanGateway) = viewModelFactory {
            initializer { DocumentViewModel(repo) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DocumentScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val repo = (context.applicationContext as PhisGuardApp).container.repository
    val vm: DocumentViewModel = viewModel(factory = DocumentViewModel.factory(repo))
    val state by vm.state.collectAsState()

    val picker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        uri?.let {
            val name = context.contentResolver.query(
                it, null, null, null, null,
            )?.use { c ->
                val idx = c.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
                if (idx >= 0 && c.moveToFirst()) c.getString(idx) else null
            }
            vm.submit(it, name, context.contentResolver.getType(it), context)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("DOCUMENT SCAN", color = PhisGuardColors.Cyan) },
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
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Check a document or image", style = MaterialTheme.typography.titleSmall)
                    Text(
                        "PDF, DOCX, XLSX, images, HTML and text files are analyzed for " +
                            "phishing indicators. The file is uploaded to the configured backend " +
                            "and recorded as a unified investigation.",
                        style = MaterialTheme.typography.bodySmall,
                        color = PhisGuardColors.Muted,
                    )
                    Button(
                        onClick = {
                            picker.launch(arrayOf(
                                "application/pdf",
                                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                "image/*",
                                "text/*",
                                "*/*",
                            ))
                        },
                        enabled = !state.busy,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(Icons.Filled.Description, contentDescription = null)
                        Text("  Choose file")
                    }
                }
            }

            if (state.busy) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.Center,
                ) {
                    CircularProgressIndicator()
                    Text("  Analyzing…", modifier = Modifier.padding(top = 12.dp))
                }
            }

            state.error?.let {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(Modifier.padding(16.dp)) {
                        Text("Analysis failed", color = PhisGuardColors.Red)
                        Text(it, style = MaterialTheme.typography.bodySmall, color = PhisGuardColors.Muted)
                    }
                }
            }

            state.result?.let { res ->
                val inv = res.investigation
                val risk = inv?.risk
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("RESULT", style = MaterialTheme.typography.titleSmall, color = PhisGuardColors.Cyan)
                        state.fileName?.let {
                            Text("File: $it", style = MaterialTheme.typography.bodySmall, color = PhisGuardColors.Muted)
                        }
                        Text(
                            "Risk: ${risk?.level ?: "unknown"}" +
                                formatInvestigationRiskScore(risk?.score),
                            style = MaterialTheme.typography.titleMedium,
                            color = when (risk?.level?.lowercase()) {
                                "safe", "low" -> PhisGuardColors.Green
                                "suspicious", "medium" -> PhisGuardColors.Amber
                                "phishing", "high", "critical" -> PhisGuardColors.Red
                                else -> PhisGuardColors.Muted
                            },
                        )
                        inv?.investigationId?.let {
                            Text("Investigation: $it", style = MaterialTheme.typography.bodySmall, color = PhisGuardColors.Muted)
                        }
                        if (res.duplicate == true) {
                            Text("Duplicate submission — existing investigation returned.",
                                style = MaterialTheme.typography.bodySmall, color = PhisGuardColors.Amber)
                        }
                    }
                }
            }

            if (!state.busy && state.result == null && state.error == null) {
                OutlinedButton(onClick = onBack, modifier = Modifier.fillMaxWidth()) {
                    Text("Back")
                }
            }
        }
    }
}

/** Investigation risk.score is already a percentage (backend stores
 * round(index*100,1) or ensemble_score_percent) — never multiply again. */
internal fun formatInvestigationRiskScore(score: Double?): String =
    score?.let { " (${"%.0f".format(it)}%)" } ?: ""
