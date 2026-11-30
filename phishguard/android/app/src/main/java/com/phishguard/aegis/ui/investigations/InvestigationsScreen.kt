package com.phishguard.aegis.ui.investigations

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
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
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.phishguard.aegis.PhisGuardApp
import com.phishguard.aegis.data.ApiResult
import com.phishguard.aegis.data.ScanGateway
import com.phishguard.aegis.data.api.Investigation
import com.phishguard.aegis.ui.PhisGuardColors
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch

data class InvestigationsUiState(
    val loading: Boolean = true,
    val items: List<Investigation> = emptyList(),
    val error: String? = null,
)

class InvestigationsViewModel(private val repo: ScanGateway) : ViewModel() {
    private val _state = MutableStateFlow(InvestigationsUiState())
    val state: StateFlow<InvestigationsUiState> = _state

    init { load() }

    fun load() {
        viewModelScope.launch {
            _state.value = InvestigationsUiState(loading = true)
            when (val r = repo.investigationHistory()) {
                is ApiResult.Success -> _state.value = InvestigationsUiState(
                    loading = false,
                    items = r.data.investigations,
                )
                is ApiResult.Error -> _state.value = InvestigationsUiState(
                    loading = false,
                    error = r.message,
                )
            }
        }
    }

    companion object {
        fun factory(repo: ScanGateway) = viewModelFactory {
            initializer { InvestigationsViewModel(repo) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun InvestigationsScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val repo = (context.applicationContext as PhisGuardApp).container.repository
    val vm: InvestigationsViewModel = viewModel(factory = InvestigationsViewModel.factory(repo))
    val state by vm.state.collectAsState()

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("INVESTIGATIONS", color = PhisGuardColors.Cyan) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface),
            )
        }
    ) { padding ->
        when {
            state.loading -> Column(
                Modifier.fillMaxSize().padding(padding).padding(24.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                CircularProgressIndicator()
                Text("Loading investigations…", color = PhisGuardColors.Muted)
            }
            state.error != null -> Column(
                Modifier.fillMaxSize().padding(padding).padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Text("Could not load investigations", style = MaterialTheme.typography.titleMedium)
                Text(state.error ?: "", color = PhisGuardColors.Muted)
                Text(
                    "Investigation history requires an analyst token — set one in Settings.",
                    style = MaterialTheme.typography.bodySmall,
                    color = PhisGuardColors.Muted,
                )
                Button(onClick = { vm.load() }) { Text("Retry") }
                Button(onClick = onBack) { Text("Back") }
            }
            state.items.isEmpty() -> Column(
                Modifier.fillMaxSize().padding(padding).padding(24.dp),
            ) {
                Text("No investigations yet.", color = PhisGuardColors.Muted)
            }
            else -> LazyColumn(
                modifier = Modifier.fillMaxSize().padding(padding).padding(horizontal = 16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                items(state.items, key = { it.investigationId ?: it.hashCode().toString() }) { inv ->
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(
                                inv.target ?: inv.filename ?: "(no target)",
                                maxLines = 1,
                                style = MaterialTheme.typography.bodyMedium,
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text(
                                    "${inv.kind?.uppercase() ?: "?"} · ${inv.risk?.level ?: "unknown"}",
                                    color = when (inv.risk?.level?.lowercase()) {
                                        "safe", "low" -> PhisGuardColors.Green
                                        "suspicious", "medium" -> PhisGuardColors.Amber
                                        "phishing", "high", "critical" -> PhisGuardColors.Red
                                        else -> PhisGuardColors.Muted
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                )
                                inv.socIncidentId?.let {
                                    Text("SOC: $it", style = MaterialTheme.typography.bodySmall,
                                        color = PhisGuardColors.Cyan)
                                }
                            }
                            inv.investigationId?.let {
                                Text(it, style = MaterialTheme.typography.bodySmall,
                                    color = PhisGuardColors.Muted)
                            }
                        }
                    }
                }
            }
        }
    }
}
