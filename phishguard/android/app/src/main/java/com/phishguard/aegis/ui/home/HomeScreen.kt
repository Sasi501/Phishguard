package com.phishguard.aegis.ui.home

import com.phishguard.aegis.ui.PhisGuardColors
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Email
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.phishguard.aegis.PhisGuardApp
import com.phishguard.aegis.data.ScanGateway
import com.phishguard.aegis.data.local.ScanHistoryEntity
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

enum class BackendStatus { CHECKING, ONLINE, OFFLINE }

class HomeViewModel(private val repo: ScanGateway) : ViewModel() {
    val backendStatus = MutableStateFlow(BackendStatus.CHECKING)
    val recentHistory: StateFlow<List<ScanHistoryEntity>> =
        repo.recentHistory(5).stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    init { checkBackend() }

    fun checkBackend() {
        viewModelScope.launch {
            backendStatus.value = BackendStatus.CHECKING
            backendStatus.value = when (val r = repo.health()) {
                is com.phishguard.aegis.data.ApiResult.Success -> BackendStatus.ONLINE
                else -> BackendStatus.OFFLINE
            }
        }
    }

    companion object {
        fun factory(repo: ScanGateway) = viewModelFactory {
            initializer { HomeViewModel(repo) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(
    onScan: () -> Unit,
    onDeepScan: () -> Unit,
    onMessage: () -> Unit,
    onQr: () -> Unit,
    onDocument: () -> Unit,
    onInvestigations: () -> Unit,
    onHistory: () -> Unit,
    onSettings: () -> Unit,
) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val repo = (context.applicationContext as PhisGuardApp).container.repository
    val vm: HomeViewModel = viewModel(factory = HomeViewModel.factory(repo))
    val status by vm.backendStatus.collectAsState()
    val history by vm.recentHistory.collectAsState()

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Text("PHISHGUARD", fontWeight = FontWeight.Bold, color = PhisGuardColors.Cyan)
                },
                actions = {
                    androidx.compose.material3.IconButton(onClick = onSettings) {
                        Icon(Icons.Filled.Settings, contentDescription = "Settings")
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
            // Backend status card
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier.padding(16.dp).fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column {
                        Text("Backend connection", style = MaterialTheme.typography.titleSmall)
                        Text(
                            when (status) {
                                BackendStatus.ONLINE -> "Online — engines ready"
                                BackendStatus.OFFLINE -> "Offline — check Settings"
                                BackendStatus.CHECKING -> "Checking…"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = when (status) {
                                BackendStatus.ONLINE -> PhisGuardColors.Green
                                BackendStatus.OFFLINE -> PhisGuardColors.Red
                                BackendStatus.CHECKING -> PhisGuardColors.Muted
                            },
                        )
                    }
                    if (status == BackendStatus.OFFLINE) {
                        OutlinedButton(onClick = { vm.checkBackend() }) { Text("Retry") }
                    }
                }
            }

            // Primary actions
            Button(onClick = onScan, modifier = Modifier.fillMaxWidth().height(56.dp)) {
                Icon(Icons.Filled.Search, contentDescription = null)
                Spacer(Modifier.padding(4.dp))
                Text("SCAN URL", fontWeight = FontWeight.Bold)
            }
            OutlinedButton(onClick = onDeepScan, modifier = Modifier.fillMaxWidth().height(56.dp)) {
                Icon(Icons.Filled.Radar, contentDescription = null)
                Spacer(Modifier.padding(4.dp))
                Text("DEEP SCAN (PHASE II)", fontWeight = FontWeight.Bold)
            }
            OutlinedButton(onClick = onMessage, modifier = Modifier.fillMaxWidth().height(56.dp)) {
                Icon(Icons.Filled.Email, contentDescription = null)
                Spacer(Modifier.padding(4.dp))
                Text("MESSAGE SCANNER", fontWeight = FontWeight.Bold)
            }
            OutlinedButton(onClick = onQr, modifier = Modifier.fillMaxWidth().height(56.dp)) {
                Icon(Icons.Filled.QrCodeScanner, contentDescription = null)
                Spacer(Modifier.padding(4.dp))
                Text("QR SCANNER", fontWeight = FontWeight.Bold)
            }
            OutlinedButton(onClick = onDocument, modifier = Modifier.fillMaxWidth().height(56.dp)) {
                Icon(Icons.Filled.Description, contentDescription = null)
                Spacer(Modifier.padding(4.dp))
                Text("DOCUMENT SCAN", fontWeight = FontWeight.Bold)
            }
            OutlinedButton(onClick = onInvestigations, modifier = Modifier.fillMaxWidth().height(56.dp)) {
                Icon(Icons.Filled.History, contentDescription = null)
                Spacer(Modifier.padding(4.dp))
                Text("INVESTIGATIONS", fontWeight = FontWeight.Bold)
            }

            // Recent history
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("RECENT SCANS", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                TextButton(onClick = onHistory) {
                    Icon(Icons.Filled.History, contentDescription = null)
                    Text("View all")
                }
            }
            if (history.isEmpty()) {
                Text("No scans yet. Run your first URL scan above.", color = PhisGuardColors.Muted)
            } else {
                history.forEach { entry ->
                    HistoryRow(entry)
                }
            }
        }
    }
}

@Composable
private fun HistoryRow(entry: ScanHistoryEntity) {
    val color = when (entry.riskLevel?.lowercase()) {
        "safe", "low" -> PhisGuardColors.Green
        "suspicious", "medium" -> PhisGuardColors.Amber
        "phishing", "high" -> PhisGuardColors.Red
        else -> PhisGuardColors.Muted
    }
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp)) {
            Text(entry.url, maxLines = 1, style = MaterialTheme.typography.bodyMedium)
            Text(
                "${entry.scanType.replace('_', ' ').uppercase()} · ${entry.riskLevel ?: "unknown"}" +
                    (entry.scorePercent?.let { " · ${"%.1f".format(it)}%" } ?: ""),
                color = color,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}


