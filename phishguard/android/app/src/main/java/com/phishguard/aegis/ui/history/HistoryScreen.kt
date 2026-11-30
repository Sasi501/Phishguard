package com.phishguard.aegis.ui.history

import com.phishguard.aegis.ui.PhisGuardColors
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
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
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
import com.phishguard.aegis.data.ScanGateway
import com.phishguard.aegis.data.api.AnalyzeResponse
import com.phishguard.aegis.data.api.Phase2ScanResponse
import com.phishguard.aegis.data.local.ScanHistoryEntity
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

/** Decoded history entry ready for display/navigation. */
data class HistoryItem(
    val id: Long,
    val url: String,
    val scanType: String,
    val riskLevel: String?,
    val scorePercent: Double?,
    val timestamp: Long,
    val scanResult: AnalyzeResponse?,
    val deepResult: Phase2ScanResponse?,
    /** M34 unified investigation id, when the backend recorded one. */
    val investigationId: String? = null,
)

class HistoryViewModel(private val repo: ScanGateway) : ViewModel() {
    val items: StateFlow<List<HistoryItem>> = repo.recentHistory(100)
        .map { list -> list.mapNotNull { decodeHistoryItem(it) } }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    fun delete(id: Long) { viewModelScope.launch { repo.deleteHistory(id) } }

    companion object {
        fun factory(repo: ScanGateway) = viewModelFactory {
            initializer { HistoryViewModel(repo) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HistoryScreen(
    onBack: () -> Unit,
    onOpenScan: (HistoryItem) -> Unit,
    onOpenDeep: (HistoryItem) -> Unit,
) {
    val context = LocalContext.current
    val repo = (context.applicationContext as PhisGuardApp).container.repository
    val vm: HistoryViewModel = viewModel(factory = HistoryViewModel.factory(repo))
    val items by vm.items.collectAsState()

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("SCAN HISTORY", color = PhisGuardColors.Cyan) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface),
            )
        }
    ) { padding ->
        if (items.isEmpty()) {
            Column(Modifier.fillMaxSize().padding(padding).padding(24.dp)) {
                Text("No scan history yet.", color = PhisGuardColors.Muted)
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize().padding(padding).padding(horizontal = 16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                items(items, key = { it.id }) { item ->
                    HistoryCard(item, onOpen = {
                        if (item.scanType == "deep_scan") onOpenDeep(item) else onOpenScan(item)
                    }, onDelete = { vm.delete(item.id) })
                }
            }
        }
    }
}

@Composable
private fun HistoryCard(item: HistoryItem, onOpen: () -> Unit, onDelete: () -> Unit) {
    val color = when (item.riskLevel?.lowercase()) {
        "safe", "low" -> androidx.compose.ui.graphics.Color(0xFF39FF14)
        "suspicious", "medium" -> androidx.compose.ui.graphics.Color(0xFFFFAA00)
        "phishing", "high" -> androidx.compose.ui.graphics.Color(0xFFFF003C)
        else -> PhisGuardColors.Muted
    }
    val time = remember(item.timestamp) {
        SimpleDateFormat("MMM d, HH:mm", Locale.getDefault()).format(Date(item.timestamp))
    }
    Card(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.padding(12.dp).fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text(item.url, maxLines = 1, style = MaterialTheme.typography.bodyMedium)
                Text(
                    "${item.scanType.replace('_', ' ').uppercase()} · ${item.riskLevel ?: "unknown"}" +
                        (item.scorePercent?.let { " · ${"%.1f".format(it)}%" } ?: "") + " · $time",
                    color = color,
                    style = MaterialTheme.typography.bodySmall,
                )
                item.investigationId?.let {
                    Text(
                        "Investigation: $it",
                        style = MaterialTheme.typography.bodySmall,
                        color = PhisGuardColors.Muted,
                    )
                }
            }
            TextButton(onClick = onOpen) { Text("Open") }
            TextButton(onClick = onDelete) { Text("Delete") }
        }
    }
}
