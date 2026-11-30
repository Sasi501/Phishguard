package com.phishguard.aegis.ui.history

import com.phishguard.aegis.ui.PhisGuardColors
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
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
import com.phishguard.aegis.data.ScanGateway
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch

/**
 * Resolves a notification tap-through: loads the referenced history record
 * and hands the decoded item to the caller. Missing/expired records produce
 * [State.Missing] — the UI shows a graceful message instead of crashing.
 */
sealed interface HistoryLookup {
    data object Loading : HistoryLookup
    data class Found(val item: HistoryItem) : HistoryLookup
    data object Missing : HistoryLookup
}

class HistoryResultViewModel(private val repo: ScanGateway, private val historyId: Long) : ViewModel() {
    private val _state = MutableStateFlow<HistoryLookup>(HistoryLookup.Loading)
    val state: StateFlow<HistoryLookup> = _state

    init { load() }

    fun load() {
        viewModelScope.launch {
            val entity = repo.historyById(historyId)
            val item = entity?.let { decodeHistoryItem(it) }
            _state.value = if (item != null) HistoryLookup.Found(item) else HistoryLookup.Missing
        }
    }

    companion object {
        fun factory(repo: ScanGateway, historyId: Long) = viewModelFactory {
            initializer { HistoryResultViewModel(repo, historyId) }
        }
    }
}

@Composable
fun HistoryResultScreen(
    historyId: Long,
    onItem: (HistoryItem) -> Unit,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val repo = (context.applicationContext as PhisGuardApp).container.repository
    val vm: HistoryResultViewModel = viewModel(factory = HistoryResultViewModel.factory(repo, historyId))
    val state by vm.state.collectAsState()

    when (val s = state) {
        is HistoryLookup.Loading -> {
            Column(
                Modifier.fillMaxSize().padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
                horizontalAlignment = androidx.compose.ui.Alignment.CenterHorizontally,
            ) {
                CircularProgressIndicator()
                Text("Loading scan result…", color = PhisGuardColors.Muted)
            }
        }
        is HistoryLookup.Found -> {
            // Navigate onward exactly once per resolution.
            LaunchedEffect(s.item.id) { onItem(s.item) }
        }
        is HistoryLookup.Missing -> {
            Column(
                Modifier.fillMaxSize().padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Text("This scan result is no longer available.", style = MaterialTheme.typography.titleMedium)
                Text(
                    "The history record may have been deleted. Run a new scan to get a fresh result.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = PhisGuardColors.Muted,
                )
                Button(onClick = onBack) { Text("Back") }
            }
        }
    }
}
