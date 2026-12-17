package com.phishguard.aegis.ui.settings

import com.phishguard.aegis.ui.PhisGuardColors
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
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.app.NotificationManagerCompat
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
import com.phishguard.aegis.data.SettingsStore
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch

data class SettingsUiState(
    val baseUrl: String = SettingsStore.DEFAULT_BASE_URL,
    val testing: Boolean = false,
    val testResult: String? = null,
    val testOk: Boolean? = null,
    val alertsEnabled: Boolean = true,
    val analystToken: String = "",
    val analystTokenSaved: Boolean = false,
)

class SettingsViewModel(
    private val repo: ScanGateway,
    private val settings: SettingsStore,
) : ViewModel() {
    private val _state = MutableStateFlow(
        SettingsUiState(
            baseUrl = settings.baseUrl(),
            alertsEnabled = settings.notificationsEnabled(),
            analystToken = settings.analystToken() ?: "",
            analystTokenSaved = settings.analystToken() != null,
        )
    )
    val state: StateFlow<SettingsUiState> = _state

    fun onBaseUrlChange(value: String) {
        _state.value = _state.value.copy(baseUrl = value, testResult = null, testOk = null)
    }

    fun saveBaseUrl() {
        val v = _state.value.baseUrl.trim()
        if (!isValidBackendUrl(v)) {
            _state.value = _state.value.copy(
                testResult = "Base URL must be a valid http(s) address " +
                    "(e.g. https://host:8000). The previous value was kept.",
                testOk = false,
            )
            return
        }
        settings.setBaseUrl(v)
        _state.value = _state.value.copy(testResult = "Base URL saved.", testOk = null)
    }

    fun setAlertsEnabled(enabled: Boolean) {
        settings.setNotificationsEnabled(enabled)
        _state.value = _state.value.copy(alertsEnabled = enabled)
    }

    fun onAnalystTokenChange(value: String) {
        _state.value = _state.value.copy(analystToken = value, analystTokenSaved = false)
    }

    fun saveAnalystToken() {
        val v = _state.value.analystToken.trim()
        settings.setAnalystToken(v.ifBlank { null })
        _state.value = _state.value.copy(
            analystToken = v,
            analystTokenSaved = true,
        )
    }

    fun clearAnalystToken() {
        settings.setAnalystToken(null)
        _state.value = _state.value.copy(analystToken = "", analystTokenSaved = false)
    }

    fun testConnection() {
        // Reject invalid input up front — saveBaseUrl surfaces the message.
        if (!isValidBackendUrl(_state.value.baseUrl)) {
            saveBaseUrl()
            return
        }
        saveBaseUrl()
        viewModelScope.launch {
            _state.value = _state.value.copy(testing = true, testResult = null, testOk = null)
            when (val r = repo.health()) {
                is ApiResult.Success -> _state.value = _state.value.copy(
                    testing = false,
                    testResult = "Connected — backend status: ${r.data.status ?: "ok"}",
                    testOk = true,
                )
                is ApiResult.Error -> _state.value = _state.value.copy(
                    testing = false,
                    testResult = r.message,
                    testOk = false,
                )
            }
        }
    }

    companion object {
        /**
         * Retrofit only accepts http(s) base URLs — persisting anything else
         * would crash the next API call. Pure/JVM-testable.
         *
         * M24: cleartext http is only acceptable for loopback/emulator
         * development backends, or private-LAN hosts in debug builds.
         * Release builds require https for any non-loopback host (the
         * release network-security-config also blocks cleartext outright).
         */
        private val LOOPBACK_HOSTS = setOf("10.0.2.2", "localhost", "127.0.0.1", "::1", "[::1]")

        private fun isPrivateLanHost(host: String): Boolean {
            val h = host.lowercase()
            if (h.startsWith("192.168.")) return true
            if (h.startsWith("10.")) return true
            if (h.startsWith("172.")) {
                val second = h.removePrefix("172.").substringBefore('.').toIntOrNull() ?: return false
                return second in 16..31
            }
            return h.endsWith(".local") || h.endsWith(".localhost")
        }

        fun isValidBackendUrl(url: String): Boolean {
            val u = try { java.net.URI(url.trim()) } catch (e: Exception) { return false }
            val scheme = u.scheme?.lowercase()
            val host = u.host?.lowercase()
            if ((scheme != "http" && scheme != "https") || host.isNullOrBlank()) return false
            if (scheme == "https") return true
            // http: loopback/emulator always OK; private LAN only in debug.
            if (host in LOOPBACK_HOSTS || host.endsWith(".localhost")) return true
            return com.phishguard.aegis.BuildConfig.DEBUG && isPrivateLanHost(host)
        }

        fun factory(repo: ScanGateway, settings: SettingsStore) = viewModelFactory {
            initializer { SettingsViewModel(repo, settings) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val app = context.applicationContext as PhisGuardApp
    val vm: SettingsViewModel = viewModel(
        factory = SettingsViewModel.factory(app.container.repository, app.container.settingsStore)
    )
    val state by vm.state.collectAsState()

    // OS-level notification capability (covers POST_NOTIFICATIONS on 33+ and
    // the system notification toggle on all versions).
    var notificationsAllowed by remember {
        mutableStateOf(NotificationManagerCompat.from(context).areNotificationsEnabled())
    }
    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        notificationsAllowed = granted &&
            NotificationManagerCompat.from(context).areNotificationsEnabled()
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("SETTINGS", color = PhisGuardColors.Cyan) },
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
            SectionCard("BACKEND") {
                OutlinedTextField(
                    value = state.baseUrl,
                    onValueChange = vm::onBaseUrlChange,
                    label = { Text("Backend base URL") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Text(
                    "Emulator default: http://10.0.2.2:8000 (host loopback). " +
                        "For a physical device use your machine's LAN IP, e.g. http://192.168.1.10:8000",
                    style = MaterialTheme.typography.bodySmall,
                    color = PhisGuardColors.Muted,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Button(onClick = vm::saveBaseUrl) { Text("Save") }
                    Button(onClick = vm::testConnection, enabled = !state.testing) {
                        if (state.testing) {
                            CircularProgressIndicator(Modifier.padding(4.dp), strokeWidth = 2.dp)
                            Text("  Testing…")
                        } else Text("Test connection")
                    }
                }
                state.testResult?.let {
                    Text(
                        it,
                        color = when (state.testOk) {
                            true -> PhisGuardColors.Green
                            false -> PhisGuardColors.Red
                            null -> PhisGuardColors.Muted
                        },
                    )
                }
            }

            SectionCard("PHISHING ALERTS") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = androidx.compose.ui.Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Notify on phishing/suspicious results", style = MaterialTheme.typography.bodyMedium)
                        Text(
                            "Alerts show only a sanitized URL — never page content or credentials.",
                            style = MaterialTheme.typography.bodySmall,
                            color = PhisGuardColors.Muted,
                        )
                    }
                    Switch(
                        checked = state.alertsEnabled,
                        onCheckedChange = vm::setAlertsEnabled,
                    )
                }
                if (state.alertsEnabled && !notificationsAllowed) {
                    Text(
                        "System notification permission is off. Scanning still works — " +
                            "alerts simply won't appear until you allow them.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                    if (android.os.Build.VERSION.SDK_INT >= 33) {
                        Button(onClick = { permissionLauncher.launch(android.Manifest.permission.POST_NOTIFICATIONS) }) {
                            Text("Allow notifications")
                        }
                    }
                }
            }

            SectionCard("INVESTIGATIONS & SOC") {
                OutlinedTextField(
                    value = state.analystToken,
                    onValueChange = vm::onAnalystTokenChange,
                    label = { Text("Analyst token (optional)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Text(
                    "Required to view unified investigation history and link scans to SOC incidents. " +
                        "Leave blank for anonymous scanning — investigations are still recorded under a public scope.",
                    style = MaterialTheme.typography.bodySmall,
                    color = PhisGuardColors.Muted,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Button(onClick = vm::saveAnalystToken) { Text("Save token") }
                    if (state.analystTokenSaved || state.analystToken.isNotBlank()) {
                        Button(onClick = vm::clearAnalystToken) { Text("Clear") }
                    }
                }
                if (state.analystTokenSaved) {
                    Text("Analyst token saved.", color = PhisGuardColors.Green)
                }
            }

            SectionCard("PRIVACY") {
                Text(
                    "• Scan history is stored locally on this device only.\n" +
                        "• Raw page HTML and any entered credentials are never stored or displayed.\n" +
                        "• Submitted URLs are sent to the configured backend for analysis.\n" +
                        "• Campaign matches and predictive scores are heuristic estimates, not confirmed threat intelligence.",
                    style = MaterialTheme.typography.bodyMedium,
                )
            }

            SectionCard("ABOUT") {
                Text("PhishGuard — Android client", style = MaterialTheme.typography.bodyMedium)
                Text("Version ${com.phishguard.aegis.BuildConfig.VERSION_NAME}", style = MaterialTheme.typography.bodySmall, color = PhisGuardColors.Muted)
                Text("Backend: ${state.baseUrl}", style = MaterialTheme.typography.bodySmall, color = PhisGuardColors.Muted)
            }
        }
    }
}

@Composable
private fun SectionCard(title: String, content: @Composable () -> Unit) {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = androidx.compose.ui.text.font.FontWeight.Bold, color = PhisGuardColors.Cyan)
            content()
        }
    }
}
