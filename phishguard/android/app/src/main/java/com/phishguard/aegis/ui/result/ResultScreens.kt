package com.phishguard.aegis.ui.result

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
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.app.NotificationManagerCompat
import com.phishguard.aegis.PhisGuardApp
import com.phishguard.aegis.data.api.EngineSignal
import com.phishguard.aegis.ui.navigation.ResultHolder
import com.phishguard.aegis.ui.riskColor
import com.phishguard.aegis.ui.riskLabel

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ScanResultScreen(onBack: () -> Unit, onBrowse: (String) -> Unit) {
    val url = ResultHolder.scanUrl
    val res = ResultHolder.scanResult

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("SCAN RESULT", color = PhisGuardColors.Cyan) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface),
            )
        }
    ) { padding ->
        if (res == null) {
            Column(Modifier.fillMaxSize().padding(padding).padding(24.dp)) {
                Text("No result available.", color = PhisGuardColors.Muted)
                Button(onClick = onBack, modifier = Modifier.padding(top = 16.dp)) { Text("Back") }
            }
            return@Scaffold
        }

        val color = riskColor(res.ensembleRiskLevel)
        val score = res.ensembleScorePercent
        val partial = res.analysisStatus == "partial" || res.analysisStatus == "failed"

        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // Verdict card
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(url ?: "", style = MaterialTheme.typography.bodySmall, color = PhisGuardColors.Muted)
                    Text(
                        riskLabel(res.ensembleRiskLevel),
                        style = MaterialTheme.typography.headlineMedium,
                        fontWeight = FontWeight.Bold,
                        color = color,
                    )
                    if (score != null) {
                        Text(
                            "Ensemble risk score: ${"%.2f".format(score)}%",
                            style = MaterialTheme.typography.titleMedium,
                        )
                    } else {
                        Text("No numeric score returned.", color = PhisGuardColors.Muted)
                    }
                    if (partial) {
                        Text(
                            "Analysis status: ${res.analysisStatus} — result may be incomplete.",
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    res.xaiSummary?.takeIf { it.isNotBlank() }?.let {
                        Text(it, style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }

            // Engine signals
            val signals = res.xai?.engine_signals.orEmpty().filter { it.score_type != "match_signal" }
            if (signals.isNotEmpty()) {
                SectionCard("ENGINE EVIDENCE") {
                    signals.forEach { SignalRow(it) }
                }
            }

            // XAI risk factors
            val factors = res.xai?.risk_factors.orEmpty()
            if (factors.isNotEmpty()) {
                SectionCard("RISK FACTORS") {
                    factors.forEach { f ->
                        Text("• ${f.title ?: ""}", fontWeight = FontWeight.SemiBold)
                        f.description?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = PhisGuardColors.Muted) }
                    }
                }
            }

            // Redirect chain summary
            res.redirectAnalysis?.let { ra ->
                SectionCard("REDIRECT ANALYSIS") {
                    Text("Final URL: ${ra.final_url ?: "unavailable"}", style = MaterialTheme.typography.bodySmall)
                    Text(
                        "Redirects: ${ra.num_redirects ?: 0} · state: ${ra.resolution_state ?: "unknown"}" +
                            (if (ra.suspicious_redirects == true) " · SUSPICIOUS" else ""),
                        style = MaterialTheme.typography.bodySmall,
                        color = if (ra.suspicious_redirects == true) MaterialTheme.colorScheme.error else PhisGuardColors.Muted,
                    )
                }
            }

            // Recommended action
            SectionCard("RECOMMENDED ACTION") {
                Text(recommendation(res.ensembleRiskLevel, partial), style = MaterialTheme.typography.bodyMedium)
            }

            ResultHolder.scanTargetUrl?.let { target ->
                OpenLinkCard(target, onBrowse)
            }

            AlertsHint(res.ensembleRiskLevel)
        }
    }
}

/**
 * Explicit user choice to open the scanned link — either in the gated
 * in-app browser (re-scanned before load) or in the external browser.
 */
@Composable
private fun OpenLinkCard(targetUrl: String, onBrowse: (String) -> Unit) {
    val context = LocalContext.current
    SectionCard("OPEN THIS LINK") {
        Button(
            onClick = { onBrowse(targetUrl) },
            modifier = Modifier.fillMaxWidth(),
        ) { Text("IN APP BROWSER (SCANNED)") }
        OutlinedButton(
            onClick = {
                try {
                    context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(targetUrl)))
                } catch (e: ActivityNotFoundException) {
                    // No browser handler installed — nothing to open.
                }
            },
            modifier = Modifier.fillMaxWidth(),
        ) { Text("OPEN IN EXTERNAL BROWSER") }
        if ("***" in targetUrl) {
            Text(
                "Note: sensitive query parameters are masked in stored history. " +
                    "Re-share the original link for an accurate scan.",
                style = MaterialTheme.typography.bodySmall,
                color = PhisGuardColors.Amber,
            )
        }
        Text(
            "The in-app browser re-scans the site and blocks phishing destinations.",
            style = MaterialTheme.typography.bodySmall,
            color = PhisGuardColors.Muted,
        )
    }
}

/**
 * Contextual nudge: when a risky result is on screen but alerts can't reach
 * the user, point them at Settings. Never blocks or alters the result.
 */
@Composable
private fun AlertsHint(riskLevel: String?) {
    val context = LocalContext.current
    val app = context.applicationContext as PhisGuardApp
    val level = riskLevel?.lowercase()
    val alertsPossible = NotificationManagerCompat.from(context).areNotificationsEnabled() &&
        app.container.settingsStore.notificationsEnabled()
    if ((level == "phishing" || level == "suspicious") && !alertsPossible) {
        Text(
            "Tip: enable phishing alerts in Settings to get notified about results like this.",
            style = MaterialTheme.typography.bodySmall,
            color = PhisGuardColors.Amber,
        )
    }
}

private fun recommendation(level: String?, partial: Boolean): String = when {
    partial -> "Do not rely on this result alone. Re-scan later or verify the site through another channel."
    level == "phishing" || level == "high" ->
        "Do NOT enter credentials or personal data. Close the page and report the URL."
    level == "suspicious" || level == "medium" ->
        "Treat this site with caution. Avoid submitting credentials until verified."
    level == "safe" || level == "low" ->
        "No significant phishing indicators were found by the ensemble engines."
    else ->
        "Analysis was inconclusive. Verify the destination manually before proceeding."
}

@Composable
private fun SignalRow(s: EngineSignal) {
    Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text(s.engine ?: s.source ?: "engine", fontWeight = FontWeight.SemiBold)
            Text(
                when {
                    s.score != null -> "${"%.1f".format(s.score)}%"
                    s.match_status != null -> s.match_status
                    else -> (s.status ?: "unavailable").uppercase()
                },
                color = riskColor(s.risk_level),
                style = MaterialTheme.typography.bodySmall,
            )
        }
        s.reason?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = PhisGuardColors.Muted) }
    }
}

@Composable
private fun SectionCard(title: String, content: @Composable () -> Unit) {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold, color = PhisGuardColors.Cyan)
            HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.1f))
            content()
        }
    }
}

// ─── Phase II deep-scan result ──────────────────────────────────────────────

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DeepResultScreen(onBack: () -> Unit, onBrowse: (String) -> Unit) {
    val url = ResultHolder.deepUrl
    val res = ResultHolder.deepResult

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("DEEP SCAN RESULT", color = PhisGuardColors.Cyan) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface),
            )
        }
    ) { padding ->
        if (res == null) {
            Column(Modifier.fillMaxSize().padding(padding).padding(24.dp)) {
                Text("No result available.", color = PhisGuardColors.Muted)
                Button(onClick = onBack, modifier = Modifier.padding(top = 16.dp)) { Text("Back") }
            }
            return@Scaffold
        }

        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(url ?: "", style = MaterialTheme.typography.bodySmall, color = PhisGuardColors.Muted)

            // Campaign DNA
            res.campaignDna?.let { cd ->
                SectionCard("CAMPAIGN DNA") {
                    Text(
                        cd.campaignId?.let { "Campaign: $it" } ?: "No campaign association",
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text("Possible links: ${cd.matchCount ?: 0}", style = MaterialTheme.typography.bodySmall)
                    cd.matches.take(3).forEach { m ->
                        Text(
                            "• ${m.domain ?: "unknown"} — ${m.classification ?: "possible"}" +
                                (m.score?.let { " (${"%.0f".format(it * 100)}%)" } ?: ""),
                            style = MaterialTheme.typography.bodySmall,
                            color = PhisGuardColors.Muted,
                        )
                    }
                    Text(
                        "Heuristic association — not confirmed attribution.",
                        style = MaterialTheme.typography.bodySmall,
                        color = PhisGuardColors.Muted,
                    )
                }
            }

            // Behaviour change
            res.behaviourChange?.let { bc ->
                SectionCard("BEHAVIOUR CHANGE") {
                    if (bc.isFirstObservation == true) {
                        Text("First observation — no baseline for comparison.")
                    } else {
                        val diff = bc.diff
                        Text(
                            when {
                                diff?.changed != true -> "No meaningful change detected."
                                else -> "Change detected — severity: ${diff.severity ?: "unknown"}"
                            },
                            fontWeight = FontWeight.SemiBold,
                            color = if (diff?.severity == "critical" || diff?.severity == "high")
                                MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
                        )
                        diff?.changes?.take(5)?.forEach { c ->
                            Text("• ${c.detail ?: c.type ?: "change"}", style = MaterialTheme.typography.bodySmall, color = PhisGuardColors.Muted)
                        }
                    }
                    bc.historyDepth?.let {
                        Text("Observation history depth: $it", style = MaterialTheme.typography.bodySmall, color = PhisGuardColors.Muted)
                    }
                }
            }

            // Predictive intelligence
            res.predictiveIntelligence?.prediction?.let { p ->
                SectionCard("PREDICTIVE RISK") {
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text(
                            (p.riskLevel ?: "unknown").uppercase(),
                            fontWeight = FontWeight.Bold,
                            color = riskColor(p.riskLevel),
                        )
                        Text("score ${p.score?.let { "%.2f".format(it) } ?: "—"}", style = MaterialTheme.typography.bodyMedium)
                        Text("confidence ${p.confidence ?: "—"}", style = MaterialTheme.typography.bodyMedium, color = PhisGuardColors.Muted)
                    }
                    Text(
                        "Model prediction — NOT confirmed threat intelligence.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                    p.factors.take(6).forEach { f ->
                        Text(
                            "• ${f.signal ?: ""} (+${f.weight ?: 0}) — ${f.detail ?: ""}",
                            style = MaterialTheme.typography.bodySmall,
                            color = PhisGuardColors.Muted,
                        )
                    }
                }
            }

            // Forensics
            res.forensics?.let { f ->
                SectionCard("FORENSIC REPORT ${f.reportId ?: ""}") {
                    Text(
                        "Overall: ${f.overallAssessment ?: "unknown"}",
                        fontWeight = FontWeight.SemiBold,
                        color = riskColor(f.overallAssessment),
                    )
                    f.narrative?.let { Text(it, style = MaterialTheme.typography.bodyMedium) }
                    f.riskFactors.take(6).forEach { rf ->
                        Text(
                            "[${rf.severity ?: "?"}] ${rf.detail ?: rf.signal ?: ""}",
                            style = MaterialTheme.typography.bodySmall,
                            color = PhisGuardColors.Muted,
                        )
                    }
                }
            }

            // M17 — Unknown threat discovery & brand impersonation
            res.discovery?.let { d ->
                SectionCard("THREAT DISCOVERY") {
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text(
                            (d.verdict ?: "unknown").uppercase(),
                            fontWeight = FontWeight.Bold,
                            color = riskColor(d.verdict),
                        )
                        Text("confidence ${d.confidence ?: "—"}", style = MaterialTheme.typography.bodyMedium, color = PhisGuardColors.Muted)
                        Text("score ${d.score?.let { "%.2f".format(it) } ?: "—"}", style = MaterialTheme.typography.bodyMedium)
                    }
                    d.explanation?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                    d.brandIntelligence?.matches?.take(3)?.forEach { bm ->
                        Text(
                            "• ${bm.brand ?: "?"} impersonation signals (${bm.confidence ?: "?"})",
                            style = MaterialTheme.typography.bodySmall,
                            color = PhisGuardColors.Amber,
                        )
                        bm.evidence.take(2).forEach { ev ->
                            Text("   – $ev", style = MaterialTheme.typography.bodySmall, color = PhisGuardColors.Muted)
                        }
                    }
                    if (d.supportingCategories.isNotEmpty()) {
                        Text(
                            "Signal categories: ${d.supportingCategories.joinToString(", ")}",
                            style = MaterialTheme.typography.bodySmall,
                            color = PhisGuardColors.Muted,
                        )
                    }
                    d.note?.let {
                        Text(it, style = MaterialTheme.typography.bodySmall, color = PhisGuardColors.Muted)
                    }
                }
            }

            res.engineEvidence?.errors?.takeIf { it.isNotEmpty() }?.let { errs ->
                SectionCard("PARTIAL EVIDENCE") {
                    errs.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall, color = PhisGuardColors.Muted) }
                }
            }

            ResultHolder.deepTargetUrl?.let { target ->
                OpenLinkCard(target, onBrowse)
            }
        }
    }
}
