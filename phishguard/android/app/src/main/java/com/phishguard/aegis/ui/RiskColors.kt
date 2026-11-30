package com.phishguard.aegis.ui

import androidx.compose.ui.graphics.Color

/** Maps backend risk levels to display colors. Unknown → muted (never green). */
fun riskColor(level: String?): Color = when (level?.lowercase()) {
    "safe" -> PhisGuardColors.Green
    "low" -> PhisGuardColors.Green
    "suspicious", "medium" -> PhisGuardColors.Amber
    "phishing", "high" -> PhisGuardColors.Red
    "unavailable", "error", "failed" -> PhisGuardColors.Muted
    else -> PhisGuardColors.Cyan
}

fun riskLabel(level: String?): String =
    level?.uppercase() ?: "UNAVAILABLE"

/** Human-readable explanation for unavailable/partial results. */
fun unavailableExplanation(analysisStatus: String?, engineStatus: Map<String, Any>?): String = when {
    analysisStatus == "failed" -> "Analysis failed before a final score was produced."
    analysisStatus == "partial" -> "Partial analysis — some engines were unavailable. Treat with caution."
    analysisStatus == "restricted" -> "Analysis was restricted by safety policy."
    else -> "No final risk classification was returned by the backend."
}
