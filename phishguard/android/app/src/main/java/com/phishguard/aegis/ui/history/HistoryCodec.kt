package com.phishguard.aegis.ui.history

import com.phishguard.aegis.data.local.ScanHistoryEntity
import kotlinx.serialization.json.Json

private val codecJson = Json { ignoreUnknownKeys = true; coerceInputValues = true }

/**
 * Decode a stored scan record into a display item. Returns null for unknown
 * scan types or undecodable payloads — callers must treat null as "record
 * unavailable", never crash.
 */
fun decodeHistoryItem(e: ScanHistoryEntity): HistoryItem? = try {
    HistoryItem(
        id = e.id,
        url = e.url,
        scanType = e.scanType,
        riskLevel = e.riskLevel,
        scorePercent = e.scorePercent,
        timestamp = e.timestamp,
        scanResult = if (e.scanType == "scan")
            codecJson.decodeFromString(com.phishguard.aegis.data.api.AnalyzeResponse.serializer(), e.summaryJson) else null,
        deepResult = if (e.scanType == "deep_scan")
            codecJson.decodeFromString(com.phishguard.aegis.data.api.Phase2ScanResponse.serializer(), e.summaryJson) else null,
        investigationId = e.investigationId,
    )
} catch (_: Exception) {
    null
}
