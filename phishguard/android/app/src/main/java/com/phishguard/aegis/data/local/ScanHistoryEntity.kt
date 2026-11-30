package com.phishguard.aegis.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "scan_history")
data class ScanHistoryEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val url: String,
    val scanType: String,          // "scan" | "deep_scan"
    val riskLevel: String?,
    val scorePercent: Double?,
    val summaryJson: String,       // serialized DTO — contains no HTML or credentials
    /** M34 unified investigation id returned by the backend, when recorded. */
    val investigationId: String? = null,
    val timestamp: Long = System.currentTimeMillis(),
)
