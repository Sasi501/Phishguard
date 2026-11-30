package com.phishguard.aegis.data

import com.phishguard.aegis.data.api.AnalyzeResponse
import com.phishguard.aegis.data.api.HealthResponse
import com.phishguard.aegis.data.api.InvestigationListResponse
import com.phishguard.aegis.data.api.InvestigationSubmitResponse
import com.phishguard.aegis.data.api.Phase2ScanResponse
import com.phishguard.aegis.data.local.ScanHistoryDao
import com.phishguard.aegis.data.local.ScanHistoryEntity
import kotlinx.coroutines.flow.Flow

/**
 * Narrow contract between ViewModels and the backend/history layer.
 * Allows JVM unit tests to substitute fakes without HTTP or Room.
 */
interface ScanGateway {
    suspend fun health(): ApiResult<HealthResponse>
    suspend fun scan(url: String): ApiResult<AnalyzeResponse>
    suspend fun deepScan(url: String): ApiResult<Phase2ScanResponse>
    fun recentHistory(limit: Int = 50): Flow<List<ScanHistoryEntity>>
    suspend fun historyById(id: Long): ScanHistoryEntity?
    suspend fun deleteHistory(id: Long)
    suspend fun clearHistory()

    /**
     * M34 — submit a unified investigation (url/text/document/image/qr).
     * [fileBytes]/[fileName] are required for document/image kinds.
     */
    suspend fun submitInvestigation(
        kind: String,
        target: String?,
        fileBytes: ByteArray? = null,
        fileName: String? = null,
        mimeType: String? = null,
    ): ApiResult<InvestigationSubmitResponse>

    /** M34 — backend investigation history for the configured analyst token. */
    suspend fun investigationHistory(limit: Int = 100): ApiResult<InvestigationListResponse>
}
