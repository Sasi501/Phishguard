package com.phishguard.aegis

import com.phishguard.aegis.data.ApiResult
import com.phishguard.aegis.data.ScanGateway
import com.phishguard.aegis.data.api.AnalyzeResponse
import com.phishguard.aegis.data.api.HealthResponse
import com.phishguard.aegis.data.api.InvestigationListResponse
import com.phishguard.aegis.data.api.InvestigationSubmitResponse
import com.phishguard.aegis.data.api.Phase2ScanResponse
import com.phishguard.aegis.data.local.ScanHistoryEntity
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf

/** Configurable in-memory [ScanGateway] for ViewModel unit tests. */
class FakeGateway(
    var scanResult: ApiResult<AnalyzeResponse> = ApiResult.Success(AnalyzeResponse()),
    var deepResult: ApiResult<Phase2ScanResponse> = ApiResult.Success(Phase2ScanResponse()),
    var healthResult: ApiResult<HealthResponse> = ApiResult.Success(HealthResponse()),
) : ScanGateway {

    val scanCalls = mutableListOf<String>()
    val deepCalls = mutableListOf<String>()
    var healthCalls = 0

    /** When set, scan/deepScan suspend until released — simulates in-flight. */
    var gate: kotlinx.coroutines.CompletableDeferred<Unit>? = null

    /** Entity returned by historyById (null = missing/expired record). */
    var historyEntity: ScanHistoryEntity? = null

    override suspend fun health(): ApiResult<HealthResponse> {
        healthCalls++
        return healthResult
    }

    override suspend fun scan(url: String): ApiResult<AnalyzeResponse> {
        scanCalls += url
        gate?.await()
        return scanResult
    }

    override suspend fun deepScan(url: String): ApiResult<Phase2ScanResponse> {
        deepCalls += url
        gate?.await()
        return deepResult
    }

    override fun recentHistory(limit: Int): Flow<List<ScanHistoryEntity>> = flowOf(emptyList())
    override suspend fun historyById(id: Long): ScanHistoryEntity? =
        historyEntity?.takeIf { it.id == id }
    override suspend fun deleteHistory(id: Long) {}
    override suspend fun clearHistory() {}

    var investigationResult: ApiResult<InvestigationSubmitResponse> =
        ApiResult.Success(InvestigationSubmitResponse())
    var historyResult: ApiResult<InvestigationListResponse> =
        ApiResult.Success(InvestigationListResponse())

    override suspend fun submitInvestigation(
        kind: String,
        target: String?,
        fileBytes: ByteArray?,
        fileName: String?,
        mimeType: String?,
    ): ApiResult<InvestigationSubmitResponse> = investigationResult

    override suspend fun investigationHistory(limit: Int): ApiResult<InvestigationListResponse> =
        historyResult
}
