package com.phishguard.aegis.data

import com.jakewharton.retrofit2.converter.kotlinx.serialization.asConverterFactory
import com.phishguard.aegis.data.api.AnalyzeResponse
import com.phishguard.aegis.data.api.HealthResponse
import com.phishguard.aegis.data.api.InvestigationListResponse
import com.phishguard.aegis.data.api.InvestigationSubmitResponse
import com.phishguard.aegis.data.api.Phase2ScanRequest
import com.phishguard.aegis.data.api.Phase2ScanResponse
import com.phishguard.aegis.data.api.PhishGuardApi
import com.phishguard.aegis.data.local.ScanHistoryDao
import com.phishguard.aegis.data.local.ScanHistoryEntity
import com.phishguard.aegis.util.UrlValidator
import java.io.IOException
import java.util.UUID
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.MultipartBody
import okhttp3.OkHttpClient
import okhttp3.RequestBody.Companion.toRequestBody
import retrofit2.Retrofit
import retrofit2.HttpException

enum class ApiErrorKind { NETWORK, TIMEOUT, HTTP, INVALID_RESPONSE, BACKEND, GENERIC }

/** Result wrapper — never throws to the UI layer. */
sealed interface ApiResult<out T> {
    /**
     * @param historyId Room row id of the persisted scan record, when the
     *        result was stored. Used as a stable, non-sensitive identifier
     *        for notifications and deep links (never the URL itself).
     */
    data class Success<T>(val data: T, val historyId: Long? = null) : ApiResult<T>
    data class Error(val message: String, val kind: ApiErrorKind = ApiErrorKind.GENERIC) : ApiResult<Nothing>
}

/**
 * M78 — per-endpoint coroutine bounds. OkHttp's `callTimeout` does not cover
 * time spent queued inside the dispatcher (e.g. waiting for a per-host
 * connection slot after connectivity loss), which is how a scan could spin
 * forever without emitting a packet. `withTimeout` bounds the *entire*
 * suspend call — queue wait included — and cancellation propagates into
 * Retrofit/OkHttp, freeing the slot for the next attempt.
 */
data class CallTimeouts(
    val healthMs: Long = 15_000,
    val scanMs: Long = 90_000,
    val deepScanMs: Long = 170_000,
    val investigationMs: Long = 60_000,
)

class ScanRepository(
    private val baseUrlProvider: () -> String,
    private val historyDao: ScanHistoryDao,
    /** M34 — optional analyst token for investigation/SOC endpoints. */
    private val analystTokenProvider: () -> String? = { null },
    /** F16 — invoked when the backend rejects the analyst token (401) so the
     *  stored credential is purged consistently with web/extension clients. */
    private val onUnauthorized: () -> Unit = {},
    /** M78 — injectable bounds; tests pass small values. */
    private val timeouts: CallTimeouts = CallTimeouts(),
) : ScanGateway {

    private val json = Json { ignoreUnknownKeys = true; coerceInputValues = true }

    private companion object {
        const val TIMEOUT_MESSAGE =
            "Request timed out. Check your connection and try again."
    }

    /**
     * Runs [block] under a hard coroutine timeout. A timeout becomes a
     * user-facing [ApiErrorKind.TIMEOUT] result; genuine coroutine
     * cancellation is always rethrown so structured cancellation (ViewModel
     * scope teardown, user navigation) is never swallowed.
     */
    private suspend fun <T> boundedCall(
        timeoutMs: Long,
        block: suspend () -> T,
    ): ApiResult<T> = try {
        ApiResult.Success(withTimeout(timeoutMs) { block() })
    } catch (t: TimeoutCancellationException) {
        ApiResult.Error(TIMEOUT_MESSAGE, ApiErrorKind.TIMEOUT)
    } catch (ce: CancellationException) {
        throw ce
    } catch (t: Throwable) {
        if (t is HttpException && t.code() == 401) onUnauthorized()
        ApiResult.Error(friendlyMessage(t), kindOf(t))
    }

    /** Retrofit instances are cached per base URL — rebuilding per call would
     *  discard connection pools and TLS sessions. */
    @Volatile private var cachedApi: Pair<String, PhishGuardApi>? = null

    private fun api(): PhishGuardApi {
        val base = baseUrlProvider().let { if (it.endsWith("/")) it else "$it/" }
        cachedApi?.let { (cachedBase, api) -> if (cachedBase == base) return api }
        val client = OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(180, TimeUnit.SECONDS)   // Phase II scans are slow
            .writeTimeout(30, TimeUnit.SECONDS)
            .callTimeout(200, TimeUnit.SECONDS)
            // Safe retry: only replays a request when the connection failed
            // before any bytes were sent — never duplicates a scan POST.
            .retryOnConnectionFailure(true)
            .build()
        val api = Retrofit.Builder()
            .baseUrl(base)
            .client(client)
            .addConverterFactory(json.asConverterFactory("application/json".toMediaType()))
            .build()
            .create(PhishGuardApi::class.java)
        cachedApi = base to api
        return api
    }

    override suspend fun health(): ApiResult<HealthResponse> =
        boundedCall(timeouts.healthMs) { api().health() }

    override suspend fun scan(url: String): ApiResult<AnalyzeResponse> {
        val body = url.toRequestBody("text/plain".toMediaType())
        // M34: user-initiated scans always opt in to unified investigation
        // recording so every client shares the same investigation identity.
        val record = "1".toRequestBody("text/plain".toMediaType())
        return when (val r = boundedCall(timeouts.scanMs) { api().scan(body, record) }) {
            is ApiResult.Success -> ApiResult.Success(
                r.data,
                historyId = persistScan(url, "scan", r.data, r.data.unifiedInvestigationId),
            )
            is ApiResult.Error -> r
        }
    }

    override suspend fun deepScan(url: String): ApiResult<Phase2ScanResponse> {
        return when (val r = boundedCall(timeouts.deepScanMs) {
            api().deepScan(Phase2ScanRequest(url, recordInvestigation = true))
        }) {
            is ApiResult.Success -> ApiResult.Success(
                r.data,
                historyId = persistDeepScan(url, r.data, r.data.unifiedInvestigationId),
            )
            is ApiResult.Error -> r
        }
    }

    override suspend fun submitInvestigation(
        kind: String,
        target: String?,
        fileBytes: ByteArray?,
        fileName: String?,
        mimeType: String?,
    ): ApiResult<InvestigationSubmitResponse> {
        val filePart = if (fileBytes != null) {
            val body = fileBytes.toRequestBody(
                (mimeType ?: "application/octet-stream").toMediaTypeOrNull()
                    ?: "application/octet-stream".toMediaType(),
            )
            MultipartBody.Part.createFormData(
                "file", fileName ?: "upload.bin", body,
            )
        } else null
        return boundedCall(timeouts.investigationMs) {
            api().submitInvestigation(
                kind = kind.toRequestBody("text/plain".toMediaType()),
                client = "android".toRequestBody("text/plain".toMediaType()),
                url = target?.toRequestBody("text/plain".toMediaType()),
                // M56 — idempotency key: the backend dedupes on
                // (org_id, creator, client_request_id), so a retried
                // submission returns the same investigation.
                clientRequestId = UUID.randomUUID().toString()
                    .toRequestBody("text/plain".toMediaType()),
                file = filePart,
                auth = authHeader(),
            )
        }
    }

    override suspend fun investigationHistory(limit: Int): ApiResult<InvestigationListResponse> =
        boundedCall(timeouts.investigationMs) {
            api().investigations(limit = limit, auth = authHeader())
        }

    private fun authHeader(): String? =
        analystTokenProvider()?.trim()?.ifBlank { null }?.let { "Bearer $it" }

    override fun recentHistory(limit: Int): Flow<List<ScanHistoryEntity>> =
        historyDao.observeRecent(limit)

    override suspend fun historyById(id: Long): ScanHistoryEntity? = historyDao.byId(id)

    override suspend fun deleteHistory(id: Long) = historyDao.delete(id)

    override suspend fun clearHistory() = historyDao.clear()

    // ── internals ──────────────────────────────────────────────────────────

    private suspend fun persistScan(
        url: String,
        type: String,
        res: AnalyzeResponse,
        investigationId: String? = null,
    ): Long? {
        return try {
            historyDao.insert(ScanHistoryEntity(
                url = UrlValidator.sanitizeForStorage(url),
                scanType = type,
                riskLevel = res.ensembleRiskLevel,
                scorePercent = res.ensembleScorePercent,
                summaryJson = json.encodeToString(AnalyzeResponse.serializer(), res),
                investigationId = investigationId,
            ))
        } catch (_: Exception) { null } // history must never break a scan
    }

    private suspend fun persistDeepScan(
        url: String,
        res: Phase2ScanResponse,
        investigationId: String? = null,
    ): Long? {
        return try {
            val risk = res.predictiveIntelligence?.prediction?.riskLevel
            historyDao.insert(ScanHistoryEntity(
                url = UrlValidator.sanitizeForStorage(url),
                scanType = "deep_scan",
                riskLevel = risk,
                scorePercent = res.predictiveIntelligence?.prediction?.score?.times(100),
                summaryJson = json.encodeToString(Phase2ScanResponse.serializer(), res),
                investigationId = investigationId,
            ))
        } catch (_: Exception) { null } // history must never break a scan
    }

    private fun kindOf(t: Throwable): ApiErrorKind = when (t) {
        is HttpException -> ApiErrorKind.HTTP
        is java.net.SocketTimeoutException -> ApiErrorKind.TIMEOUT
        is IOException -> ApiErrorKind.NETWORK
        else -> ApiErrorKind.GENERIC
    }

    private fun friendlyMessage(t: Throwable): String = when (t) {
        is HttpException -> when (t.code()) {
            400 -> "Backend rejected the request (HTTP 400). Check the URL."
            404 -> "Backend endpoint not found (HTTP 404). Check the base URL."
            422 -> "Backend could not parse the request (HTTP 422)."
            503 -> "Backend analysis engine is unavailable (HTTP 503)."
            else -> "Backend returned HTTP ${t.code()}."
        }
        is java.net.SocketTimeoutException ->
            "Request timed out. The backend may be busy or unreachable."
        is IOException ->
            "Cannot reach the backend. Check the base URL in Settings and that the server is running."
        is kotlinx.serialization.SerializationException ->
            "Backend returned an unexpected response format."
        else -> "Analysis failed: ${t.message ?: "unknown error"}"
    }
}
