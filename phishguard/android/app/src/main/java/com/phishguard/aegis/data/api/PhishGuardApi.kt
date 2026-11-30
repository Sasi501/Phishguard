package com.phishguard.aegis.data.api

import okhttp3.MultipartBody
import okhttp3.RequestBody
import java.util.UUID
import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.Header
import retrofit2.http.Multipart
import retrofit2.http.POST
import retrofit2.http.Part
import retrofit2.http.Query

interface PhishGuardApi {

    /** GET /api/health/ — backend liveness check. */
    @GET("api/health/")
    suspend fun health(): HealthResponse

    /** POST /api/scan/ — multipart form field "url" (same contract as the extension). */
    @Multipart
    @POST("api/scan/")
    suspend fun scan(
        @Part("url") url: RequestBody,
        @Part("record_investigation") recordInvestigation: RequestBody? = null,
    ): AnalyzeResponse

    /** POST /api/phase2/scan/ — full Phase II deep analysis. */
    @POST("api/phase2/scan/")
    suspend fun deepScan(@Body request: Phase2ScanRequest): Phase2ScanResponse

    /**
     * M34 — POST /api/investigations/ — unified investigation submission.
     * Analyst-token gated; pass null file for url/text kinds.
     */
    @Multipart
    @POST("api/investigations/")
    suspend fun submitInvestigation(
        @Part("kind") kind: RequestBody,
        @Part("client") client: RequestBody,
        @Part("url") url: RequestBody?,
        @Part("client_request_id") clientRequestId: RequestBody? = null,
        @Part file: MultipartBody.Part?,
        @Header("Authorization") auth: String?,
    ): InvestigationSubmitResponse

    /** GET /api/investigations/ — org-scoped investigation history. */
    @GET("api/investigations/")
    suspend fun investigations(
        @Query("limit") limit: Int = 100,
        @Header("Authorization") auth: String?,
    ): InvestigationListResponse
}
