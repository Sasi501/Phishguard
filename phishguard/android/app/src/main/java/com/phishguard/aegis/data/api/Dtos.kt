package com.phishguard.aegis.data.api

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

// ─── Shared ─────────────────────────────────────────────────────────────────

@Serializable
data class HealthResponse(
    val status: String? = null,
    val service: String? = null,
)

@Serializable
data class EngineAvailability(
    val status: String? = null,
    val reason: String? = null,
    val applicable: Boolean? = null,
)

// ─── POST /api/scan/ (multipart form field "url") ───────────────────────────

@Serializable
data class XaiFactor(
    val title: String? = null,
    val description: String? = null,
    val severity: String? = null,
    val source: String? = null,
)

@Serializable
data class EngineSignal(
    val engine: String? = null,
    val score: Double? = null,
    val risk_level: String? = null,
    val status: String? = null,
    val reason: String? = null,
    val match_status: String? = null,
    val source: String? = null,
    val score_type: String? = null,
    val url_scope: String? = null,
)

@Serializable
data class XaiEvidence(
    val summary: String? = null,
    val risk_factors: List<XaiFactor> = emptyList(),
    val safety_factors: List<XaiFactor> = emptyList(),
    val engine_signals: List<EngineSignal> = emptyList(),
)

@Serializable
data class RedirectHop(
    val url: String? = null,
    val status_code: JsonElement? = null,
    val note: String? = null,
)

@Serializable
data class RedirectAnalysis(
    val original_url: String? = null,
    val final_url: String? = null,
    val num_redirects: Int? = null,
    val resolution_state: String? = null,
    val suspicious_redirects: Boolean? = null,
    val loop_detected: Boolean? = null,
    val has_meta_refresh: Boolean? = null,
    val redirect_chain: List<RedirectHop> = emptyList(),
)

@Serializable
data class AnalyzeResponse(
    @SerialName("ensemble_risk_level") val ensembleRiskLevel: String? = null,
    @SerialName("ensemble_score_percent") val ensembleScorePercent: Double? = null,
    @SerialName("xai_summary") val xaiSummary: String? = null,
    val reasons: List<String> = emptyList(),
    @SerialName("analysis_status") val analysisStatus: String? = null,
    @SerialName("individual_scores_percent") val individualScoresPercent: Map<String, Double> = emptyMap(),
    @SerialName("engine_status") val engineStatus: Map<String, EngineAvailability> = emptyMap(),
    val xai: XaiEvidence? = null,
    @SerialName("redirect_analysis") val redirectAnalysis: RedirectAnalysis? = null,
    @SerialName("fusion_method") val fusionMethod: String? = null,
    @SerialName("unified_investigation_id") val unifiedInvestigationId: String? = null,
)

// ─── POST /api/phase2/scan/ (JSON {"url": ...}) ─────────────────────────────

@Serializable
data class Phase2ScanRequest(
    val url: String,
    @SerialName("record_investigation") val recordInvestigation: Boolean = false,
)

@Serializable
data class CampaignMatch(
    val domain: String? = null,
    val classification: String? = null,
    val score: Double? = null,
    val confidence: String? = null,
)

@Serializable
data class CampaignDna(
    @SerialName("campaign_id") val campaignId: String? = null,
    @SerialName("match_count") val matchCount: Int? = null,
    val matches: List<CampaignMatch> = emptyList(),
)

@Serializable
data class BehaviourChangeItem(
    val type: String? = null,
    val detail: String? = null,
    val severity: String? = null,
)

@Serializable
data class BehaviourDiff(
    val changed: Boolean? = null,
    val severity: String? = null,
    val changes: List<BehaviourChangeItem> = emptyList(),
)

@Serializable
data class BehaviourChange(
    @SerialName("is_first_observation") val isFirstObservation: Boolean? = null,
    @SerialName("history_depth") val historyDepth: Int? = null,
    val diff: BehaviourDiff? = null,
)

@Serializable
data class PredictionFactor(
    val signal: String? = null,
    val weight: Double? = null,
    val detail: String? = null,
)

@Serializable
data class Prediction(
    @SerialName("is_prediction") val isPrediction: Boolean? = null,
    @SerialName("not_confirmed_threat_intelligence") val notConfirmedThreatIntelligence: Boolean? = null,
    @SerialName("risk_level") val riskLevel: String? = null,
    val score: Double? = null,
    val confidence: String? = null,
    val factors: List<PredictionFactor> = emptyList(),
)

@Serializable
data class PredictiveIntelligence(
    val prediction: Prediction? = null,
    @SerialName("confirmed_intelligence") val confirmedIntelligence: JsonObject? = null,
)

@Serializable
data class ForensicFactor(
    val signal: String? = null,
    val severity: String? = null,
    val detail: String? = null,
    val source: String? = null,
)

@Serializable
data class Forensics(
    @SerialName("report_id") val reportId: String? = null,
    @SerialName("overall_assessment") val overallAssessment: String? = null,
    val narrative: String? = null,
    @SerialName("risk_factors") val riskFactors: List<ForensicFactor> = emptyList(),
)

@Serializable
data class EngineEvidence(
    val errors: List<String> = emptyList(),
)

// ─── M17 — Unknown threat discovery & brand impersonation ───────────────────

@Serializable
data class DiscoverySignal(
    val category: String? = null,
    val signal: String? = null,
    val weight: Double? = null,
    val detail: String? = null,
    val direction: String? = null,
)

@Serializable
data class BrandMatch(
    val brand: String? = null,
    val confidence: String? = null,
    val indicators: List<String> = emptyList(),
    val evidence: List<String> = emptyList(),
    @SerialName("contradictory_evidence") val contradictoryEvidence: List<String> = emptyList(),
    @SerialName("risk_contribution") val riskContribution: Double? = null,
)

@Serializable
data class BrandIntelligence(
    val hostname: String? = null,
    @SerialName("registrable_domain") val registrableDomain: String? = null,
    val matches: List<BrandMatch> = emptyList(),
    val summary: String? = null,
)

@Serializable
data class DiscoveryResult(
    val verdict: String? = null,
    val confidence: String? = null,
    val score: Double? = null,
    @SerialName("supporting_categories") val supportingCategories: List<String> = emptyList(),
    val signals: List<DiscoverySignal> = emptyList(),
    @SerialName("brand_intelligence") val brandIntelligence: BrandIntelligence? = null,
    val explanation: String? = null,
    @SerialName("data_gaps") val dataGaps: List<String> = emptyList(),
    val note: String? = null,
)

@Serializable
data class Phase2ScanResponse(
    val url: String? = null,
    @SerialName("campaign_dna") val campaignDna: CampaignDna? = null,
    @SerialName("behaviour_change") val behaviourChange: BehaviourChange? = null,
    @SerialName("predictive_intelligence") val predictiveIntelligence: PredictiveIntelligence? = null,
    val forensics: Forensics? = null,
    @SerialName("engine_evidence") val engineEvidence: EngineEvidence? = null,
    val discovery: DiscoveryResult? = null,
    @SerialName("unified_investigation_id") val unifiedInvestigationId: String? = null,
)

// ─── M34 — Unified investigations (/api/investigations/) ────────────────────

@Serializable
data class InvestigationRisk(
    val score: Double? = null,
    val level: String? = null,
    val index: Double? = null,
)

@Serializable
data class Investigation(
    @SerialName("investigation_id") val investigationId: String? = null,
    val kind: String? = null,
    val client: String? = null,
    val target: String? = null,
    val filename: String? = null,
    val status: String? = null,
    val risk: InvestigationRisk? = null,
    @SerialName("soc_incident_id") val socIncidentId: String? = null,
    @SerialName("modality_ref") val modalityRef: String? = null,
    @SerialName("created_at") val createdAt: Double? = null,
)

@Serializable
data class InvestigationSubmitResponse(
    val investigation: Investigation? = null,
    val duplicate: Boolean? = null,
)

@Serializable
data class InvestigationListResponse(
    val count: Int? = null,
    val investigations: List<Investigation> = emptyList(),
)
