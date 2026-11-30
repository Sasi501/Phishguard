package com.phishguard.aegis.data

import com.phishguard.aegis.data.api.AnalyzeResponse
import com.phishguard.aegis.data.api.Phase2ScanResponse

/**
 * Receives fresh scan outcomes for side-effects (phishing alerts).
 * Implementations must be cheap, non-blocking and failure-safe — a notifier
 * must never break or delay a scan.
 */
interface ScanResultNotifier {
    fun onScanResult(url: String, result: AnalyzeResponse, historyId: Long? = null)
    fun onDeepResult(url: String, result: Phase2ScanResponse, historyId: Long? = null)

    /** Shared no-op for tests and contexts without notification support. */
    object NONE : ScanResultNotifier {
        override fun onScanResult(url: String, result: AnalyzeResponse, historyId: Long?) {}
        override fun onDeepResult(url: String, result: Phase2ScanResponse, historyId: Long?) {}
    }
}
