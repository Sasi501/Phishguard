package com.phishguard.aegis

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/**
 * One-shot hand-off for content delivered via share/view intents.
 *
 * MainActivity offers raw shared text here; AegisNavHost observes [pending]
 * and routes to the share-confirmation screen, which consumes the payload.
 * Payloads are never auto-scanned and never persisted.
 */
object ShareIntake {

    /**
     * @param text shared text to extract URLs from (empty for unsupported shares)
     * @param unsupportedKind non-null when the share type itself can't be
     *        scanned (e.g. "image") — the UI shows a graceful explanation
     *        instead of a URL list.
     */
    data class Payload(val id: Long, val text: String, val unsupportedKind: String? = null) {
        val isUnsupported get() = unsupportedKind != null
    }

    private val _pending = MutableStateFlow<Payload?>(null)
    val pending: StateFlow<Payload?> = _pending

    private var counter = 0L

    fun offer(text: String) {
        if (text.isBlank()) return
        _pending.value = Payload(++counter, text)
    }

    /** Record a share we cannot scan (image, etc.) for a graceful message. */
    fun offerUnsupported(kind: String) {
        _pending.value = Payload(++counter, "", unsupportedKind = kind)
    }

    /** Clear the pending payload (called when the share screen is dismissed). */
    fun consume() {
        _pending.value = null
    }
}
