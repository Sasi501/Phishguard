package com.phishguard.aegis

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/**
 * One-shot hand-off for notification tap-throughs. Carries only the Room
 * history id — never URLs or result payloads. The nav host resolves the id
 * against scan history; missing records degrade gracefully.
 */
object ScanNavIntake {

    data class Target(val historyId: Long, val nonce: Long)

    private val _pending = MutableStateFlow<Target?>(null)
    val pending: StateFlow<Target?> = _pending

    private var counter = 0L

    fun offer(historyId: Long) {
        if (historyId <= 0) return
        _pending.value = Target(historyId, ++counter)
    }

    fun consume() {
        _pending.value = null
    }
}
