package com.phishguard.aegis.util

import com.phishguard.aegis.ui.share.ShareUrl

/**
 * Classifies a raw QR payload before any scan is attempted.
 *
 * Pure and JVM-testable — no Android or camera dependencies. Only absolute
 * http(s) URLs are promoted to scan targets (via [UrlValidator]); every other
 * payload is surfaced as inert text or rejected outright. QR contents are
 * never executed, opened, or interpreted as actions (no tel:, wifi:,
 * javascript:, file:, payment, or app-link handling).
 */
object QrPayloadClassifier {

    private val ANY_SCHEME_RE = Regex("""^[A-Za-z][A-Za-z0-9+.-]*:""")

    sealed interface Result {
        /** Validated http(s) scan target (display is sanitized/masked). */
        data class Url(val display: String, val target: String) : Result

        /** Decoded text that is not a web URL — shown, never acted on. */
        data class NonUrl(val text: String) : Result

        /** Empty, dangerous-scheme, or malformed payload — not scannable. */
        data class Rejected(val reason: String) : Result
    }

    fun classify(raw: String?): Result {
        val trimmed = raw?.trim().orEmpty()
        if (trimmed.isEmpty()) return Result.Rejected("The QR code is empty.")
        if (trimmed.length > UrlValidator.MAX_URL_LENGTH) {
            return Result.Rejected("The QR payload is too long to be a URL.")
        }
        if (ANY_SCHEME_RE.containsMatchIn(trimmed)) {
            if (!trimmed.startsWith("http://", ignoreCase = true) &&
                !trimmed.startsWith("https://", ignoreCase = true)
            ) {
                // javascript:, file:, data:, tel:, sms:, wifi:, intent:, etc.
                return Result.Rejected(
                    "This QR code uses an unsupported scheme and cannot be scanned."
                )
            }
            return when (val v = UrlValidator.validate(trimmed)) {
                is UrlValidator.Result.Valid -> Result.Url(v.displayUrl, v.url)
                is UrlValidator.Result.Invalid -> Result.Rejected(v.reason)
            }
        }
        // No scheme: could be a bare "example.com/path" — try promoting to
        // https exactly like the share-text parser does for bare domains.
        // A dot is required so plain words ("hello", "WIFI:SCOPE") stay text.
        val hostPart = trimmed.substringBefore('/').substringBefore('?')
        val promoted = if (!trimmed.contains(" ") && '.' in hostPart) {
            "https://$trimmed"
        } else {
            null
        }
        if (promoted != null) {
            when (val v = UrlValidator.validate(promoted)) {
                is UrlValidator.Result.Valid -> return Result.Url(v.displayUrl, v.url)
                is UrlValidator.Result.Invalid -> Unit
            }
        }
        return Result.NonUrl(trimmed)
    }
}
