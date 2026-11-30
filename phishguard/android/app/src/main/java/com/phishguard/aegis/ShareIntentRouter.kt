package com.phishguard.aegis

/**
 * Pure routing logic for share/view intents — no Android framework types so it
 * is unit-testable on the JVM. MainActivity extracts the raw fields from the
 * [android.content.Intent] and delegates here.
 *
 * Rules:
 * - ACTION_SEND / ACTION_SEND_MULTIPLE: text and text/uri-list payloads are
 *   offered for URL extraction; image MIME shares are acknowledged as
 *   unsupported (no OCR, no binary interpretation, no upload).
 * - ACTION_VIEW: only http/https data URIs.
 * - Content is offered to [ShareIntake] for user confirmation — never opened
 *   or scanned automatically.
 */
object ShareIntentRouter {

    const val ACTION_SEND = "android.intent.action.SEND"
    const val ACTION_SEND_MULTIPLE = "android.intent.action.SEND_MULTIPLE"
    const val ACTION_VIEW = "android.intent.action.VIEW"

    /**
     * @param streamUris URI strings from EXTRA_STREAM (uri-list shares and
     *        SEND_MULTIPLE batches). May contain http(s) links or content://
     *        references; only extractable http(s) URLs are usable downstream.
     */
    fun route(
        action: String?,
        mimeType: String?,
        sendText: String?,
        viewUrl: String?,
        streamUris: List<String>? = null,
    ) {
        when (action) {
            ACTION_SEND, ACTION_SEND_MULTIPLE -> routeSend(mimeType, sendText, streamUris)
            ACTION_VIEW -> {
                // Defaults keep the whole string when a delimiter is absent;
                // downstream UrlValidator remains the strict gate.
                val scheme = viewUrl?.substringBefore("://")?.substringBefore(":")
                if (scheme.equals("http", true) || scheme.equals("https", true)) {
                    viewUrl?.let { ShareIntake.offer(it) }
                }
            }
        }
    }

    private fun routeSend(mimeType: String?, sendText: String?, streamUris: List<String>?) {
        when {
            // Images cannot be scanned for URLs without OCR — acknowledge
            // gracefully, unless the share also carries text (captions often
            // contain the actual link).
            mimeType != null && mimeType.startsWith("image/") && sendText.isNullOrBlank() -> {
                ShareIntake.offerUnsupported("image")
            }
            else -> {
                // text/plain, text/uri-list, null MIME, and other text types:
                // combine EXTRA_TEXT with stream URIs — the parser extracts
                // whatever http(s) links are present.
                val parts = buildList {
                    sendText?.takeIf { it.isNotBlank() }?.let { add(it) }
                    streamUris?.filter { it.isNotBlank() }?.let { addAll(it) }
                }
                if (parts.isNotEmpty()) ShareIntake.offer(parts.joinToString("\n"))
            }
        }
    }
}
