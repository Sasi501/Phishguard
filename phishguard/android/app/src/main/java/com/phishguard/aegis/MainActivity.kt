package com.phishguard.aegis

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.ui.graphics.Color
import com.phishguard.aegis.notify.AndroidAlertPoster
import com.phishguard.aegis.ui.PhisGuardColors
import com.phishguard.aegis.ui.navigation.AegisNavHost

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        // Only handle the launch intent on a fresh create — on configuration
        // change / process restore the same intent is redelivered and would
        // re-offer the share/notification payload, stacking duplicate screens.
        // Warm starts still arrive via onNewIntent.
        if (savedInstanceState == null) {
            handleShareIntent(intent)
            handleNotificationIntent(intent)
        }
        setContent {
            MaterialTheme(
                colorScheme = darkColorScheme(
                    primary = PhisGuardColors.Cyan,
                    onPrimary = Color.Black,
                    secondary = PhisGuardColors.Green,
                    background = PhisGuardColors.Bg,
                    surface = PhisGuardColors.Surface,
                    onBackground = PhisGuardColors.Text,
                    onSurface = PhisGuardColors.Text,
                    error = PhisGuardColors.Red,
                ),
            ) {
                AegisNavHost()
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleShareIntent(intent)
        handleNotificationIntent(intent)
    }

    /**
     * Notification tap-through: carries only a history id, resolved against
     * local scan history by the nav host. Works for cold start and
     * already-running instances alike.
     */
    private fun handleNotificationIntent(intent: Intent?) {
        val id = intent?.getLongExtra(AndroidAlertPoster.EXTRA_HISTORY_ID, -1L) ?: -1L
        if (id > 0) ScanNavIntake.offer(id)
    }

    /**
     * Route shared content into [ShareIntake]. Nothing is scanned or opened
     * automatically — the share-confirmation screen requires an explicit tap.
     */
    private fun handleShareIntent(intent: Intent?) {
        ShareIntentRouter.route(
            action = intent?.action,
            mimeType = intent?.type,
            sendText = sharedText(intent),
            viewUrl = intent?.data?.toString(),
            streamUris = streamUris(intent),
        )
    }

    /**
     * EXTRA_TEXT is a single String for ACTION_SEND but an
     * ArrayList<CharSequence> for ACTION_SEND_MULTIPLE (e.g. forwarding
     * several messages at once). Both forms are flattened to one text blob —
     * ShareTextParser extracts every URL it contains.
     */
    private fun sharedText(intent: Intent?): String? {
        intent ?: return null
        val single = intent.getStringExtra(Intent.EXTRA_TEXT)
        val multi = mutableListOf<String>()
        // EXTRA_TEXT may arrive as ArrayList<CharSequence> (standard share
        // sheet) or ArrayList<String> (some senders / adb --esa produces
        // String[] which surfaces here on older APIs) — accept both forms.
        if (Build.VERSION.SDK_INT >= 33) {
            intent.getCharSequenceArrayListExtra(Intent.EXTRA_TEXT)
                ?.forEach { multi += it.toString() }
        } else {
            @Suppress("DEPRECATION")
            intent.getCharSequenceArrayListExtra(Intent.EXTRA_TEXT)
                ?.forEach { multi += it.toString() }
            @Suppress("DEPRECATION")
            intent.getStringArrayListExtra(Intent.EXTRA_TEXT)
                ?.forEach { multi += it }
        }
        // API 33+ typed getter can miss String-typed lists sent by third-party
        // apps; fall back to the untyped parcelable read.
        if (multi.isEmpty() && Build.VERSION.SDK_INT >= 33) {
            @Suppress("DEPRECATION")
            intent.getStringArrayListExtra(Intent.EXTRA_TEXT)
                ?.forEach { multi += it }
        }
        return buildList {
            single?.takeIf { it.isNotBlank() }?.let { add(it) }
            multi.filter { it.isNotBlank() }.let { addAll(it) }
        }.distinct().joinToString("\n").ifBlank { null }
    }

    /**
     * EXTRA_STREAM carries a single Uri for ACTION_SEND and an
     * ArrayList<Uri> for ACTION_SEND_MULTIPLE (text/uri-list shares and
     * multi-item batches). Only the URI strings are forwarded — content is
     * never opened or read here.
     */
    private fun streamUris(intent: Intent?): List<String>? {
        intent ?: return null
        val uris = mutableListOf<String>()
        if (Build.VERSION.SDK_INT >= 33) {
            intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                ?.let { uris += it.toString() }
            intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
                ?.let { list -> uris += list.map { it.toString() } }
        } else {
            @Suppress("DEPRECATION")
            (intent.getParcelableExtra(Intent.EXTRA_STREAM) as? Uri)
                ?.let { uris += it.toString() }
            @Suppress("DEPRECATION")
            intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM)
                ?.let { list -> uris += list.map { it.toString() } }
        }
        // ClipData is the modern carrier for multi-item shares.
        intent.clipData?.let { clip ->
            for (i in 0 until clip.itemCount) {
                clip.getItemAt(i).uri?.let { uris += it.toString() }
            }
        }
        return uris.distinct().ifEmpty { null }
    }
}
