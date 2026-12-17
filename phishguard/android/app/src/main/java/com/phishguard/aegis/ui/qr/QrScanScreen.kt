package com.phishguard.aegis.ui.qr

import android.Manifest
import android.content.pm.PackageManager
import android.graphics.BitmapFactory
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage
import com.phishguard.aegis.PhisGuardApp
import com.phishguard.aegis.data.ApiResult
import com.phishguard.aegis.data.ScanGateway
import com.phishguard.aegis.data.ScanResultNotifier
import com.phishguard.aegis.data.api.AnalyzeResponse
import com.phishguard.aegis.ui.PhisGuardColors
import com.phishguard.aegis.util.QrPayloadClassifier
import java.util.concurrent.Executors
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

data class QrUiState(
    val permissionGranted: Boolean = false,
    val permissionAsked: Boolean = false,
    val decoding: Boolean = false,
    val rawPayload: String? = null,
    val classification: QrPayloadClassifier.Result? = null,
    val scanning: Boolean = false,
    val error: String? = null,
    val notice: String? = null,
)

/**
 * QR intake ViewModel. Camera/image decoding feeds raw payloads here; the VM
 * classifies them ([QrPayloadClassifier]) and runs the normal scan pipeline.
 * Decoded content is never executed or opened automatically.
 */
class QrScanViewModel(
    private val repo: ScanGateway,
    private val notifier: ScanResultNotifier = ScanResultNotifier.NONE,
) : ViewModel() {
    private val _state = MutableStateFlow(QrUiState())
    val state: StateFlow<QrUiState> = _state

    /** Last accepted payload — identical consecutive decodes are ignored. */
    private var lastPayload: String? = null

    fun onPermissionResult(granted: Boolean) {
        _state.value = _state.value.copy(
            permissionGranted = granted,
            permissionAsked = true,
            notice = if (granted) null else
                "Camera permission is needed for live scanning. You can still " +
                "scan a QR image from your gallery below.",
        )
    }

    /** Entry point for still-image decodes; null = no QR found in image. */
    fun onImageResult(raw: String?) {
        if (raw == null) {
            _state.value = _state.value.copy(
                decoding = false,
                notice = "No QR code was found in the selected image.",
            )
            return
        }
        onDecoded(raw)
    }

    /** Entry point for every decoded payload (camera frames + images). */
    fun onDecoded(raw: String?) {
        if (raw.isNullOrBlank()) return
        if (raw == lastPayload && _state.value.classification != null) return
        lastPayload = raw
        val c = QrPayloadClassifier.classify(raw)
        _state.value = _state.value.copy(
            decoding = false,
            // Full payload retained (classifier caps at 2048 chars); the UI
            // truncates for display and flags it so users see the real size.
            rawPayload = raw,
            classification = c,
            error = null,
            notice = when (c) {
                is QrPayloadClassifier.Result.NonUrl ->
                    "This QR code does not contain a supported web URL."
                is QrPayloadClassifier.Result.Rejected -> null
                is QrPayloadClassifier.Result.Url -> null
            },
        )
    }

    /** Clear the decoded payload to arm the scanner for the next code. */
    fun reset() {
        lastPayload = null
        _state.value = QrUiState(
            permissionGranted = _state.value.permissionGranted,
            permissionAsked = _state.value.permissionAsked,
        )
    }

    /** Scan the validated URL from the current payload via the normal pipeline. */
    fun scan(onResult: (String, String, AnalyzeResponse) -> Unit) {
        val s = _state.value
        val url = (s.classification as? QrPayloadClassifier.Result.Url) ?: return
        if (s.scanning) return
        _state.value = s.copy(scanning = true, error = null)
        viewModelScope.launch {
            try {
                when (val r = repo.scan(url.target)) {
                    is ApiResult.Success -> {
                        notifier.onScanResult(url.target, r.data, r.historyId)
                        onResult(url.display, url.target, r.data)
                    }
                    is ApiResult.Error -> _state.value = _state.value.copy(error = r.message)
                }
            } finally {
                // M78 — scanning must reset on success, error, timeout AND
                // coroutine cancellation so the button can never wedge.
                _state.value = _state.value.copy(scanning = false)
            }
        }
    }

    companion object {
        fun factory(repo: ScanGateway, notifier: ScanResultNotifier = ScanResultNotifier.NONE) =
            viewModelFactory { initializer { QrScanViewModel(repo, notifier) } }
    }
}

/** Decode a gallery image downsampled to ~1600px max — QR codes stay legible. */
internal fun decodeSampledBitmap(context: android.content.Context, uri: Uri): android.graphics.Bitmap? {
    // Primary path: stream decode with bounds-based downsampling.
    // decodeStream returns null in bounds-only mode by design — the stream
    // opening and outWidth/outHeight being populated are the real checks.
    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    val boundsStream = try {
        context.contentResolver.openInputStream(uri)
    } catch (_: Exception) { null }
    var sampled: android.graphics.Bitmap? = null
    if (boundsStream != null) {
        boundsStream.use { BitmapFactory.decodeStream(it, null, bounds) }
        if (bounds.outWidth > 0 && bounds.outHeight > 0) {
            var sample = 1
            while (bounds.outWidth / (sample * 2) >= 1600 ||
                bounds.outHeight / (sample * 2) >= 1600
            ) {
                sample *= 2
            }
            val opts = BitmapFactory.Options().apply { inSampleSize = sample }
            sampled = try {
                context.contentResolver.openInputStream(uri)?.use {
                    BitmapFactory.decodeStream(it, null, opts)
                }
            } catch (_: Exception) { null }
        }
    }
    if (sampled != null) return sampled
    // Fallback: some picker/provider URIs open a stream BitmapFactory cannot
    // decode. ContentResolver.loadThumbnail is the supported API (29+).
    if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
        try {
            return context.contentResolver.loadThumbnail(
                uri, android.util.Size(1600, 1600), null,
            )
        } catch (_: Exception) { /* no thumbnail available */ }
    }
    return null
}

/** Decode the first QR code in a still image via ML Kit. Null = no QR found. */
internal suspend fun decodeQrFromBitmap(bitmap: android.graphics.Bitmap): String? =
    suspendCancellableCoroutine { cont ->
        val image = InputImage.fromBitmap(bitmap, 0)
        val scanner = BarcodeScanning.getClient(
            BarcodeScannerOptions.Builder()
                .setBarcodeFormats(Barcode.FORMAT_QR_CODE)
                .build()
        )
        scanner.process(image)
            .addOnSuccessListener { barcodes ->
                cont.resume(barcodes.firstOrNull { it.rawValue != null }?.rawValue)
            }
            .addOnFailureListener { cont.resume(null) }
            .addOnCompleteListener { scanner.close() }
    }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun QrScanScreen(
    onBack: () -> Unit,
    onScanResult: (String, String, AnalyzeResponse) -> Unit,
) {
    val context = LocalContext.current
    val app = context.applicationContext as PhisGuardApp
    val vm: QrScanViewModel =
        viewModel(factory = QrScanViewModel.factory(app.container.repository, app.container.scanNotifier))
    val state by vm.state.collectAsState()

    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted -> vm.onPermissionResult(granted) }

    // Check permission once on entry; request only on explicit user action.
    LaunchedEffect(Unit) {
        val granted = ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        if (granted) vm.onPermissionResult(true)
    }

    val scope = rememberCoroutineScope()

    // Photo picker — no storage permission required on modern Android.
    val imagePicker = rememberLauncherForActivityResult(
        ActivityResultContracts.PickVisualMedia()
    ) { uri: Uri? ->
        if (uri != null) {
            scope.launch {
                val bmp = try {
                    decodeSampledBitmap(context, uri)
                } catch (_: Exception) { null }
                vm.onImageResult(bmp?.let { decodeQrFromBitmap(it) })
            }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("QR SCANNER", color = PhisGuardColors.Cyan) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface),
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                "Point the camera at a QR code, or pick an image containing one. " +
                    "Decoded links are checked by PhishGuard — never opened automatically.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.8f),
            )

            if (state.permissionGranted) {
                CameraPreview(onDecoded = vm::onDecoded, enabled = state.classification == null)
            } else {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            if (state.permissionAsked) {
                                "Camera access was denied. Enable it in system settings " +
                                    "for live scanning, or use an image below."
                            } else {
                                "Camera permission is required for live QR scanning."
                            },
                            style = MaterialTheme.typography.bodyMedium,
                        )
                        Button(onClick = {
                            permissionLauncher.launch(Manifest.permission.CAMERA)
                        }) { Text("ENABLE CAMERA") }
                    }
                }
            }

            OutlinedButton(
                onClick = { imagePicker.launch(androidx.activity.result.PickVisualMediaRequest(
                    ActivityResultContracts.PickVisualMedia.ImageOnly
                )) },
                modifier = Modifier.fillMaxWidth(),
                enabled = !state.scanning,
            ) { Text("SCAN QR FROM IMAGE") }

            state.notice?.let {
                Text(it, style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.8f))
            }
            state.error?.let { Text(it, color = MaterialTheme.colorScheme.error) }

            state.rawPayload?.let { raw ->
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("DECODED CONTENT", style = MaterialTheme.typography.labelSmall,
                            color = PhisGuardColors.Cyan)
                        Text(
                            raw.take(500) + if (raw.length > 500) "…" else "",
                            maxLines = 4, style = MaterialTheme.typography.bodySmall,
                        )
                        if (raw.length > 500) {
                            Text(
                                "Payload truncated for display — full payload is " +
                                    "${raw.length} chars; the classified link above is authoritative.",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
                            )
                        }
                        when (val c = state.classification) {
                            is QrPayloadClassifier.Result.Url -> {
                                Text(c.display, style = MaterialTheme.typography.bodyMedium)
                                Button(
                                    onClick = { vm.scan(onScanResult) },
                                    enabled = !state.scanning,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    if (state.scanning) {
                                        CircularProgressIndicator(
                                            modifier = Modifier.padding(4.dp), strokeWidth = 2.dp)
                                        Text("  Analyzing…")
                                    } else Text("SCAN URL")
                                }
                            }
                            is QrPayloadClassifier.Result.NonUrl -> Unit // notice already shown
                            is QrPayloadClassifier.Result.Rejected ->
                                Text(c.reason, color = MaterialTheme.colorScheme.error,
                                    style = MaterialTheme.typography.bodySmall)
                            null -> Unit
                        }
                    }
                }
                OutlinedButton(onClick = vm::reset, modifier = Modifier.fillMaxWidth()) {
                    Text("SCAN ANOTHER CODE")
                }
            }
        }
    }
}

/** Live camera preview + QR-only analysis. Resources unbind on dispose. */
@OptIn(ExperimentalGetImage::class)
@Composable
private fun CameraPreview(onDecoded: (String) -> Unit, enabled: Boolean) {
    val context = LocalContext.current
    val lifecycleOwner = androidx.lifecycle.compose.LocalLifecycleOwner.current
    val executor = remember { Executors.newSingleThreadExecutor() }
    var provider by remember { mutableStateOf<ProcessCameraProvider?>(null) }

    DisposableEffect(Unit) {
        onDispose {
            provider?.unbindAll()
            executor.shutdown()
        }
    }

    var bound by remember { mutableStateOf(false) }
    AndroidView(
        modifier = Modifier.fillMaxWidth().height(280.dp),
        factory = { ctx ->
            PreviewView(ctx).apply {
                scaleType = PreviewView.ScaleType.FILL_CENTER
                implementationMode = PreviewView.ImplementationMode.COMPATIBLE
            }
        },
        update = { previewView ->
            if (!enabled || bound) return@AndroidView
            bound = true
            val future = ProcessCameraProvider.getInstance(context)
            future.addListener({
                val cameraProvider = future.get()
                provider = cameraProvider
                val preview = Preview.Builder().build().also {
                    it.setSurfaceProvider(previewView.surfaceProvider)
                }
                val analysis = ImageAnalysis.Builder()
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()
                val scanner = BarcodeScanning.getClient(
                    BarcodeScannerOptions.Builder()
                        .setBarcodeFormats(Barcode.FORMAT_QR_CODE)
                        .build()
                )
                // Throttle: at most one ML Kit task in flight — frames arriving
                // while a decode is pending are dropped (KEEP_ONLY_LATEST
                // already bounds buffers; this bounds CPU/battery use).
                val decodeInFlight = java.util.concurrent.atomic.AtomicBoolean(false)
                analysis.setAnalyzer(executor) { imageProxy ->
                    val mediaImage = imageProxy.image
                    if (mediaImage == null || decodeInFlight.get()) {
                        imageProxy.close()
                        return@setAnalyzer
                    }
                    decodeInFlight.set(true)
                    val input = InputImage.fromMediaImage(
                        mediaImage, imageProxy.imageInfo.rotationDegrees
                    )
                    scanner.process(input)
                        .addOnSuccessListener { barcodes ->
                            barcodes.firstOrNull { it.format == Barcode.FORMAT_QR_CODE }
                                ?.rawValue?.let(onDecoded)
                        }
                        .addOnCompleteListener {
                            decodeInFlight.set(false)
                            imageProxy.close()
                        }
                }
                try {
                    cameraProvider.unbindAll()
                    cameraProvider.bindToLifecycle(
                        lifecycleOwner, CameraSelector.DEFAULT_BACK_CAMERA,
                        preview, analysis,
                    )
                } catch (_: Exception) { /* camera busy/unavailable — image scan remains */ }
            }, ContextCompat.getMainExecutor(context))
        },
    )
}
