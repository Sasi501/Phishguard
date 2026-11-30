package com.phishguard.aegis

import android.graphics.BitmapFactory
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.suspendCancellableCoroutine
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import kotlin.coroutines.resume

/**
 * M22 diagnostic: verify ML Kit still-image QR decode works on the physical
 * device using the same API path as QrScanScreen.decodeQrFromBitmap.
 * Distinguishes "ML Kit/model broken" from "picker/URI decode broken".
 */
@RunWith(AndroidJUnit4::class)
class QrDecodeInstrumentedTest {

    private suspend fun decodeAsset(name: String): String? =
        suspendCancellableCoroutine { cont ->
            val ctx = InstrumentationRegistry.getInstrumentation().context
            val bmp = ctx.assets.open(name).use { BitmapFactory.decodeStream(it) }
                ?: return@suspendCancellableCoroutine cont.resume(null)
            val image = InputImage.fromBitmap(bmp, 0)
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

    @Test
    fun decodesJpegQr() = runBlocking {
        assertEquals("https://example.com/qr-test", decodeAsset("qr_safe.jpg"))
    }

    @Test
    fun decodesPngQr() = runBlocking {
        assertEquals("https://example.com/qr-test", decodeAsset("qr_safe.png"))
    }

    /**
     * M22 regression: the gallery path must decode a Uri end-to-end
     * (decodeSampledBitmap + ML Kit), the same calls QrScanScreen makes after
     * PickVisualMedia returns. Uses a file:// URI — ContentResolver handles it
     * natively and it exercises the same BitmapFactory/loadThumbnail branches.
     */
    @Test
    fun decodesUriThroughAppPath() = runBlocking {
        val testCtx = InstrumentationRegistry.getInstrumentation().context
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val target = java.io.File(ctx.cacheDir, "qr_safe_test.jpg")
        testCtx.assets.open("qr_safe.jpg").use { input ->
            target.outputStream().use { input.copyTo(it) }
        }
        val uri = android.net.Uri.fromFile(target)
        val bmp = com.phishguard.aegis.ui.qr.decodeSampledBitmap(ctx, uri)
        org.junit.Assert.assertNotNull(bmp)
        assertEquals(
            "https://example.com/qr-test",
            com.phishguard.aegis.ui.qr.decodeQrFromBitmap(bmp!!),
        )
    }
}
