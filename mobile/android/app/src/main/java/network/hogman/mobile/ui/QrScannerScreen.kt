package network.hogman.mobile.ui

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

@Composable
fun QrScannerScreen(
    onScanned: (String) -> Unit,
    onCancel: () -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current

    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED,
        )
    }
    var cameraError by remember { mutableStateOf<String?>(null) }

    val permLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { granted ->
        hasCameraPermission = granted
        if (!granted) {
            cameraError = "Camera permission is needed to scan a QR code. You can also paste the link manually."
        }
    }

    LaunchedEffect(Unit) {
        if (!hasCameraPermission) {
            permLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(HogmanColors.Background),
    ) {
        if (hasCameraPermission && cameraError == null) {
            val analyzerExecutor = remember { Executors.newSingleThreadExecutor() }
            val delivered = remember { AtomicBoolean(false) }
            val disposed = remember { AtomicBoolean(false) }
            val cameraProviderRef = remember { AtomicReference<ProcessCameraProvider?>(null) }

            DisposableEffect(Unit) {
                onDispose {
                    disposed.set(true)
                    try {
                        cameraProviderRef.getAndSet(null)?.unbindAll()
                    } catch (_: Throwable) {
                    }
                    analyzerExecutor.shutdown()
                }
            }

            AndroidView(
                modifier = Modifier.fillMaxSize(),
                factory = { ctx ->
                    val previewView = PreviewView(ctx).apply {
                        // Render camera preview in a TextureView bound to the Activity's
                        // FLAG_SECURE window rather than a separate SurfaceView layer.
                        implementationMode = PreviewView.ImplementationMode.COMPATIBLE
                    }
                    val providerFuture = ProcessCameraProvider.getInstance(ctx)
                    providerFuture.addListener(
                        {
                            try {
                                val provider = providerFuture.get()
                                if (disposed.get()) {
                                    provider.unbindAll()
                                    return@addListener
                                }
                                cameraProviderRef.set(provider)
                                val preview = Preview.Builder().build().also {
                                    it.surfaceProvider = previewView.surfaceProvider
                                }
                                val analysis = ImageAnalysis.Builder()
                                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                                    .build()
                                val reader = MultiFormatReader().apply {
                                    setHints(
                                        mapOf(
                                            DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
                                        ),
                                    )
                                }
                                analysis.setAnalyzer(analyzerExecutor) { proxy ->
                                    try {
                                        if (!disposed.get() && !delivered.get()) {
                                            decodeQr(reader, proxy)?.let { text ->
                                                if (delivered.compareAndSet(false, true)) {
                                                    previewView.post { onScanned(text) }
                                                }
                                            }
                                        }
                                    } finally {
                                        proxy.close()
                                    }
                                }
                                provider.unbindAll()
                                provider.bindToLifecycle(
                                    lifecycleOwner,
                                    CameraSelector.DEFAULT_BACK_CAMERA,
                                    preview,
                                    analysis,
                                )
                            } catch (t: Throwable) {
                                if (!disposed.get()) {
                                    cameraError = t.message ?: "Could not open camera."
                                }
                            }
                        },
                        ContextCompat.getMainExecutor(ctx),
                    )
                    previewView
                },
            )

            Box(
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .fillMaxWidth()
                    .background(HogmanColors.Background.copy(alpha = 0.85f))
                    .padding(20.dp),
            ) {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Text(
                        text = "Point at the QR code on home.<pen> or an invite.",
                        color = HogmanColors.Ink,
                    )
                    OutlinedButton(
                        onClick = onCancel,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Cancel")
                    }
                }
            }
        } else {
            Column(
                modifier = Modifier
                    .align(Alignment.Center)
                    .padding(24.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Text(
                    text = cameraError ?: "Waiting for camera permission…",
                    color = HogmanColors.Ink,
                )
                if (!hasCameraPermission) {
                    Button(onClick = { permLauncher.launch(Manifest.permission.CAMERA) }) {
                        Text("Grant camera permission")
                    }
                }
                OutlinedButton(onClick = onCancel) {
                    Text("Back to paste link")
                }
            }
        }
    }
}

private fun decodeQr(reader: MultiFormatReader, image: ImageProxy): String? {
    val plane = image.planes.firstOrNull() ?: return null
    val width = image.width
    val height = image.height
    if (width <= 0 || height <= 0) return null
    val rowStride = plane.rowStride
    val pixelStride = plane.pixelStride
    if (rowStride < width || pixelStride <= 0) return null

    val buf = plane.buffer
    val remaining = buf.remaining()
    val yBytes = ByteArray(width * height)
    if (pixelStride == 1 && rowStride == width && remaining >= yBytes.size) {
        buf.get(yBytes, 0, yBytes.size)
    } else {
        val raw = ByteArray(remaining)
        buf.get(raw)
        for (row in 0 until height) {
            val rowStart = row * rowStride
            if (rowStart >= raw.size) return null
            if (pixelStride == 1) {
                if (raw.size - rowStart < width) return null
                System.arraycopy(raw, rowStart, yBytes, row * width, width)
            } else {
                val lastOffset = rowStart + (width - 1) * pixelStride
                if (lastOffset >= raw.size) return null
                val dstRow = row * width
                for (col in 0 until width) {
                    yBytes[dstRow + col] = raw[rowStart + col * pixelStride]
                }
            }
        }
    }
    return try {
        val source = PlanarYUVLuminanceSource(
            yBytes,
            width,
            height,
            0,
            0,
            width,
            height,
            false,
        )
        reader.decodeWithState(BinaryBitmap(HybridBinarizer(source)))?.text
    } catch (_: Throwable) {
        null
    } finally {
        reader.reset()
    }
}
