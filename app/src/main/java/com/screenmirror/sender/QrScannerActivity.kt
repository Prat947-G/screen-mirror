package com.screenmirror.sender

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.ImageFormat
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.media.Image
import android.media.ImageReader
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.util.Size
import android.view.Gravity
import android.view.Surface
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.View
import android.widget.Button
import android.widget.FrameLayout
import android.widget.TextView
import com.google.zxing.BinaryBitmap
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.screenmirror.R
import com.screenmirror.discovery.DiscoveryManager
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Ultra-lean Camera2 + ZXing Core QR scanner activity (zero Play Services / CameraX bloat).
 * Validates scanned {@code sm://} URIs via {@link DiscoveryManager#parseDeepLink} before
 * returning {@link #EXTRA_SCANNED_URI} to {@link SenderActivity}.
 */
class QrScannerActivity : Activity(), SurfaceHolder.Callback {

    private lateinit var previewSurface: SurfaceView
    private lateinit var statusText: TextView

    private var cameraThread: HandlerThread? = null
    private var cameraHandler: Handler? = null
    private var cameraDevice: CameraDevice? = null
    private var captureSession: CameraCaptureSession? = null
    private var imageReader: ImageReader? = null

    private var selectedSize = Size(1280, 720)
    private var sensorOrientation = 90
    private var selectedCameraId: String? = null
    @Volatile
    private var isResumed = false
    @Volatile
    private var surfaceReady = false
    private var permissionGranted = false
    private val scanFinished = AtomicBoolean(false)
    private val decoding = AtomicBoolean(false)
    private var lastDecodeAttemptMs = 0L

    private val qrReader = QRCodeReader()
    private var yBuffer: ByteArray = ByteArray(0)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_qr_scanner)

        previewSurface = findViewById(R.id.qrPreviewSurface)
        statusText = findViewById(R.id.tvQrStatus)
        findViewById<Button>(R.id.btnQrCancel).setOnClickListener {
            setResult(RESULT_CANCELED)
            finish()
        }

        previewSurface.holder.addCallback(this)
        (previewSurface.parent as? View)?.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ ->
            adjustPreviewAspectRatio()
        }

        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            permissionGranted = true
        } else {
            requestPermissions(arrayOf(Manifest.permission.CAMERA), REQ_CAMERA)
        }
    }

    override fun onResume() {
        super.onResume()
        isResumed = true
        startCameraThread()
        if (permissionGranted && surfaceReady) {
            openCameraIfReady()
        }
    }

    override fun onPause() {
        isResumed = false
        closeCamera()
        stopCameraThread()
        super.onPause()
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_CAMERA) {
            if (grantResults.isNotEmpty() && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
                permissionGranted = true
                if (surfaceReady) {
                    openCameraIfReady()
                }
            } else {
                setResult(RESULT_PERMISSION_DENIED)
                finish()
            }
        }
    }

    override fun surfaceCreated(holder: SurfaceHolder) {
        surfaceReady = true
        if (permissionGranted) {
            openCameraIfReady()
        }
    }

    override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {}

    override fun surfaceDestroyed(holder: SurfaceHolder) {
        surfaceReady = false
        closeCamera()
    }

    private fun startCameraThread() {
        if (cameraThread != null) return
        val thread = HandlerThread("sm-qr-cam").apply { start() }
        cameraThread = thread
        cameraHandler = Handler(thread.looper)
    }

    private fun stopCameraThread() {
        val thread = cameraThread
        cameraThread = null
        cameraHandler = null
        thread?.quitSafely()
        if (thread != null) {
            try {
                thread.join(300L)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun openCameraIfReady() {
        if (!isResumed || !permissionGranted || !surfaceReady || cameraDevice != null || scanFinished.get()) return
        val handler = cameraHandler ?: return
        val camMgr = getSystemService(Context.CAMERA_SERVICE) as? CameraManager ?: run {
            statusText.text = "Camera service unavailable"
            return
        }

        try {
            val camId = pickCameraAndSize(camMgr) ?: run {
                statusText.text = "No camera available"
                return
            }
            selectedCameraId = camId
            previewSurface.holder.setFixedSize(selectedSize.width, selectedSize.height)
            runOnUiThread { adjustPreviewAspectRatio() }

            val reader = ImageReader.newInstance(
                selectedSize.width,
                selectedSize.height,
                ImageFormat.YUV_420_888,
                2
            )
            reader.setOnImageAvailableListener({ ir ->
                val img = ir.acquireLatestImage() ?: return@setOnImageAvailableListener
                try {
                    processYuvFrame(img)
                } finally {
                    img.close()
                }
            }, handler)
            imageReader = reader

            camMgr.openCamera(camId, object : CameraDevice.StateCallback() {
                override fun onOpened(camera: CameraDevice) {
                    if (!isResumed || !surfaceReady || scanFinished.get()) {
                        camera.close()
                        return
                    }
                    cameraDevice = camera
                    createPreviewSession(camera, reader)
                }

                override fun onDisconnected(camera: CameraDevice) {
                    camera.close()
                    if (cameraDevice === camera) cameraDevice = null
                }

                override fun onError(camera: CameraDevice, error: Int) {
                    camera.close()
                    if (cameraDevice === camera) cameraDevice = null
                    runOnUiThread {
                        statusText.text = "Camera error ($error)"
                    }
                }
            }, handler)
        } catch (e: Exception) {
            statusText.text = "Cannot open camera: ${e.message ?: "error"}"
        }
    }

    private fun pickCameraAndSize(camMgr: CameraManager): String? {
        var fallbackId: String? = null
        for (id in camMgr.cameraIdList) {
            val chars = camMgr.getCameraCharacteristics(id)
            val facing = chars.get(CameraCharacteristics.LENS_FACING)
            if (fallbackId == null) fallbackId = id
            if (facing == CameraCharacteristics.LENS_FACING_BACK) {
                sensorOrientation = chars.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 90
                selectedSize = chooseBestYuvSize(chars)
                return id
            }
        }
        val chosen = fallbackId ?: return null
        val chosenChars = camMgr.getCameraCharacteristics(chosen)
        sensorOrientation = chosenChars.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 90
        selectedSize = chooseBestYuvSize(chosenChars)
        return chosen
    }

    private fun adjustPreviewAspectRatio() {
        val parent = previewSurface.parent as? View ?: return
        val parentW = parent.width
        val parentH = parent.height
        if (parentW <= 0 || parentH <= 0) return

        @Suppress("DEPRECATION")
        val displayRotation = windowManager?.defaultDisplay?.rotation ?: Surface.ROTATION_0
        val displayDegrees = when (displayRotation) {
            Surface.ROTATION_90 -> 90
            Surface.ROTATION_180 -> 180
            Surface.ROTATION_270 -> 270
            else -> 0
        }
        val relativeDegrees = (sensorOrientation - displayDegrees + 360) % 360
        val swapAxes = (relativeDegrees == 90 || relativeDegrees == 270)
        val contentW = (if (swapAxes) selectedSize.height else selectedSize.width).coerceAtLeast(1)
        val contentH = (if (swapAxes) selectedSize.width else selectedSize.height).coerceAtLeast(1)

        val parentRatio = parentW.toDouble() / parentH.toDouble()
        val contentRatio = contentW.toDouble() / contentH.toDouble()
        val targetW: Int
        val targetH: Int
        if (contentRatio > parentRatio) {
            targetW = parentW
            targetH = (parentW / contentRatio).toInt().coerceAtLeast(1)
        } else {
            targetH = parentH
            targetW = (parentH * contentRatio).toInt().coerceAtLeast(1)
        }
        val lp = (previewSurface.layoutParams as? FrameLayout.LayoutParams)
            ?: FrameLayout.LayoutParams(targetW, targetH, Gravity.CENTER)
        if (lp.width != targetW || lp.height != targetH || lp.gravity != Gravity.CENTER) {
            lp.width = targetW
            lp.height = targetH
            lp.gravity = Gravity.CENTER
            previewSurface.layoutParams = lp
        }
    }

    private fun chooseBestYuvSize(chars: CameraCharacteristics): Size {
        val map = chars.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
            ?: return Size(1280, 720)
        val sizes = map.getOutputSizes(ImageFormat.YUV_420_888) ?: return Size(1280, 720)
        return sizes
            .filter { it.width in 480..1280 && it.height in 360..960 }
            .maxByOrNull { it.width * it.height }
            ?: sizes.minByOrNull { it.width * it.height }
            ?: Size(1280, 720)
    }

    private fun createPreviewSession(camera: CameraDevice, reader: ImageReader) {
        val handler = cameraHandler ?: return
        val surf = previewSurface.holder.surface ?: return
        if (!surf.isValid) return
        try {
            val req = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                addTarget(surf)
                addTarget(reader.surface)
                set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
            }
            @Suppress("DEPRECATION")
            camera.createCaptureSession(
                listOf(surf, reader.surface),
                object : CameraCaptureSession.StateCallback() {
                    override fun onConfigured(session: CameraCaptureSession) {
                        if (!isResumed || cameraDevice == null || scanFinished.get()) {
                            session.close()
                            return
                        }
                        captureSession = session
                        try {
                            session.setRepeatingRequest(req.build(), null, handler)
                        } catch (_: Exception) {
                        }
                    }

                    override fun onConfigureFailed(session: CameraCaptureSession) {
                        runOnUiThread { statusText.text = "Camera preview configuration failed" }
                    }
                },
                handler
            )
        } catch (_: Exception) {
        }
    }

    private fun processYuvFrame(image: Image) {
        if (scanFinished.get()) return
        val nowMs = System.nanoTime() / 1_000_000L
        if (nowMs - lastDecodeAttemptMs < DECODE_INTERVAL_MS) return
        if (!decoding.compareAndSet(false, true)) return
        lastDecodeAttemptMs = nowMs

        try {
            val w = image.width
            val h = image.height
            val yPlane = image.planes[0]
            val buf = yPlane.buffer
            val rowStride = yPlane.rowStride
            val pixelStride = yPlane.pixelStride
            val needed = w * h
            if (yBuffer.size != needed) {
                yBuffer = ByteArray(needed)
            }

            if (pixelStride == 1 && rowStride == w) {
                buf.position(0)
                if (buf.remaining() < needed) return
                buf.get(yBuffer, 0, needed)
            } else {
                var dst = 0
                for (row in 0 until h) {
                    val rowStart = row * rowStride
                    if (pixelStride == 1) {
                        buf.position(rowStart)
                        buf.get(yBuffer, dst, w)
                        dst += w
                    } else {
                        for (col in 0 until w) {
                            yBuffer[dst++] = buf.get(rowStart + col * pixelStride)
                        }
                    }
                }
            }

            val source = PlanarYUVLuminanceSource(yBuffer, w, h, 0, 0, w, h, false)
            val bitmap = BinaryBitmap(HybridBinarizer(source))
            val text = try {
                qrReader.decode(bitmap).text
            } catch (_: Exception) {
                null
            } finally {
                qrReader.reset()
            }

            if (text != null) {
                val parsed = DiscoveryManager.parseDeepLink(text)
                if (parsed != null) {
                    if (scanFinished.compareAndSet(false, true)) {
                        runOnUiThread {
                            setResult(RESULT_OK, Intent().putExtra(EXTRA_SCANNED_URI, text))
                            finish()
                        }
                    }
                } else {
                    runOnUiThread {
                        statusText.setText(R.string.qr_scanner_invalid)
                    }
                }
            }
        } finally {
            decoding.set(false)
        }
    }

    private fun closeCamera() {
        try {
            captureSession?.close()
        } catch (_: Exception) {
        }
        captureSession = null
        try {
            cameraDevice?.close()
        } catch (_: Exception) {
        }
        cameraDevice = null
        try {
            imageReader?.close()
        } catch (_: Exception) {
        }
        imageReader = null
    }

    companion object {
        const val EXTRA_SCANNED_URI = "extra_scanned_uri"
        const val RESULT_PERMISSION_DENIED = Activity.RESULT_FIRST_USER + 1
        private const val REQ_CAMERA = 201
        private const val DECODE_INTERVAL_MS = 120L
    }
}
