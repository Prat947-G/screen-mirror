package com.screenmirror.sender

import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.Bitmap
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioPlaybackCaptureConfiguration
import android.media.AudioRecord
import android.media.Image
import android.media.ImageReader
import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaCodecList
import android.media.MediaFormat
import android.media.MediaMuxer
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.provider.MediaStore
import android.view.Surface
import android.view.WindowManager
import com.screenmirror.R
import com.screenmirror.discovery.DiscoveryManager
import com.screenmirror.nativecore.NativeEngine
import com.screenmirror.protocol.AdaptiveController
import com.screenmirror.protocol.PairingAuth
import com.screenmirror.protocol.WirePacket
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.text.SimpleDateFormat
import java.util.Arrays
import java.util.Date
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.roundToInt

/**
 * Foreground Service for Android 14/15 compliant screen + internal audio capture.
 *
 * <p>Fails closed if directional 256-bit AEAD keys or native encrypted transport are absent.
 */
class ScreenCaptureService : Service() {

    private val running = AtomicBoolean(false)
    private val thermalStatus = AtomicInteger(0)
    private val lastSyncRequestMs = AtomicLong(0L)
    private val encoderLock = Any()

    private var mediaProjection: MediaProjection? = null
    private var virtualDisplay: VirtualDisplay? = null
    private var videoEncoder: MediaCodec? = null
    private var inputSurface: Surface? = null
    private var audioRecord: AudioRecord? = null
    private var wifiLock: WifiManager.WifiLock? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private var thermalListener: Any? = null

    private var encoderThread: HandlerThread? = null
    private var encoderHandler: Handler? = null
    private var audioThread: Thread? = null

    private var browserServer: BrowserMirrorServer? = null
    private var browserVirtualDisplay: VirtualDisplay? = null
    private var browserImageReader: ImageReader? = null
    private var browserThread: HandlerThread? = null
    private var browserHandler: Handler? = null
    private var browserBitmap: Bitmap? = null
    private var browserPackBuffer: ByteBuffer? = null
    private var browserRowScratch: ByteArray? = null
    @Volatile
    private var browserStopping: Boolean = false
    @Volatile
    private var browserModeActive: Boolean = false
    @Volatile
    private var browserBoundPort: Int = 0
    private var lastBrowserFrameNs: Long = 0L
    private var lastBrowserAdaptNs: Long = 0L
    private var lastBrowserPixelHash: Long = 0L
    private var hasLastBrowserPixelHash: Boolean = false
    private var lastBrowserEmitNs: Long = 0L
    private var browserCleanTicks: Int = 0
    @Volatile
    private var browserFrameIntervalNs: Long = BROWSER_DEFAULT_INTERVAL_NS
    @Volatile
    private var browserJpegQuality: Int = BROWSER_DEFAULT_JPEG_QUALITY
    private val browserJpegOut = ByteArrayOutputStream(64 * 1024)

    private val recordingLock = Any()
    @Volatile
    private var recordingRequested: Boolean = false
    private var mediaMuxer: MediaMuxer? = null
    private var muxerVideoTrack: Int = -1
    private var muxerAudioTrack: Int = -1
    private var muxerStarted: Boolean = false
    private var muxerWaitingKeyframe: Boolean = true
    private var muxerBasePtsUs: Long = -1L
    private var lastMuxAudioPtsUs: Long = -1L
    private var recordingVideoFormat: MediaFormat? = null
    private var recordingAudioFormat: MediaFormat? = null
    @Volatile
    private var audioCaptureActive: Boolean = false
    private var recordingPfd: ParcelFileDescriptor? = null
    private var recordingMediaUri: Uri? = null
    private var recordingFilePath: String? = null
    private val muxerBufferInfo = MediaCodec.BufferInfo()

    private var engine: NativeEngine? = null
    private var discovery: DiscoveryManager? = null
    private var adaptive = AdaptiveController()
    private var currentFecGroupSize = 8
    private var targetEndpoint: String = ""
    private var lastPliCount = 0L
    private var lastPacketsTx = 0L
    private var lastFecRepairs = 0L
    private var lastDroppedFrames = 0L
    private var lastFramesTx = 0L
    private var lastTelemetryMs = 0L
    private val txFramesCount = AtomicLong(0L)
    private var latestCodecConfig: ByteArray? = null
    private var justEmittedConfig = false

    @Volatile
    private var audioMuted = false
    @Volatile
    private var audioVolume = 0.7f
    @Volatile
    private var useHevc = false
    @Volatile
    private var capturedContentVisible = true
    @Volatile
    private var streamStartUs = 0L
    @Volatile
    private var videoPtsOffsetUs: Long? = null
    @Volatile
    private var lastEmittedVideoPtsUs: Long = -1L
    @Volatile
    private var activeEncoderWidth = 0
    @Volatile
    private var activeEncoderHeight = 0
    @Volatile
    private var activeEncoderFps = 0
    @Volatile
    private var encodeAvgMs = 0.0

    private val projectionCallback = object : MediaProjection.Callback() {
        override fun onStop() {
            stopCaptureAndSelf()
        }

        override fun onCapturedContentResize(width: Int, height: Int) {
            if (!running.get() || width <= 0 || height <= 0) return
            adaptive.setSourceDimensions(width, height)
            val profile = adaptive.currentProfile()
            if (profile.width == activeEncoderWidth &&
                profile.height == activeEncoderHeight &&
                profile.targetFps == activeEncoderFps
            ) {
                return
            }
            encoderHandler?.post {
                reconfigureVideoEncoderAndDisplay(
                    profile.width,
                    profile.height,
                    profile.bitrateBps,
                    profile.targetFps
                )
            }
        }

        override fun onCapturedContentVisibilityChanged(isVisible: Boolean) {
            capturedContentVisible = isVisible
        }
    }

    private val adaptiveTicker = object : Runnable {
        override fun run() {
            if (!running.get()) return
            val snap = engine?.getTelemetry()
            if (snap != null) {
                val nowMs = System.nanoTime() / 1_000_000L
                val elapsedMs = (nowMs - lastTelemetryMs).coerceAtLeast(1L)
                lastTelemetryMs = nowMs

                val framesTx = txFramesCount.get()
                val framesDelta = (framesTx - lastFramesTx).coerceAtLeast(0L)
                val pliDelta = (snap.pliCount - lastPliCount).coerceAtLeast(0L)
                val fecDelta = (snap.fecRepairs - lastFecRepairs).coerceAtLeast(0L)
                val dropDelta = (snap.droppedFrames - lastDroppedFrames).coerceAtLeast(0L)
                lastFramesTx = framesTx
                lastPacketsTx = snap.packetsTx
                lastPliCount = snap.pliCount
                lastFecRepairs = snap.fecRepairs
                lastDroppedFrames = snap.droppedFrames

                val denom = framesDelta.coerceAtLeast(8L)
                val lossRatio = if (framesDelta >= 6L) {
                    (dropDelta.toDouble() / denom).coerceIn(0.0, 1.0)
                } else if (dropDelta >= 3L || pliDelta >= 2L) {
                    0.05
                } else 0.0
                val fecRate = if (framesDelta >= 6L) {
                    (fecDelta.toDouble() / denom).coerceIn(0.0, 1.0)
                } else 0.0

                val thermal = thermalStatus.get()
                val nextProfile = adaptive.update(
                    snap.rttMs,
                    lossRatio,
                    fecRate,
                    pliDelta.toInt(),
                    thermal
                )
                currentFecGroupSize = nextProfile.fecGroupSize
                if (nextProfile.resolutionChanged || nextProfile.fpsChanged) {
                    reconfigureVideoEncoderAndDisplay(
                        nextProfile.width,
                        nextProfile.height,
                        nextProfile.bitrateBps,
                        nextProfile.targetFps
                    )
                } else {
                    applyBitrateUpdate(nextProfile.bitrateBps)
                }

                val measuredFps = ((framesDelta * 1000.0) / elapsedMs).toInt()
                broadcastTelemetry(
                    rttMs = snap.rttMs,
                    fps = measuredFps,
                    width = nextProfile.width,
                    height = nextProfile.height,
                    bitrateKbps = nextProfile.bitrateBps / 1000,
                    fecRepairs = snap.fecRepairs,
                    thermal = thermal
                )
            } else if (browserModeActive) {
                broadcastBrowserOnlyTelemetry()
            }
            encoderHandler?.postDelayed(this, 500L)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopCaptureAndSelf()
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_SET_MUTED) {
            if (!running.get()) {
                stopSelf()
                return START_NOT_STICKY
            }
            audioMuted = intent.getBooleanExtra(EXTRA_MUTED, false)
            currentMuted = audioMuted
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_SET_VOLUME) {
            if (!running.get()) {
                stopSelf()
                return START_NOT_STICKY
            }
            audioVolume = intent.getFloatExtra(EXTRA_VOLUME, 0.7f).coerceIn(0f, 1f)
            currentVolume = audioVolume
            if (engine != null && !browserModeActive) {
                val pct = (audioVolume * 100f).roundToInt().coerceIn(0, 100)
                encoderHandler?.post {
                    engine?.sendControlVolume(pct)
                }
            }
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_SET_PRESET) {
            if (!running.get()) {
                stopSelf()
                return START_NOT_STICKY
            }
            val preset = intent.getStringExtra(EXTRA_PRESET) ?: PRESET_BALANCED
            applyQualityPreset(preset)
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_SET_RECORDING) {
            if (!running.get()) {
                stopSelf()
                return START_NOT_STICKY
            }
            val enableRec = intent.getBooleanExtra(EXTRA_RECORDING, false)
            setRecordingEnabled(enableRec)
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_INPUT_EVENT) {
            if (!running.get()) {
                stopSelf()
                return START_NOT_STICKY
            }
            val action = intent.getIntExtra(EXTRA_INPUT_ACTION, -1)
            val normX = intent.getIntExtra(EXTRA_INPUT_NORM_X, -1)
            val normY = intent.getIntExtra(EXTRA_INPUT_NORM_Y, -1)
            if (action in 0..2 && normX in 0..65535 && normY in 0..65535) {
                encoderHandler?.post {
                    engine?.sendInputEvent(action, normX, normY)
                }
            }
            return START_NOT_STICKY
        }

        // STEP 1 (Mandatory Android 14/15 order): enter foreground service BEFORE validation/MediaProjection
        enterForegroundImmediately()

        if (intent?.action != ACTION_START) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }

        val resultCode = intent.getIntExtra(EXTRA_RESULT_CODE, -1)
        @Suppress("DEPRECATION")
        val dataIntent: Intent? = intent.getParcelableExtra(EXTRA_DATA_INTENT)
        val endpoint = intent.getStringExtra(EXTRA_ENDPOINT)
        val localPort = intent.getIntExtra(EXTRA_LOCAL_PORT, 0)
        val handoffId = intent.getStringExtra(EXTRA_HANDOFF_ID)
        val handoff = SessionKeyHandoff.take(handoffId)
        val browserMode = intent.getBooleanExtra(EXTRA_BROWSER_MODE, false)

        try {
            val hasEndpoint = !endpoint.isNullOrBlank()
            val isDebug = (applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0
            val parsedTarget = if (hasEndpoint) DiscoveryManager.parseTargetEndpoint(endpoint, isDebug) else null
            val keys = handoff?.keys
            val validNativeTarget = hasEndpoint
                && parsedTarget != null
                && handoff != null
                && handoff.endpoint == parsedTarget.asEndpoint()
                && keys != null
                && NativeEngine.isNativeLoaded
                && isValidKeyMaterial(keys.txKey, keys.rxKey, keys.txPrefix, keys.rxPrefix)

            if (resultCode != android.app.Activity.RESULT_OK
                || dataIntent == null
                || (hasEndpoint && !validNativeTarget)
                || (!validNativeTarget && !browserMode)
            ) {
                notifyStateChanged(false)
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }

            // Clean up any existing active session before re-starting on repeated ACTION_START
            cleanupSessionResources()

            targetEndpoint = parsedTarget?.asEndpoint() ?: ""
            browserModeActive = browserMode
            browserStopping = false
            val requestedHevc = intent.getBooleanExtra(EXTRA_USE_HEVC, false)
            val preset = intent.getStringExtra(EXTRA_PRESET) ?: PRESET_BALANCED
            audioMuted = intent.getBooleanExtra(EXTRA_MUTED, false)
            audioVolume = intent.getFloatExtra(EXTRA_VOLUME, 0.7f).coerceIn(0f, 1f)
            currentMuted = audioMuted
            currentVolume = audioVolume
            currentPreset = preset
            useHevc = (requestedHevc || preset == PRESET_HIGH_QUALITY)
                && preset != PRESET_CHEAP_TV_540P
                && supportsHardwareHevcEncoder()
            val startRec = intent.getBooleanExtra(EXTRA_RECORDING, false)
            recordingRequested = startRec
            currentRecording = startRec

            adaptive = AdaptiveController()
            val (dispW, dispH) = detectSourceDisplayDimensions()
            adaptive.setSourceDimensions(dispW, dispH)
            adaptive.setQualityPreset(presetToQualityPreset(preset))
            if (preset == PRESET_CHEAP_TV_540P || preset == PRESET_BALANCED_720P) {
                adaptive.setMaxTierIndex(presetToMaxTier(preset))
            }
            currentFecGroupSize = adaptive.currentProfile().fecGroupSize
            lastPliCount = 0L
            lastPacketsTx = 0L
            lastFecRepairs = 0L
            lastDroppedFrames = 0L
            lastFramesTx = 0L
            lastTelemetryMs = System.nanoTime() / 1_000_000L
            streamStartUs = System.nanoTime() / 1000L
            videoPtsOffsetUs = null
            lastEmittedVideoPtsUs = -1L
            capturedContentVisible = true
            txFramesCount.set(0L)
            latestCodecConfig = null
            justEmittedConfig = false

            // STEP 2: Acquire MediaProjection and register callback BEFORE VirtualDisplay
            val mpm = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
            val projection = mpm.getMediaProjection(resultCode, dataIntent)
            if (projection == null) {
                notifyStateChanged(false)
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            mediaProjection = projection
            val thread = HandlerThread("sm-encoder").apply { start() }
            val handler = Handler(thread.looper)
            encoderThread = thread
            encoderHandler = handler
            projection.registerCallback(projectionCallback, handler)

            // STEP 3: Acquire low-latency Wi-Fi lock + partial wakelock + thermal listener
            acquireLocksAndThermalListener()

            var localBindSpec: String? = null
            if (validNativeTarget) {
                val activeKeys = checkNotNull(keys)
                // STEP 4: Fail-closed encrypted UDP transport + NetworkCallback rebind
                val eng = NativeEngine(
                    activeKeys.txKey,
                    activeKeys.rxKey,
                    activeKeys.txPrefix,
                    activeKeys.rxPrefix
                )
                if (!eng.isReady()) {
                    eng.stop()
                    stopCaptureAndSelf()
                    return START_NOT_STICKY
                }
                val bindSpec = if (localPort in 1024..65535) "0.0.0.0:$localPort" else "0.0.0.0:0"
                val started = eng.start(bindSpec, targetEndpoint, object : NativeEngine.FrameListener {
                    override fun onNativeFrame(data: ByteArray, flags: Int, timestampUs: Long) {}
                    override fun onPliRequested() {
                        requestSyncFrame()
                    }
                    override fun onTransportError(reason: String) {
                        stopCaptureAndSelf()
                    }
                })
                if (!started) {
                    eng.stop()
                    stopCaptureAndSelf()
                    return START_NOT_STICKY
                }
                engine = eng
                localBindSpec = bindSpec
            }

            if (validNativeTarget || browserMode) {
                discovery = DiscoveryManager(this).apply {
                    watchNetworkChanges {
                        if (localBindSpec != null && targetEndpoint.isNotEmpty()) {
                            engine?.rebindNetwork(localBindSpec, targetEndpoint)
                        }
                        val bPort = browserBoundPort
                        if (browserModeActive && browserServer != null && bPort > 0) {
                            val lanIp = DiscoveryManager.getLocalIpv4Address(this@ScreenCaptureService)
                            currentBrowserUrl = "http://$lanIp:$bPort"
                            notifyStateChanged(true)
                        }
                    }
                }
            }

            // STEP 5: Start H.264/HEVC encoder + VirtualDisplay + AudioPlaybackCapture (when native target active)
            val profile = adaptive.currentProfile()
            activeInstance = this
            running.set(true)
            if (validNativeTarget) {
                startVideoEncoderAndVirtualDisplay(
                    projection, handler, profile.width, profile.height, profile.bitrateBps, profile.targetFps
                )
                if (!browserModeActive) {
                    engine?.sendControlVolume((audioVolume * 100f).roundToInt().coerceIn(0, 100))
                }
            }
            if (validNativeTarget || browserMode) {
                startInternalAudioCapture(projection)
            }

            // Optional STEP 6: Start Browser TV Mode HTTP + WebSocket JPEG bridge off Main Thread
            if (browserMode) {
                startBrowserBridge(projection, dispW, dispH, validNativeTarget)
            }

            if (validNativeTarget || browserMode) {
                handler.postDelayed(adaptiveTicker, 500L)
            }

            notifyStateChanged(true)

            return START_NOT_STICKY
        } catch (_: Exception) {
            notifyStateChanged(false)
            stopCaptureAndSelf()
            return START_NOT_STICKY
        } finally {
            handoff?.keys?.zeroizeAll()
        }
    }

    private fun enterForegroundImmediately() {
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIF_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
            )
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun isValidKeyMaterial(
        txKey: ByteArray?,
        rxKey: ByteArray?,
        txPrefix: ByteArray?,
        rxPrefix: ByteArray?
    ): Boolean {
        if (txKey == null || rxKey == null || txPrefix == null || rxPrefix == null) return false
        if (txKey.size != PairingAuth.SESSION_KEY_BYTES || rxKey.size != PairingAuth.SESSION_KEY_BYTES) return false
        if (txPrefix.size != PairingAuth.PREFIX_BYTES || rxPrefix.size != PairingAuth.PREFIX_BYTES) return false
        return !isAllZero(txKey) && !isAllZero(rxKey)
    }

    private fun isAllZero(buf: ByteArray): Boolean {
        var acc = 0
        for (b in buf) {
            acc = acc or (b.toInt() and 0xFF)
        }
        return acc == 0
    }

    private fun buildVideoEncoderFormat(
        mime: String,
        hevc: Boolean,
        width: Int,
        height: Int,
        bitrateBps: Int,
        fps: Int,
        includeProfileLevel: Boolean,
        includeLowLatency: Boolean,
        includeCbr: Boolean = true
    ): MediaFormat {
        return MediaFormat.createVideoFormat(mime, width, height).apply {
            setInteger(
                MediaFormat.KEY_COLOR_FORMAT,
                MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface
            )
            setInteger(MediaFormat.KEY_BIT_RATE, bitrateBps)
            if (includeCbr) {
                try {
                    setInteger(
                        MediaFormat.KEY_BITRATE_MODE,
                        MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_CBR
                    )
                } catch (_: Exception) {
                }
            }
            setInteger(MediaFormat.KEY_FRAME_RATE, fps)
            setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 2)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N_MR1) {
                try {
                    setInteger(MediaFormat.KEY_MAX_B_FRAMES, 0)
                } catch (_: Exception) {
                }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                try {
                    setInteger(MediaFormat.KEY_OPERATING_RATE, 120)
                } catch (_: Exception) {
                }
            }
            // Emit periodic refresh frames on static screens so receiver stays fed cleanly
            setLong(MediaFormat.KEY_REPEAT_PREVIOUS_FRAME_AFTER, REPEAT_PREVIOUS_FRAME_US)
            if (includeProfileLevel) {
                setInteger(
                    MediaFormat.KEY_PROFILE,
                    if (hevc) {
                        MediaCodecInfo.CodecProfileLevel.HEVCProfileMain
                    } else {
                        MediaCodecInfo.CodecProfileLevel.AVCProfileConstrainedBaseline
                    }
                )
                setInteger(
                    MediaFormat.KEY_LEVEL,
                    if (hevc) {
                        MediaCodecInfo.CodecProfileLevel.HEVCMainTierLevel4
                    } else {
                        MediaCodecInfo.CodecProfileLevel.AVCLevel4
                    }
                )
                setInteger(MediaFormat.KEY_PRIORITY, 0)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    setFloat(MediaFormat.KEY_MAX_FPS_TO_ENCODER, fps.toFloat())
                }
            }
            if (includeLowLatency && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
            }
        }
    }

    private fun createAndConfigureVideoEncoder(
        handler: Handler,
        width: Int,
        height: Int,
        bitrateBps: Int,
        fps: Int
    ): Pair<MediaCodec, Surface> {
        var activeHevc = useHevc
        var encoder = try {
            MediaCodec.createEncoderByType(
                if (activeHevc) MediaFormat.MIMETYPE_VIDEO_HEVC else MediaFormat.MIMETYPE_VIDEO_AVC
            )
        } catch (_: Exception) {
            activeHevc = false
            useHevc = false
            MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
        }
        try {
            val configured = configureEncoderWithFallback(encoder, activeHevc, width, height, bitrateBps, fps)
            if (!configured && activeHevc) {
                try {
                    encoder.release()
                } catch (_: Exception) {
                }
                activeHevc = false
                useHevc = false
                encoder = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
                configureEncoderWithFallback(encoder, false, width, height, bitrateBps, fps)
            }

            val surface = encoder.createInputSurface()
            encoder.setCallback(object : MediaCodec.Callback() {
                override fun onInputBufferAvailable(mc: MediaCodec, index: Int) {}

                override fun onOutputBufferAvailable(
                    mc: MediaCodec,
                    index: Int,
                    info: MediaCodec.BufferInfo
                ) {
                    if (!running.get() || mc !== videoEncoder) {
                        try {
                            mc.releaseOutputBuffer(index, false)
                        } catch (_: IllegalStateException) {
                        }
                        return
                    }
                    try {
                        val buf = mc.getOutputBuffer(index)
                        if (buf != null && info.size > 0) {
                            buf.position(info.offset)
                            buf.limit(info.offset + info.size)
                            val bytes = ByteArray(info.size)
                            buf.get(bytes)

                            var wireFlags = if (activeHevc) WirePacket.FLAG_CODEC_HEVC else 0
                            val isConfig = (info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0
                            val isKeyframe = (info.flags and MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0
                            val alignedPtsUs = if (isConfig) {
                                streamPtsUs().coerceAtLeast(
                                    if (lastEmittedVideoPtsUs >= 0L) lastEmittedVideoPtsUs else 0L
                                )
                            } else {
                                if (info.presentationTimeUs > 0L) {
                                    val nowUs = System.nanoTime() / 1000L
                                    val encMs = ((nowUs - info.presentationTimeUs) / 1000.0).coerceIn(0.0, 500.0)
                                    encodeAvgMs = if (encodeAvgMs == 0.0) encMs else (encodeAvgMs * 0.85 + encMs * 0.15)
                                }
                                if (videoPtsOffsetUs == null && info.presentationTimeUs > 0L) {
                                    val targetStart = if (lastEmittedVideoPtsUs >= 0L) {
                                        maxOf(streamPtsUs(), lastEmittedVideoPtsUs + 1L)
                                    } else {
                                        streamPtsUs()
                                    }
                                    videoPtsOffsetUs = targetStart - info.presentationTimeUs
                                }
                                val candidate = (info.presentationTimeUs + (videoPtsOffsetUs ?: 0L)).coerceAtLeast(0L)
                                val mono = if (lastEmittedVideoPtsUs >= 0L && candidate <= lastEmittedVideoPtsUs) {
                                    lastEmittedVideoPtsUs + 1L
                                } else {
                                    candidate
                                }
                                lastEmittedVideoPtsUs = mono
                                mono
                            }
                            if (isConfig) {
                                wireFlags = wireFlags or WirePacket.FLAG_CONFIG_SPS_PPS
                                latestCodecConfig = bytes.copyOf()
                                justEmittedConfig = true
                            } else {
                                if (isKeyframe) {
                                    wireFlags = wireFlags or WirePacket.FLAG_KEYFRAME
                                    val cachedCsd = latestCodecConfig
                                    if (!justEmittedConfig && cachedCsd != null) {
                                        val csdFlags = WirePacket.FLAG_CONFIG_SPS_PPS or
                                            (if (activeHevc) WirePacket.FLAG_CODEC_HEVC else 0)
                                        if (engine?.sendVideoFrame(
                                                cachedCsd,
                                                csdFlags,
                                                alignedPtsUs,
                                                currentFecGroupSize
                                            ) == true
                                        ) {
                                            txFramesCount.incrementAndGet()
                                        }
                                    }
                                }
                                justEmittedConfig = false
                            }
                            if (engine?.sendVideoFrame(
                                    bytes,
                                    wireFlags,
                                    alignedPtsUs,
                                    currentFecGroupSize
                                ) == true
                            ) {
                                txFramesCount.incrementAndGet()
                            }
                            if (recordingRequested && !isConfig) {
                                writeVideoSampleToMuxer(bytes, info.flags, alignedPtsUs)
                            }
                        }
                        mc.releaseOutputBuffer(index, false)
                    } catch (_: IllegalStateException) {
                    }
                }

                override fun onError(mc: MediaCodec, e: MediaCodec.CodecException) {}
                override fun onOutputFormatChanged(mc: MediaCodec, format: MediaFormat) {
                    if (mc !== videoEncoder) return
                    synchronized(recordingLock) {
                        recordingVideoFormat = format
                        if (recordingRequested && mediaMuxer == null) {
                            startMediaMuxerLocked(format)
                        }
                    }
                }
            }, handler)

            encoder.start()
            return Pair(encoder, surface)
        } catch (t: Throwable) {
            try {
                encoder.release()
            } catch (_: Exception) {
            }
            throw t
        }
    }

    private fun configureEncoderWithFallback(
        encoder: MediaCodec,
        hevc: Boolean,
        width: Int,
        height: Int,
        bitrateBps: Int,
        fps: Int
    ): Boolean {
        val mime = if (hevc) MediaFormat.MIMETYPE_VIDEO_HEVC else MediaFormat.MIMETYPE_VIDEO_AVC
        val primary = buildVideoEncoderFormat(
            mime, hevc, width, height, bitrateBps, fps,
            includeProfileLevel = true,
            includeLowLatency = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
        )
        try {
            encoder.configure(primary, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
            return true
        } catch (_: Exception) {
        }
        val noLowLatency = buildVideoEncoderFormat(
            mime, hevc, width, height, bitrateBps, fps,
            includeProfileLevel = true,
            includeLowLatency = false
        )
        try {
            encoder.configure(noLowLatency, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
            return true
        } catch (_: Exception) {
        }
        val compat = buildVideoEncoderFormat(
            mime, hevc, width, height, bitrateBps, fps,
            includeProfileLevel = false,
            includeLowLatency = false,
            includeCbr = false
        )
        return try {
            encoder.configure(compat, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
            true
        } catch (e: Exception) {
            if (hevc) false else throw e
        }
    }

    private fun startVideoEncoderAndVirtualDisplay(
        projection: MediaProjection,
        handler: Handler,
        width: Int,
        height: Int,
        bitrateBps: Int,
        fps: Int
    ) {
        synchronized(encoderLock) {
            val (encoder, surface) = createAndConfigureVideoEncoder(handler, width, height, bitrateBps, fps)
            videoEncoder = encoder
            inputSurface = surface
            activeEncoderWidth = width
            activeEncoderHeight = height
            activeEncoderFps = fps

            virtualDisplay = projection.createVirtualDisplay(
                "ScreenMirrorVD",
                width,
                height,
                resources.displayMetrics.densityDpi,
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                surface,
                null,
                handler
            )
        }
    }

    private fun reconfigureVideoEncoderAndDisplay(
        width: Int,
        height: Int,
        bitrateBps: Int,
        fps: Int
    ) {
        val recordingActive = synchronized(recordingLock) { recordingRequested || mediaMuxer != null }
        if (recordingActive) {
            applyBitrateUpdate(bitrateBps)
            return
        }
        val handler = encoderHandler ?: return
        synchronized(encoderLock) {
            if (!running.get()) return
            val vd = virtualDisplay ?: return
            var newEncoder: MediaCodec? = null
            var newSurface: Surface? = null
            try {
                latestCodecConfig = null
                justEmittedConfig = false
                val pair = createAndConfigureVideoEncoder(handler, width, height, bitrateBps, fps)
                newEncoder = pair.first
                newSurface = pair.second

                val oldEncoder = videoEncoder
                val oldSurface = inputSurface
                videoEncoder = newEncoder
                inputSurface = newSurface
                activeEncoderWidth = width
                activeEncoderHeight = height
                activeEncoderFps = fps

                vd.setSurface(newSurface)
                vd.resize(width, height, resources.displayMetrics.densityDpi)

                try {
                    oldEncoder?.stop()
                } catch (_: Exception) {
                }
                try {
                    oldEncoder?.release()
                } catch (_: Exception) {
                }
                try {
                    oldSurface?.release()
                } catch (_: Exception) {
                }
            } catch (_: Exception) {
                if (newEncoder != null && newEncoder !== videoEncoder) {
                    try {
                        newEncoder.stop()
                    } catch (_: Exception) {
                    }
                    try {
                        newEncoder.release()
                    } catch (_: Exception) {
                    }
                }
                if (newSurface != null && newSurface !== inputSurface) {
                    try {
                        newSurface.release()
                    } catch (_: Exception) {
                    }
                }
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun startInternalAudioCapture(projection: MediaProjection) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return
        var record: AudioRecord? = null
        try {
            val config = AudioPlaybackCaptureConfiguration.Builder(projection)
                .addMatchingUsage(AudioAttributes.USAGE_MEDIA)
                .addMatchingUsage(AudioAttributes.USAGE_GAME)
                .build()

            val format = AudioFormat.Builder()
                .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                .setSampleRate(48_000)
                .setChannelMask(AudioFormat.CHANNEL_IN_STEREO)
                .build()

            val bufSize = AudioRecord.getMinBufferSize(
                48_000,
                AudioFormat.CHANNEL_IN_STEREO,
                AudioFormat.ENCODING_PCM_16BIT
            ).coerceAtLeast(3840)

            record = AudioRecord.Builder()
                .setAudioFormat(format)
                .setBufferSizeInBytes(bufSize)
                .setAudioPlaybackCaptureConfig(config)
                .build()
            if (record.state != AudioRecord.STATE_INITIALIZED) {
                record.release()
                return
            }
            record.startRecording()
            audioRecord = record
            audioCaptureActive = true

            audioThread = Thread({
                var opusMc = createOpusAudioEncoder()
                var aacMc: MediaCodec? = null
                var aacFailed = false
                val outInfo = MediaCodec.BufferInfo()
                val aacOutInfo = MediaCodec.BufferInfo()
                // 20 ms @ 48 kHz stereo PCM16 = 3840 bytes
                val pcmBatch = ByteArray(AUDIO_BATCH_BYTES)
                try {
                    while (running.get()) {
                        val read = record.read(pcmBatch, 0, pcmBatch.size)
                        if (read <= 0) continue
                        val vol = audioVolume
                        val isSilent = audioMuted || vol <= 0.001f
                        val shouldScalePcm = browserModeActive || recordingRequested || engine == null
                        if (isSilent) {
                            if (recordingRequested) {
                                Arrays.fill(pcmBatch, 0, read, 0.toByte())
                            }
                        } else if (vol < 0.99f && shouldScalePcm) {
                            val gain = vol
                            var i = 0
                            while (i + 1 < read) {
                                val lo = pcmBatch[i].toInt() and 0xFF
                                val hi = pcmBatch[i + 1].toInt()
                                val sample = (hi shl 8) or lo
                                val scaled = (sample * gain).toInt().coerceIn(-32768, 32767)
                                pcmBatch[i] = (scaled and 0xFF).toByte()
                                pcmBatch[i + 1] = ((scaled shr 8) and 0xFF).toByte()
                                i += 2
                            }
                        }
                        val ptsUs = streamPtsUs()

                        if (recordingRequested) {
                            if (!aacFailed) {
                                if (aacMc == null) {
                                    aacMc = createAacAudioEncoder()
                                    if (aacMc == null) {
                                        aacFailed = true
                                        audioCaptureActive = false
                                        synchronized(recordingLock) {
                                            if (mediaMuxer != null && !muxerStarted && recordingVideoFormat != null) {
                                                tryStartMuxerLocked()
                                            }
                                        }
                                    }
                                }
                                val activeAac = aacMc
                                if (activeAac != null && !encodeAndMuxAac(activeAac, pcmBatch, read, ptsUs, aacOutInfo)) {
                                    try {
                                        activeAac.stop()
                                    } catch (_: Exception) {
                                    }
                                    try {
                                        activeAac.release()
                                    } catch (_: Exception) {
                                    }
                                    aacMc = null
                                    aacFailed = true
                                    audioCaptureActive = false
                                    synchronized(recordingLock) {
                                        if (mediaMuxer != null && !muxerStarted && recordingVideoFormat != null) {
                                            tryStartMuxerLocked()
                                        }
                                    }
                                }
                            }
                        } else {
                            aacFailed = false
                            if (aacMc != null) {
                                try {
                                    aacMc.stop()
                                } catch (_: Exception) {
                                }
                                try {
                                    aacMc.release()
                                } catch (_: Exception) {
                                }
                                aacMc = null
                            }
                        }

                        if (isSilent) continue

                        if (browserModeActive) {
                            val bSrv = browserServer
                            if (bSrv != null && bSrv.activeAuthenticatedViewerCount() > 0) {
                                bSrv.broadcastAudioPcm(pcmBatch, read)
                            }
                        }

                        if (engine == null) continue

                        if (opusMc != null) {
                            val ok = encodeAndSendOpus(opusMc, pcmBatch, read, ptsUs, outInfo)
                            if (ok) continue
                            // Disable Opus encoder cleanly and fall back to batched PCM16
                            try {
                                opusMc.stop()
                            } catch (_: Exception) {
                            }
                            try {
                                opusMc.release()
                            } catch (_: Exception) {
                            }
                            opusMc = null
                        }

                        sendBatchedPcmFallback(pcmBatch, read, ptsUs)
                    }
                } finally {
                    audioCaptureActive = false
                    synchronized(recordingLock) {
                        if (mediaMuxer != null && !muxerStarted && recordingVideoFormat != null) {
                            tryStartMuxerLocked()
                        }
                    }
                    try {
                        opusMc?.stop()
                    } catch (_: Exception) {
                    }
                    try {
                        opusMc?.release()
                    } catch (_: Exception) {
                    }
                    try {
                        aacMc?.stop()
                    } catch (_: Exception) {
                    }
                    try {
                        aacMc?.release()
                    } catch (_: Exception) {
                    }
                }
            }, "sm-audio-cap").apply { start() }
        } catch (_: Exception) {
            audioCaptureActive = false
            try {
                record?.release()
            } catch (_: Exception) {
            }
            audioRecord = null
        }
    }

    private fun createAacAudioEncoder(): MediaCodec? {
        var mc: MediaCodec? = null
        return try {
            val fmt = MediaFormat.createAudioFormat(
                MediaFormat.MIMETYPE_AUDIO_AAC,
                48_000,
                2
            ).apply {
                setInteger(MediaFormat.KEY_AAC_PROFILE, MediaCodecInfo.CodecProfileLevel.AACObjectLC)
                setInteger(MediaFormat.KEY_BIT_RATE, 128_000)
                setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, AUDIO_BATCH_BYTES)
            }
            mc = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_AUDIO_AAC)
            mc.configure(fmt, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
            mc.start()
            mc
        } catch (_: Exception) {
            try {
                mc?.release()
            } catch (_: Exception) {
            }
            null
        }
    }

    private fun encodeAndMuxAac(
        mc: MediaCodec,
        pcm: ByteArray,
        length: Int,
        ptsUs: Long,
        outInfo: MediaCodec.BufferInfo
    ): Boolean {
        return try {
            var offset = 0
            var chunkPts = ptsUs
            while (offset < length && running.get()) {
                val inIdx = mc.dequeueInputBuffer(5_000L)
                if (inIdx < 0) break
                val buf = mc.getInputBuffer(inIdx) ?: break
                buf.clear()
                val toWrite = (length - offset).coerceAtMost(buf.remaining())
                if (toWrite <= 0) {
                    mc.queueInputBuffer(inIdx, 0, 0, chunkPts, 0)
                    break
                }
                buf.put(pcm, offset, toWrite)
                mc.queueInputBuffer(inIdx, 0, toWrite, chunkPts, 0)
                offset += toWrite
                chunkPts += (toWrite * 1_000_000L) / PCM_BYTES_PER_SEC
            }

            while (true) {
                val outIdx = mc.dequeueOutputBuffer(outInfo, 0)
                if (outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                    synchronized(recordingLock) {
                        recordingAudioFormat = mc.outputFormat
                        if (recordingRequested) {
                            if (mediaMuxer != null && !muxerStarted) {
                                tryStartMuxerLocked()
                            } else if (mediaMuxer == null && recordingVideoFormat != null) {
                                startMediaMuxerLocked(recordingVideoFormat!!)
                            }
                        }
                    }
                    continue
                }
                if (outIdx < 0) break
                val outBuf = mc.getOutputBuffer(outIdx)
                val isConfig = (outInfo.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0
                if (!isConfig && outBuf != null && outInfo.size > 0) {
                    outBuf.position(outInfo.offset)
                    outBuf.limit(outInfo.offset + outInfo.size)
                    val aacBytes = ByteArray(outInfo.size)
                    outBuf.get(aacBytes)
                    writeAudioSampleToMuxer(aacBytes, outInfo.presentationTimeUs)
                }
                mc.releaseOutputBuffer(outIdx, false)
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun createOpusAudioEncoder(): MediaCodec? {
        var mc: MediaCodec? = null
        return try {
            val fmt = MediaFormat.createAudioFormat(
                MediaFormat.MIMETYPE_AUDIO_OPUS,
                48_000,
                2
            ).apply {
                setInteger(MediaFormat.KEY_BIT_RATE, opusBitrateForPreset(currentPreset))
                setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, AUDIO_BATCH_BYTES)
            }
            mc = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_AUDIO_OPUS)
            mc.configure(fmt, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
            mc.start()
            mc
        } catch (_: Exception) {
            try {
                mc?.release()
            } catch (_: Exception) {
            }
            null
        }
    }

    private fun encodeAndSendOpus(
        mc: MediaCodec,
        pcm: ByteArray,
        length: Int,
        ptsUs: Long,
        outInfo: MediaCodec.BufferInfo
    ): Boolean {
        return try {
            var offset = 0
            var chunkPts = ptsUs
            while (offset < length && running.get()) {
                val inIdx = mc.dequeueInputBuffer(5_000L)
                if (inIdx < 0) break
                val buf = mc.getInputBuffer(inIdx) ?: break
                buf.clear()
                val toWrite = (length - offset).coerceAtMost(buf.remaining())
                if (toWrite <= 0) {
                    mc.queueInputBuffer(inIdx, 0, 0, chunkPts, 0)
                    break
                }
                buf.put(pcm, offset, toWrite)
                mc.queueInputBuffer(inIdx, 0, toWrite, chunkPts, 0)
                offset += toWrite
                chunkPts += (toWrite * 1_000_000L) / PCM_BYTES_PER_SEC
            }

            var outIdx = mc.dequeueOutputBuffer(outInfo, 0)
            while (outIdx >= 0) {
                val outBuf = mc.getOutputBuffer(outIdx)
                val isConfig = (outInfo.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0
                if (!isConfig && outBuf != null && outInfo.size in 1..WirePacket.MAX_PAYLOAD_BYTES) {
                    outBuf.position(outInfo.offset)
                    outBuf.limit(outInfo.offset + outInfo.size)
                    val opusBytes = ByteArray(outInfo.size)
                    outBuf.get(opusBytes)
                    engine?.sendAudioFrame(opusBytes, WirePacket.FLAG_AUDIO_OPUS, outInfo.presentationTimeUs)
                }
                mc.releaseOutputBuffer(outIdx, false)
                outIdx = mc.dequeueOutputBuffer(outInfo, 0)
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun sendBatchedPcmFallback(pcm: ByteArray, length: Int, basePtsUs: Long) {
        var offset = 0
        var ptsUs = basePtsUs
        while (offset < length && running.get()) {
            val chunkLen = (length - offset).coerceAtMost(PCM_MTU_CHUNK_BYTES)
            val slice = pcm.copyOfRange(offset, offset + chunkLen)
            engine?.sendAudioFrame(slice, 0, ptsUs)
            offset += chunkLen
            ptsUs += (chunkLen * 1_000_000L) / PCM_BYTES_PER_SEC
        }
    }

    private fun streamPtsUs(): Long {
        return ((System.nanoTime() / 1000L) - streamStartUs).coerceAtLeast(0L)
    }

    private fun detectSourceDisplayDimensions(): Pair<Int, Int> {
        val wm = getSystemService(Context.WINDOW_SERVICE) as? WindowManager
        if (wm != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val bounds = wm.currentWindowMetrics.bounds
            if (bounds.width() > 0 && bounds.height() > 0) {
                return Pair(bounds.width(), bounds.height())
            }
        }
        val dm = resources.displayMetrics
        return Pair(dm.widthPixels.coerceAtLeast(1), dm.heightPixels.coerceAtLeast(1))
    }

    private fun presetToQualityPreset(preset: String): AdaptiveController.QualityPreset {
        return when (preset) {
            PRESET_HIGH_QUALITY, PRESET_AUTO_1080P -> AdaptiveController.QualityPreset.HIGH_QUALITY
            PRESET_SHARP_TEXT -> AdaptiveController.QualityPreset.SHARP_TEXT
            PRESET_BALANCED, PRESET_BALANCED_720P -> AdaptiveController.QualityPreset.BALANCED
            PRESET_LOW_LATENCY, PRESET_CHEAP_TV_540P -> AdaptiveController.QualityPreset.LOW_LATENCY
            else -> AdaptiveController.QualityPreset.BALANCED
        }
    }

    private fun opusBitrateForPreset(preset: String): Int {
        return when (preset) {
            PRESET_HIGH_QUALITY, PRESET_AUTO_1080P, PRESET_SHARP_TEXT -> OPUS_BITRATE_HIGH_QUALITY_BPS
            PRESET_LOW_LATENCY, PRESET_CHEAP_TV_540P -> OPUS_BITRATE_LOW_LATENCY_BPS
            else -> OPUS_BITRATE_BALANCED_BPS
        }
    }

    private fun presetToMaxTier(preset: String): Int {
        return when (preset) {
            PRESET_CHEAP_TV_540P -> 0
            PRESET_BALANCED_720P -> 1
            else -> 2
        }
    }

    private fun applyQualityPreset(preset: String) {
        if (!running.get()) return
        currentPreset = preset
        adaptive.setQualityPreset(presetToQualityPreset(preset))
        if (preset == PRESET_CHEAP_TV_540P || preset == PRESET_BALANCED_720P) {
            adaptive.setMaxTierIndex(presetToMaxTier(preset))
        }
        useHevc = when (preset) {
            PRESET_CHEAP_TV_540P -> false
            PRESET_HIGH_QUALITY -> supportsHardwareHevcEncoder()
            else -> useHevc
        }
        val profile = adaptive.currentProfile()
        encoderHandler?.post {
            reconfigureVideoEncoderAndDisplay(
                profile.width,
                profile.height,
                profile.bitrateBps,
                profile.targetFps
            )
        }
    }

    private fun broadcastTelemetry(
        rttMs: Double,
        fps: Int,
        width: Int,
        height: Int,
        bitrateKbps: Int,
        fecRepairs: Long,
        thermal: Int
    ) {
        val intent = Intent(ACTION_TELEMETRY).apply {
            setPackage(packageName)
            putExtra(EXTRA_RTT_MS, rttMs)
            putExtra(EXTRA_FPS, fps)
            putExtra(EXTRA_WIDTH, width)
            putExtra(EXTRA_HEIGHT, height)
            putExtra(EXTRA_BITRATE_KBPS, bitrateKbps)
            putExtra(EXTRA_FEC_REPAIRS, fecRepairs)
            putExtra(EXTRA_THERMAL_STATUS, thermal)
            putExtra(EXTRA_CODEC, if (useHevc) "HEVC" else "H.264")
            putExtra(EXTRA_MUTED, audioMuted)
            putExtra(EXTRA_ENCODE_MS, encodeAvgMs)
        }
        sendBroadcast(intent)
    }

    private fun broadcastBrowserOnlyTelemetry() {
        val intent = Intent(ACTION_TELEMETRY).apply {
            setPackage(packageName)
            putExtra(EXTRA_BROWSER_MODE, true)
            putExtra(EXTRA_BROWSER_VIEWERS, browserServer?.activeAuthenticatedViewerCount() ?: 0)
            putExtra(EXTRA_BROWSER_URL, currentBrowserUrl)
            putExtra(EXTRA_BROWSER_PIN, currentBrowserPin)
            putExtra(EXTRA_BROWSER_ERROR, currentBrowserError)
        }
        sendBroadcast(intent)
    }

    private fun requestSyncFrame() {
        val nowMs = System.nanoTime() / 1_000_000L
        val prev = lastSyncRequestMs.get()
        if (nowMs - prev < SYNC_REQUEST_COOLDOWN_MS || !lastSyncRequestMs.compareAndSet(prev, nowMs)) {
            return
        }
        synchronized(encoderLock) {
            val mc = videoEncoder ?: return
            try {
                val params = Bundle().apply {
                    putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0)
                }
                mc.setParameters(params)
            } catch (_: IllegalStateException) {
            }
        }
    }

    private fun applyBitrateUpdate(bitrateBps: Int) {
        synchronized(encoderLock) {
            val mc = videoEncoder ?: return
            try {
                val params = Bundle().apply {
                    putInt(MediaCodec.PARAMETER_KEY_VIDEO_BITRATE, bitrateBps)
                }
                mc.setParameters(params)
            } catch (_: IllegalStateException) {
            }
        }
    }

    private fun acquireLocksAndThermalListener() {
        val wifiMgr = applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        val lockMode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            WifiManager.WIFI_MODE_FULL_LOW_LATENCY
        } else {
            @Suppress("DEPRECATION")
            WifiManager.WIFI_MODE_FULL_HIGH_PERF
        }
        wifiLock = wifiMgr?.createWifiLock(lockMode, "ScreenMirror:LowLatencyWifi")?.apply {
            setReferenceCounted(false)
            acquire()
        }

        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
        wakeLock = pm?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "ScreenMirror:CaptureWake")?.apply {
            setReferenceCounted(false)
            acquire(4 * 60 * 60 * 1000L)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && pm != null) {
            val listener = PowerManager.OnThermalStatusChangedListener { status ->
                thermalStatus.set(status)
            }
            pm.addThermalStatusListener(listener)
            thermalListener = listener
        }
    }

    private fun buildNotification(): Notification {
        val mgr = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel_name),
                NotificationManager.IMPORTANCE_LOW
            )
            mgr.createNotificationChannel(ch)
        }
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setContentTitle(getString(R.string.notif_title))
            .setContentText(getString(R.string.notif_text))
            .setSmallIcon(android.R.drawable.presence_video_online)
            .setOngoing(true)
            .build()
    }

    private fun startBrowserBridge(
        projection: MediaProjection,
        dispW: Int,
        dispH: Int,
        hasNativeTarget: Boolean
    ) {
        val maxEdge = when (currentPreset) {
            PRESET_CHEAP_TV_540P -> 960
            PRESET_BALANCED_720P, PRESET_BALANCED, PRESET_LOW_LATENCY -> 1280
            else -> 1440
        }
        val scaled = AdaptiveController.computeTargetDimensions(dispW, dispH, maxEdge)
        val bw = scaled.width
        val bh = scaled.height

        val bThread = HandlerThread("sm-browser-cap").apply { start() }
        val bHandler = Handler(bThread.looper)
        browserThread = bThread
        browserHandler = bHandler
        currentBrowserError = null

        bHandler.post {
            if (browserStopping || !running.get()) return@post

            val srv = BrowserMirrorServer()
            if (!srv.start()) {
                currentBrowserUrl = null
                currentBrowserPin = null
                browserBoundPort = 0
                currentBrowserError = "Browser TV server bind failed"
                notifyStateChanged(running.get())
                broadcastBrowserOnlyTelemetry()
                if (!hasNativeTarget) {
                    stopCaptureAndSelf()
                }
                return@post
            }
            if (browserStopping || !running.get()) {
                srv.stop()
                return@post
            }

            browserServer = srv
            browserBoundPort = srv.boundPort
            val lanIp = DiscoveryManager.getLocalIpv4Address(this)
            currentBrowserUrl = "http://$lanIp:${srv.boundPort}"
            currentBrowserPin = srv.currentPin
            currentBrowserError = null
            srv.setOnPinRotatedListener { newPin ->
                if (!browserStopping && running.get()) {
                    currentBrowserPin = newPin
                    notifyStateChanged(true)
                    if (!hasNativeTarget) {
                        broadcastBrowserOnlyTelemetry()
                    }
                }
            }

            val reader = ImageReader.newInstance(bw, bh, PixelFormat.RGBA_8888, 2)
            reader.setOnImageAvailableListener({ ir ->
                val img = ir.acquireLatestImage() ?: return@setOnImageAvailableListener
                try {
                    if (browserStopping || !running.get() || srv.activeAuthenticatedViewerCount() <= 0) {
                        return@setOnImageAvailableListener
                    }
                    val nowNs = System.nanoTime()
                    adaptBrowserQuality(srv, nowNs)
                    if (nowNs - lastBrowserFrameNs < browserFrameIntervalNs) {
                        return@setOnImageAvailableListener
                    }
                    lastBrowserFrameNs = nowNs
                    encodeAndBroadcastBrowserJpeg(img, bw, bh, srv)
                } finally {
                    img.close()
                }
            }, bHandler)
            browserImageReader = reader

            browserVirtualDisplay = projection.createVirtualDisplay(
                "ScreenMirrorBrowserVD",
                bw,
                bh,
                resources.displayMetrics.densityDpi,
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                reader.surface,
                null,
                bHandler
            )
            notifyStateChanged(true)
            broadcastBrowserOnlyTelemetry()
        }
    }

    private fun encodeAndBroadcastBrowserJpeg(
        image: Image,
        width: Int,
        height: Int,
        server: BrowserMirrorServer
    ) {
        if (browserStopping || !running.get()) return
        val plane = image.planes[0]
        val pixelStride = plane.pixelStride.coerceAtLeast(4)
        val rowStride = plane.rowStride
        val rowBytes = width * 4
        val srcBuf = plane.buffer.duplicate()
        srcBuf.clear()

        val cap = srcBuf.capacity()
        val rowStep = (height / 32).coerceAtLeast(1)
        val colStep = (width / 32).coerceAtLeast(1)
        var pixelHash = -3750763034362895579L
        pixelHash = (pixelHash xor width.toLong()) * 0x100000001b3L
        pixelHash = (pixelHash xor height.toLong()) * 0x100000001b3L
        var r = 0
        while (r < height) {
            val rowOff = r * rowStride
            var c = 0
            while (c < width) {
                val off = rowOff + c * pixelStride
                if (off + 4 <= cap) {
                    pixelHash = (pixelHash xor srcBuf.getInt(off).toLong()) * 0x100000001b3L
                }
                c += colStep
            }
            r += rowStep
        }
        val nowNs = System.nanoTime()
        if (hasLastBrowserPixelHash &&
            pixelHash == lastBrowserPixelHash &&
            (nowNs - lastBrowserEmitNs) < BROWSER_STATIC_KEEPALIVE_NS
        ) {
            return
        }
        lastBrowserPixelHash = pixelHash
        hasLastBrowserPixelHash = true
        lastBrowserEmitNs = nowNs

        var bmp = browserBitmap
        if (bmp == null || bmp.isRecycled || bmp.width != width || bmp.height != height) {
            bmp?.recycle()
            bmp = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
            browserBitmap = bmp
        }

        if (pixelStride == 4 && rowStride == rowBytes && srcBuf.remaining() >= height * rowBytes) {
            srcBuf.limit(height * rowBytes)
            bmp.copyPixelsFromBuffer(srcBuf)
        } else {
            val needed = height * rowBytes
            var packBuf = browserPackBuffer
            if (packBuf == null || packBuf.capacity() != needed) {
                packBuf = ByteBuffer.allocateDirect(needed)
                browserPackBuffer = packBuf
            }
            packBuf.clear()
            var rowBuf = browserRowScratch
            if (rowBuf == null || rowBuf.size < rowBytes) {
                rowBuf = ByteArray(rowBytes)
                browserRowScratch = rowBuf
            }
            for (row in 0 until height) {
                val rowStart = row * rowStride
                if (rowStart >= cap) {
                    Arrays.fill(rowBuf, 0, rowBytes, 0.toByte())
                    packBuf.put(rowBuf, 0, rowBytes)
                    continue
                }
                val avail = (cap - rowStart).coerceAtMost(rowBytes)
                if (pixelStride == 4) {
                    srcBuf.limit(rowStart + avail)
                    srcBuf.position(rowStart)
                    srcBuf.get(rowBuf, 0, avail)
                    if (avail < rowBytes) {
                        Arrays.fill(rowBuf, avail, rowBytes, 0.toByte())
                    }
                } else {
                    var dst = 0
                    for (col in 0 until width) {
                        val pxOff = rowStart + col * pixelStride
                        if (pxOff + 4 <= cap) {
                            rowBuf[dst++] = srcBuf.get(pxOff)
                            rowBuf[dst++] = srcBuf.get(pxOff + 1)
                            rowBuf[dst++] = srcBuf.get(pxOff + 2)
                            rowBuf[dst++] = srcBuf.get(pxOff + 3)
                        } else {
                            rowBuf[dst++] = 0
                            rowBuf[dst++] = 0
                            rowBuf[dst++] = 0
                            rowBuf[dst++] = 0
                        }
                    }
                }
                packBuf.put(rowBuf, 0, rowBytes)
            }
            packBuf.flip()
            bmp.copyPixelsFromBuffer(packBuf)
        }

        if (browserStopping || !running.get()) return
        browserJpegOut.reset()
        if (bmp.compress(Bitmap.CompressFormat.JPEG, browserJpegQuality, browserJpegOut)) {
            server.broadcastJpegFrame(browserJpegOut.toByteArray())
        }
    }

    private fun adaptBrowserQuality(server: BrowserMirrorServer, nowNs: Long) {
        if (nowNs - lastBrowserAdaptNs < 1_000_000_000L) return
        lastBrowserAdaptNs = nowNs
        val drops = server.consumeDroppedVideoFrames()
        if (drops > 0L) {
            browserCleanTicks = 0
            browserFrameIntervalNs = (browserFrameIntervalNs + 10_000_000L)
                .coerceAtMost(BROWSER_MAX_INTERVAL_NS)
            browserJpegQuality = (browserJpegQuality - 5)
                .coerceAtLeast(BROWSER_MIN_JPEG_QUALITY)
        } else {
            browserCleanTicks++
            if (browserCleanTicks >= 3) {
                browserCleanTicks = 0
                browserFrameIntervalNs = (browserFrameIntervalNs - 5_000_000L)
                    .coerceAtLeast(BROWSER_MIN_INTERVAL_NS)
                browserJpegQuality = (browserJpegQuality + 5)
                    .coerceAtMost(BROWSER_MAX_JPEG_QUALITY)
            }
        }
    }

    private fun setRecordingEnabled(enable: Boolean) {
        if (enable) {
            if (videoEncoder == null) {
                currentRecording = false
                recordingRequested = false
                return
            }
            synchronized(recordingLock) {
                recordingRequested = true
                currentRecording = true
                val fmt = recordingVideoFormat ?: try {
                    videoEncoder?.outputFormat
                } catch (_: IllegalStateException) {
                    null
                }
                if (fmt != null && mediaMuxer == null) {
                    startMediaMuxerLocked(fmt)
                }
            }
            requestSyncFrame()
        } else {
            stopMediaMuxer()
        }
        notifyStateChanged(running.get())
    }

    private fun startMediaMuxerLocked(format: MediaFormat) {
        if (mediaMuxer != null) return
        val fileName = "VeloCast_${SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())}.mp4"
        try {
            val muxer: MediaMuxer
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val values = ContentValues().apply {
                    put(MediaStore.Video.Media.DISPLAY_NAME, fileName)
                    put(MediaStore.Video.Media.MIME_TYPE, "video/mp4")
                    put(MediaStore.Video.Media.RELATIVE_PATH, "${Environment.DIRECTORY_MOVIES}/VeloCast")
                    put(MediaStore.Video.Media.IS_PENDING, 1)
                }
                val uri = contentResolver.insert(MediaStore.Video.Media.EXTERNAL_CONTENT_URI, values)
                    ?: throw IllegalStateException("MediaStore insert failed")
                val pfd = contentResolver.openFileDescriptor(uri, "w")
                    ?: run {
                        contentResolver.delete(uri, null, null)
                        throw IllegalStateException("ParcelFileDescriptor open failed")
                    }
                recordingMediaUri = uri
                recordingPfd = pfd
                muxer = MediaMuxer(pfd.fileDescriptor, MediaMuxer.OutputFormat.MUXER_OUTPUT_MPEG_4)
            } else {
                val dir = getExternalFilesDir(Environment.DIRECTORY_MOVIES) ?: filesDir
                if (!dir.exists()) dir.mkdirs()
                val outFile = File(dir, fileName)
                recordingFilePath = outFile.absolutePath
                muxer = MediaMuxer(outFile.absolutePath, MediaMuxer.OutputFormat.MUXER_OUTPUT_MPEG_4)
            }
            mediaMuxer = muxer
            recordingVideoFormat = format
            muxerVideoTrack = muxer.addTrack(format)
            muxerAudioTrack = -1
            muxerStarted = false
            muxerWaitingKeyframe = true
            muxerBasePtsUs = -1L
            lastMuxAudioPtsUs = -1L
            tryStartMuxerLocked()
        } catch (_: Throwable) {
            cleanupFailedMuxerLocked()
        }
    }

    private fun tryStartMuxerLocked() {
        val muxer = mediaMuxer ?: return
        if (muxerStarted) return
        if (recordingVideoFormat == null) return
        val audioFmt = recordingAudioFormat
        if (audioFmt == null && audioCaptureActive) {
            return
        }
        if (audioFmt != null && muxerAudioTrack < 0) {
            muxerAudioTrack = muxer.addTrack(audioFmt)
        }
        muxer.start()
        muxerStarted = true
        muxerWaitingKeyframe = true
        muxerBasePtsUs = -1L
        lastMuxAudioPtsUs = -1L
    }

    private fun writeAudioSampleToMuxer(bytes: ByteArray, ptsUs: Long) {
        synchronized(recordingLock) {
            val muxer = mediaMuxer ?: return
            if (!muxerStarted || muxerAudioTrack < 0 || muxerWaitingKeyframe) return
            var relPtsUs = (ptsUs - muxerBasePtsUs).coerceAtLeast(0L)
            if (lastMuxAudioPtsUs >= 0L && relPtsUs <= lastMuxAudioPtsUs) {
                relPtsUs = lastMuxAudioPtsUs + 1L
            }
            lastMuxAudioPtsUs = relPtsUs
            muxerBufferInfo.set(0, bytes.size, relPtsUs, 0)
            try {
                muxer.writeSampleData(muxerAudioTrack, ByteBuffer.wrap(bytes), muxerBufferInfo)
            } catch (_: Throwable) {
            }
        }
    }

    private fun writeVideoSampleToMuxer(bytes: ByteArray, codecFlags: Int, ptsUs: Long) {
        val isKeyframe = (codecFlags and MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0
        synchronized(recordingLock) {
            val muxer = mediaMuxer ?: return
            if (!muxerStarted || muxerVideoTrack < 0) return
            if (muxerWaitingKeyframe) {
                if (!isKeyframe) return
                muxerWaitingKeyframe = false
                muxerBasePtsUs = ptsUs
            }
            val relPtsUs = (ptsUs - muxerBasePtsUs).coerceAtLeast(0L)
            muxerBufferInfo.set(0, bytes.size, relPtsUs, if (isKeyframe) MediaCodec.BUFFER_FLAG_KEY_FRAME else 0)
            try {
                muxer.writeSampleData(muxerVideoTrack, ByteBuffer.wrap(bytes), muxerBufferInfo)
            } catch (_: Throwable) {
            }
        }
    }

    private fun cleanupFailedMuxerLocked() {
        try {
            mediaMuxer?.release()
        } catch (_: Throwable) {
        }
        mediaMuxer = null
        muxerVideoTrack = -1
        muxerAudioTrack = -1
        muxerStarted = false
        muxerWaitingKeyframe = true
        muxerBasePtsUs = -1L
        lastMuxAudioPtsUs = -1L
        recordingAudioFormat = null
        try {
            recordingPfd?.close()
        } catch (_: Throwable) {
        }
        recordingPfd = null
        val uri = recordingMediaUri
        recordingMediaUri = null
        if (uri != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            try {
                contentResolver.delete(uri, null, null)
            } catch (_: Throwable) {
            }
        }
        recordingFilePath = null
        recordingRequested = false
        currentRecording = false
    }

    private fun stopMediaMuxer() {
        synchronized(recordingLock) {
            recordingRequested = false
            currentRecording = false
            val muxer = mediaMuxer
            val wroteFrames = muxerStarted && !muxerWaitingKeyframe
            mediaMuxer = null
            muxerVideoTrack = -1
            muxerAudioTrack = -1
            muxerStarted = false
            muxerWaitingKeyframe = true
            muxerBasePtsUs = -1L
            lastMuxAudioPtsUs = -1L
            recordingAudioFormat = null
            if (muxer != null) {
                try {
                    if (wroteFrames) {
                        muxer.stop()
                    }
                } catch (_: Throwable) {
                }
                try {
                    muxer.release()
                } catch (_: Throwable) {
                }
            }
            try {
                recordingPfd?.close()
            } catch (_: Throwable) {
            }
            recordingPfd = null
            val uri = recordingMediaUri
            recordingMediaUri = null
            if (uri != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                try {
                    if (wroteFrames) {
                        val done = ContentValues().apply {
                            put(MediaStore.Video.Media.IS_PENDING, 0)
                        }
                        contentResolver.update(uri, done, null, null)
                    } else {
                        contentResolver.delete(uri, null, null)
                    }
                } catch (_: Throwable) {
                }
            }
            val path = recordingFilePath
            recordingFilePath = null
            if (!wroteFrames && path != null) {
                try {
                    File(path).delete()
                } catch (_: Throwable) {
                }
            }
        }
    }

    private fun notifyStateChanged(
        active: Boolean,
        browserError: String? = currentBrowserError
    ) {
        isRunning = active
        val broadcast = Intent(ACTION_STATE_CHANGED).apply {
            setPackage(packageName)
            putExtra(EXTRA_IS_RUNNING, active)
            putExtra(EXTRA_BROWSER_URL, currentBrowserUrl)
            putExtra(EXTRA_BROWSER_PIN, currentBrowserPin)
            putExtra(EXTRA_BROWSER_ERROR, browserError)
        }
        sendBroadcast(broadcast)
    }

    private fun cleanupSessionResources() {
        val lastBrowserError = currentBrowserError
        stopMediaMuxer()
        synchronized(recordingLock) {
            recordingVideoFormat = null
            recordingAudioFormat = null
            muxerAudioTrack = -1
            lastMuxAudioPtsUs = -1L
        }
        val wasRunning = running.getAndSet(false) || isRunning
        if (activeInstance === this) {
            activeInstance = null
        }
        browserStopping = true
        browserModeActive = false
        encoderHandler?.removeCallbacksAndMessages(null)
        browserHandler?.removeCallbacksAndMessages(null)

        try {
            browserVirtualDisplay?.release()
        } catch (_: Exception) {
        }
        browserVirtualDisplay = null
        try {
            browserImageReader?.close()
        } catch (_: Exception) {
        }
        browserImageReader = null

        val bThread = browserThread
        browserThread = null
        browserHandler = null
        bThread?.quitSafely()
        if (bThread != null && bThread !== Thread.currentThread()) {
            try {
                bThread.join(500L)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }

        browserServer?.stop()
        browserServer = null
        browserBoundPort = 0
        browserBitmap?.let { if (!it.isRecycled) it.recycle() }
        browserBitmap = null
        browserPackBuffer = null
        browserRowScratch = null
        lastBrowserFrameNs = 0L
        lastBrowserAdaptNs = 0L
        lastBrowserPixelHash = 0L
        hasLastBrowserPixelHash = false
        lastBrowserEmitNs = 0L
        browserCleanTicks = 0
        browserFrameIntervalNs = BROWSER_DEFAULT_INTERVAL_NS
        browserJpegQuality = BROWSER_DEFAULT_JPEG_QUALITY
        currentBrowserUrl = null
        currentBrowserPin = null
        currentBrowserError = null

        val record = audioRecord
        val aThread = audioThread
        audioRecord = null
        audioThread = null
        try {
            record?.stop()
        } catch (_: Exception) {
        }
        try {
            aThread?.join(500)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
        try {
            record?.release()
        } catch (_: Exception) {
        }

        synchronized(encoderLock) {
            latestCodecConfig = null
            justEmittedConfig = false
            try {
                virtualDisplay?.release()
            } catch (_: Exception) {
            }
            virtualDisplay = null

            try {
                videoEncoder?.stop()
            } catch (_: Exception) {
            }
            try {
                videoEncoder?.release()
            } catch (_: Exception) {
            }
            videoEncoder = null
            try {
                inputSurface?.release()
            } catch (_: Exception) {
            }
            inputSurface = null
        }

        try {
            mediaProjection?.unregisterCallback(projectionCallback)
            mediaProjection?.stop()
        } catch (_: Exception) {
        }
        mediaProjection = null

        engine?.stop()
        engine = null
        discovery?.release()
        discovery = null

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
            val listener = thermalListener as? PowerManager.OnThermalStatusChangedListener
            if (pm != null && listener != null) {
                pm.removeThermalStatusListener(listener)
            }
        }
        thermalListener = null

        wifiLock?.let { if (it.isHeld) it.release() }
        wifiLock = null
        wakeLock?.let { if (it.isHeld) it.release() }
        wakeLock = null

        encoderThread?.quitSafely()
        encoderThread = null
        encoderHandler = null
        activeEncoderWidth = 0
        activeEncoderHeight = 0
        activeEncoderFps = 0
        encodeAvgMs = 0.0
        lastEmittedVideoPtsUs = -1L
        currentMuted = false
        currentVolume = 0.7f
        currentPreset = PRESET_BALANCED
        if (wasRunning) {
            notifyStateChanged(false, lastBrowserError)
        }
    }

    private fun stopCaptureAndSelf() {
        cleanupSessionResources()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        cleanupSessionResources()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.screenmirror.action.START_CAPTURE"
        const val ACTION_STOP = "com.screenmirror.action.STOP_CAPTURE"
        const val ACTION_SET_MUTED = "com.screenmirror.action.SET_MUTED"
        const val ACTION_SET_VOLUME = "com.screenmirror.action.SET_VOLUME"
        const val ACTION_SET_PRESET = "com.screenmirror.action.SET_PRESET"
        const val ACTION_SET_RECORDING = "com.screenmirror.action.SET_RECORDING"
        const val ACTION_INPUT_EVENT = "com.screenmirror.action.INPUT_EVENT"
        const val ACTION_STATE_CHANGED = "com.screenmirror.action.CAPTURE_STATE_CHANGED"
        const val ACTION_TELEMETRY = "com.screenmirror.action.CAPTURE_TELEMETRY"
        const val EXTRA_IS_RUNNING = "extra_is_running"
        const val EXTRA_INPUT_ACTION = "extra_input_action"
        const val EXTRA_INPUT_NORM_X = "extra_input_norm_x"
        const val EXTRA_INPUT_NORM_Y = "extra_input_norm_y"
        const val EXTRA_BROWSER_MODE = "extra_browser_mode"
        const val EXTRA_BROWSER_URL = "extra_browser_url"
        const val EXTRA_BROWSER_PIN = "extra_browser_pin"
        const val EXTRA_BROWSER_VIEWERS = "extra_browser_viewers"
        const val EXTRA_BROWSER_ERROR = "extra_browser_error"
        const val EXTRA_RTT_MS = "extra_rtt_ms"
        const val EXTRA_FPS = "extra_fps"
        const val EXTRA_WIDTH = "extra_width"
        const val EXTRA_HEIGHT = "extra_height"
        const val EXTRA_BITRATE_KBPS = "extra_bitrate_kbps"
        const val EXTRA_FEC_REPAIRS = "extra_fec_repairs"
        const val EXTRA_THERMAL_STATUS = "extra_thermal_status"
        const val EXTRA_CODEC = "extra_codec"
        const val EXTRA_MUTED = "extra_muted"
        const val EXTRA_ENCODE_MS = "extra_encode_ms"
        const val EXTRA_VOLUME = "extra_volume"
        const val EXTRA_USE_HEVC = "extra_use_hevc"
        const val EXTRA_PRESET = "extra_preset"
        const val EXTRA_RECORDING = "extra_recording"
        const val PRESET_HIGH_QUALITY = "HIGH_QUALITY"
        const val PRESET_SHARP_TEXT = "SHARP_TEXT"
        const val PRESET_BALANCED = "BALANCED"
        const val PRESET_LOW_LATENCY = "LOW_LATENCY"
        const val PRESET_AUTO_1080P = "AUTO_1080P"
        const val PRESET_BALANCED_720P = "BALANCED_720P"
        const val PRESET_CHEAP_TV_540P = "CHEAP_TV_540P"
        @Volatile
        var isRunning: Boolean = false
            private set
        @Volatile
        var currentMuted: Boolean = false
            private set
        @Volatile
        var currentVolume: Float = 0.7f
            private set
        @Volatile
        var currentPreset: String = PRESET_BALANCED
            private set
        @Volatile
        var currentRecording: Boolean = false
            private set
        @Volatile
        var currentBrowserUrl: String? = null
            private set
        @Volatile
        var currentBrowserPin: String? = null
            private set
        @Volatile
        var currentBrowserError: String? = null
            private set
        @Volatile
        private var activeInstance: ScreenCaptureService? = null

        fun dispatchInputEvent(action: Int, normX: Int, normY: Int) {
            val svc = activeInstance ?: return
            if (!svc.running.get()) return
            if (action !in 0..2 || normX !in 0..65535 || normY !in 0..65535) return
            svc.encoderHandler?.post {
                svc.engine?.sendInputEvent(action, normX, normY)
            }
        }
        private const val BROWSER_MIN_INTERVAL_NS = 33_333_333L // 30 fps max
        private const val BROWSER_DEFAULT_INTERVAL_NS = 40_000_000L // 25 fps
        private const val BROWSER_MAX_INTERVAL_NS = 80_000_000L // 12.5 fps min
        private const val BROWSER_MIN_JPEG_QUALITY = 68
        private const val BROWSER_DEFAULT_JPEG_QUALITY = 82
        private const val BROWSER_MAX_JPEG_QUALITY = 88
        private const val BROWSER_STATIC_KEEPALIVE_NS = 1_000_000_000L
        const val EXTRA_RESULT_CODE = "extra_result_code"
        const val EXTRA_DATA_INTENT = "extra_data_intent"
        const val EXTRA_ENDPOINT = "extra_endpoint"
        const val EXTRA_LOCAL_PORT = "extra_local_port"
        const val EXTRA_HANDOFF_ID = "extra_handoff_id"
        private const val CHANNEL_ID = "screenmirror_capture"
        private const val NOTIF_ID = 1001
        private const val SYNC_REQUEST_COOLDOWN_MS = 300L
        private const val REPEAT_PREVIOUS_FRAME_US = 200_000L
        private const val AUDIO_BATCH_BYTES = 3840 // 20 ms @ 48 kHz stereo PCM16
        private const val PCM_MTU_CHUNK_BYTES = 960 // 5 ms @ 48 kHz stereo PCM16 (< 1226-byte MTU)
        private const val PCM_BYTES_PER_SEC = 48_000L * 2L * 2L
        private const val OPUS_BITRATE_LOW_LATENCY_BPS = 128_000
        private const val OPUS_BITRATE_BALANCED_BPS = 160_000
        private const val OPUS_BITRATE_HIGH_QUALITY_BPS = 192_000

        fun supportsHardwareHevcEncoder(): Boolean {
            return try {
                val infos = MediaCodecList(MediaCodecList.REGULAR_CODECS).codecInfos
                infos.any { info ->
                    info.isEncoder &&
                        info.supportedTypes.any { it.equals(MediaFormat.MIMETYPE_VIDEO_HEVC, ignoreCase = true) } &&
                        isHardwareCodec(info)
                }
            } catch (_: Exception) {
                false
            }
        }

        private fun isHardwareCodec(info: MediaCodecInfo): Boolean {
            return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                !info.isSoftwareOnly
            } else {
                val n = info.name
                !n.startsWith("OMX.google.", ignoreCase = true) &&
                    !n.startsWith("c2.android.", ignoreCase = true)
            }
        }
    }
}
