package com.screenmirror.receiver

import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaCodecList
import android.media.MediaFormat
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.view.Surface
import com.screenmirror.protocol.WirePacket
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Hardware-accelerated H.264 async MediaCodec decoder feeding a {@link SurfaceView} directly.
 *
 * <p>Probes {@code KEY_LOW_LATENCY=1} on API 30+ and automatically falls back to standard
 * real-time priority if a cheap Amlogic/MediaTek/Realtek TV SoC throws during configure.
 * Also guards {@code flush()} behind a 350 ms cooldown to prevent decoder wedging.
 */
class LowLatencyDecoder(
    private val surface: Surface,
    private val width: Int = 1920,
    private val height: Int = 1080,
    initialUseHevc: Boolean = false
) {
    private data class QueuedNal(val data: ByteArray, val flags: Int, val ptsUs: Long)

    @Volatile
    var onVideoSizeChanged: ((displayWidth: Int, displayHeight: Int) -> Unit)? = null

    @Volatile
    var onFrameRendered: ((ptsUs: Long) -> Unit)? = null

    private val running = AtomicBoolean(false)
    private val lastFlushMs = AtomicLong(0L)
    private val lastRecreateMs = AtomicLong(0L)
    private val codecLock = Any()
    private val availableInputIndices = ArrayDeque<Int>(8)
    private val pendingFrames = ArrayDeque<QueuedNal>(MAX_PENDING_FRAMES)

    private var codecThread: HandlerThread? = null
    private var codecHandler: Handler? = null
    private var codec: MediaCodec? = null
    private var lastCodecConfig: ByteArray? = null
    @Volatile
    private var useHevc: Boolean = initialUseHevc
    @Volatile
    private var hevcInitFailed: Boolean = false
    private var pendingSwitchTarget: Boolean? = null

    @Volatile
    private var latestSubmittedPtsUs = -1L

    @Volatile
    var modeLabel: String = if (initialUseHevc) "HEVC Main" else "H.264 Baseline"
        private set

    @Volatile
    var decodedFrameCount: Long = 0L
        private set

    @Volatile
    var lastDecodeMs: Double = 0.0
        private set

    private var decodeAvgMs: Double = 0.0
    private val submitPtsRing = LongArray(SUBMIT_RING_SIZE)
    private val submitNsRing = LongArray(SUBMIT_RING_SIZE)
    private var submitRingIdx = 0

    fun start() {
        if (running.getAndSet(true)) return

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                surface.setFrameRate(60f, Surface.FRAME_RATE_COMPATIBILITY_FIXED_SOURCE)
            } catch (_: Exception) {
            }
        }

        val thread = HandlerThread("sm-decoder").apply { start() }
        val handler = Handler(thread.looper)
        codecThread = thread
        codecHandler = handler

        var decoder: MediaCodec? = null
        try {
            decoder = try {
                createAndStartCodec(handler)
            } catch (t: Throwable) {
                if (useHevc) {
                    hevcInitFailed = true
                    useHevc = false
                    createAndStartCodec(handler)
                } else {
                    throw t
                }
            }
            synchronized(codecLock) {
                codec = decoder
            }
        } catch (t: Throwable) {
            running.set(false)
            releaseCodecSafely(decoder)
            thread.quitSafely()
            codecThread = null
            codecHandler = null
            throw t
        }
    }

    private fun createAndStartCodec(handler: Handler): MediaCodec {
        val hevc = useHevc
        val mime = if (hevc) MediaFormat.MIMETYPE_VIDEO_HEVC else MediaFormat.MIMETYPE_VIDEO_AVC
        val decoder = MediaCodec.createDecoderByType(mime)
        try {
            configureWithSafeLowLatencyProbe(decoder, hevc, mime)
            try {
                decoder.setVideoScalingMode(MediaCodec.VIDEO_SCALING_MODE_SCALE_TO_FIT)
            } catch (_: Exception) {
            }

            decoder.setCallback(object : MediaCodec.Callback() {
                override fun onInputBufferAvailable(mc: MediaCodec, index: Int) {
                    synchronized(codecLock) {
                        if (!running.get() || mc !== codec) return
                        val next = pendingFrames.removeFirstOrNull()
                        if (next != null) {
                            feedInputBufferLocked(mc, index, next)
                        } else {
                            availableInputIndices.addLast(index)
                        }
                    }
                }

                override fun onOutputBufferAvailable(
                    mc: MediaCodec,
                    index: Int,
                    info: MediaCodec.BufferInfo
                ) {
                    var renderedPtsUs: Long? = null
                    synchronized(codecLock) {
                        if (!running.get() || mc !== codec) {
                            try {
                                mc.releaseOutputBuffer(index, false)
                            } catch (_: IllegalStateException) {
                            }
                            return
                        }
                        val stale = latestSubmittedPtsUs > 0L &&
                            (latestSubmittedPtsUs - info.presentationTimeUs) > 50_000L
                        val decMs = consumeDecodeLatencyMsLocked(info.presentationTimeUs)
                        if (decMs >= 0.0) {
                            decodeAvgMs = if (decodeAvgMs == 0.0) decMs else (decodeAvgMs * 0.85 + decMs * 0.15)
                            lastDecodeMs = decodeAvgMs
                        }
                        // Render immediately with 0 presentation delay for minimal glass-to-glass latency;
                        // drop stale frames (>50 ms behind latest submitted) to catch up to real-time.
                        try {
                            mc.releaseOutputBuffer(index, !stale)
                            if (!stale) {
                                decodedFrameCount++
                                renderedPtsUs = info.presentationTimeUs
                            }
                        } catch (e: MediaCodec.CodecException) {
                            handleCodecException(e)
                        } catch (_: IllegalStateException) {
                        }
                    }
                    if (renderedPtsUs != null) {
                        onFrameRendered?.invoke(renderedPtsUs!!)
                    }
                }

                override fun onError(mc: MediaCodec, e: MediaCodec.CodecException) {
                    synchronized(codecLock) {
                        if (!running.get() || mc !== codec) return
                    }
                    handleCodecException(e)
                }

                override fun onOutputFormatChanged(mc: MediaCodec, format: MediaFormat) {
                    try {
                        mc.setVideoScalingMode(MediaCodec.VIDEO_SCALING_MODE_SCALE_TO_FIT)
                    } catch (_: Exception) {
                    }
                    var outW = if (format.containsKey(MediaFormat.KEY_WIDTH)) {
                        format.getInteger(MediaFormat.KEY_WIDTH)
                    } else {
                        width
                    }
                    var outH = if (format.containsKey(MediaFormat.KEY_HEIGHT)) {
                        format.getInteger(MediaFormat.KEY_HEIGHT)
                    } else {
                        height
                    }
                    if (format.containsKey("crop-left") && format.containsKey("crop-right")) {
                        outW = format.getInteger("crop-right") - format.getInteger("crop-left") + 1
                    }
                    if (format.containsKey("crop-top") && format.containsKey("crop-bottom")) {
                        outH = format.getInteger("crop-bottom") - format.getInteger("crop-top") + 1
                    }
                    val rot = if (format.containsKey(MediaFormat.KEY_ROTATION)) {
                        format.getInteger(MediaFormat.KEY_ROTATION)
                    } else {
                        0
                    }
                    if (rot == 90 || rot == 270) {
                        val tmp = outW
                        outW = outH
                        outH = tmp
                    }
                    if (outW > 0 && outH > 0) {
                        onVideoSizeChanged?.invoke(outW, outH)
                    }
                }
            }, handler)

            decoder.start()
            return decoder
        } catch (t: Throwable) {
            try {
                decoder.release()
            } catch (_: Exception) {
            }
            throw t
        }
    }

    private fun configureWithSafeLowLatencyProbe(decoder: MediaCodec, hevc: Boolean, mime: String) {
        val codecName = if (hevc) "HEVC" else "H.264"
        val primary = buildFormat(
            mime,
            hevc,
            includeProfileAndPriority = true,
            withLowLatency = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
        )
        try {
            decoder.configure(primary, surface, null, 0)
            modeLabel = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                "$codecName (LowLatency)"
            } else {
                "$codecName (RealTime)"
            }
            return
        } catch (_: Exception) {
            // Cheap TV SoC rejected KEY_LOW_LATENCY or profile/priority hints; try without low-latency
        }

        val noLowLatency = buildFormat(mime, hevc, includeProfileAndPriority = true, withLowLatency = false)
        try {
            decoder.configure(noLowLatency, surface, null, 0)
            modeLabel = "$codecName (RealTime)"
            return
        } catch (_: Exception) {
            // Strip KEY_PROFILE, KEY_PRIORITY, and KEY_LOW_LATENCY for maximum SoC compatibility
        }

        val compat = buildFormat(mime, hevc, includeProfileAndPriority = false, withLowLatency = false)
        decoder.configure(compat, surface, null, 0)
        modeLabel = "$codecName Compat"
    }

    private fun buildFormat(
        mime: String,
        hevc: Boolean,
        includeProfileAndPriority: Boolean,
        withLowLatency: Boolean
    ): MediaFormat {
        return MediaFormat.createVideoFormat(mime, width, height).apply {
            if (includeProfileAndPriority) {
                setInteger(
                    MediaFormat.KEY_PROFILE,
                    if (hevc) {
                        MediaCodecInfo.CodecProfileLevel.HEVCProfileMain
                    } else {
                        MediaCodecInfo.CodecProfileLevel.AVCProfileConstrainedBaseline
                    }
                )
                setInteger(MediaFormat.KEY_PRIORITY, 0) // real-time
            }
            if (withLowLatency && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
            }
        }
    }

    private fun wireFlagsToCodecFlags(wireFlags: Int): Int {
        return when {
            (wireFlags and WirePacket.FLAG_CONFIG_SPS_PPS) != 0 -> MediaCodec.BUFFER_FLAG_CODEC_CONFIG
            (wireFlags and WirePacket.FLAG_KEYFRAME) != 0 -> MediaCodec.BUFFER_FLAG_KEY_FRAME
            else -> 0
        }
    }

    private fun releaseCodecSafely(mc: MediaCodec?) {
        if (mc == null) return
        try {
            mc.stop()
        } catch (_: Exception) {
        }
        try {
            mc.release()
        } catch (_: Exception) {
        }
    }

    /**
     * Checks incoming frame codec flag without calling MediaCodec.stop()/release()
     * under codecLock or blocking the caller's rx_thread.
     * Returns true if frame matches active/target codec, false if it should be skipped.
     */
    private fun checkOrScheduleCodecLocked(wireFlags: Int): Boolean {
        val frameIsHevc = (wireFlags and WirePacket.FLAG_CODEC_HEVC) != 0
        if (frameIsHevc && hevcInitFailed) {
            return false
        }
        if (frameIsHevc == useHevc && pendingSwitchTarget == null) {
            return true
        }
        if (pendingSwitchTarget != frameIsHevc) {
            pendingSwitchTarget = frameIsHevc
            codecHandler?.post { switchCodecOnHandler(frameIsHevc) }
        }
        // Only queue frames belonging to the requested target codec while switch completes
        return frameIsHevc == pendingSwitchTarget
    }

    private fun switchCodecOnHandler(targetHevc: Boolean) {
        val handler = codecHandler ?: return
        val old: MediaCodec?
        synchronized(codecLock) {
            pendingSwitchTarget = null
            if (!running.get() || !surface.isValid) return
            if (targetHevc && hevcInitFailed) return
            if (targetHevc == useHevc && codec != null) return
            old = codec
            codec = null
            availableInputIndices.clear()
            pendingFrames.clear()
            lastCodecConfig = null
            useHevc = targetHevc
        }
        releaseCodecSafely(old)

        var fresh: MediaCodec? = null
        var fellBackFromHevc = false
        try {
            fresh = createAndStartCodec(handler)
        } catch (_: Exception) {
            if (targetHevc) {
                hevcInitFailed = true
                fellBackFromHevc = true
                synchronized(codecLock) {
                    useHevc = false
                    pendingFrames.clear()
                    lastCodecConfig = null
                }
                try {
                    fresh = createAndStartCodec(handler)
                } catch (_: Exception) {
                    fresh = null
                }
            }
        }

        if (fresh == null) return
        var discardFresh: MediaCodec? = null
        synchronized(codecLock) {
            if (!running.get() || !surface.isValid) {
                discardFresh = fresh
            } else {
                if (fellBackFromHevc) {
                    pendingFrames.clear()
                    lastCodecConfig = null
                }
                codec = fresh
            }
        }
        releaseCodecSafely(discardFresh)
    }

    fun submitFrame(data: ByteArray, wireFlags: Int, timestampUs: Long) {
        if (!running.get()) return
        val codecFlags = wireFlagsToCodecFlags(wireFlags)

        val item = QueuedNal(data, codecFlags, timestampUs)
        synchronized(codecLock) {
            if (!running.get()) return
            if (!checkOrScheduleCodecLocked(wireFlags)) return
            if (codecFlags == MediaCodec.BUFFER_FLAG_CODEC_CONFIG) {
                lastCodecConfig = data.copyOf()
            } else if (timestampUs > 0L) {
                latestSubmittedPtsUs = timestampUs
            }
            if ((codecFlags and MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0 && pendingFrames.isNotEmpty()) {
                dropNonCriticalPendingLocked()
            }
            val mc = codec
            val freeIndex = if (mc != null) availableInputIndices.removeFirstOrNull() else null
            if (mc != null && freeIndex != null) {
                feedInputBufferLocked(mc, freeIndex, item)
            } else {
                enqueueBoundedLocked(item)
            }
        }
    }

    fun submitFrame(data: ByteBuffer, len: Int, wireFlags: Int, timestampUs: Long) {
        if (!running.get() || len <= 0) return
        val codecFlags = wireFlagsToCodecFlags(wireFlags)

        synchronized(codecLock) {
            if (!running.get()) return
            if (!checkOrScheduleCodecLocked(wireFlags)) return
            val slice = data.duplicate()
            slice.position(0)
            slice.limit(len.coerceAtMost(slice.capacity()))
            if (slice.remaining() <= 0) return

            if (codecFlags == MediaCodec.BUFFER_FLAG_CODEC_CONFIG) {
                val cfg = ByteArray(slice.remaining())
                slice.duplicate().get(cfg)
                lastCodecConfig = cfg
            } else if (timestampUs > 0L) {
                latestSubmittedPtsUs = timestampUs
            }
            if ((codecFlags and MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0 && pendingFrames.isNotEmpty()) {
                dropNonCriticalPendingLocked()
            }
            val mc = codec
            val freeIndex = if (mc != null) availableInputIndices.removeFirstOrNull() else null
            if (mc != null && freeIndex != null) {
                feedDirectInputBufferLocked(mc, freeIndex, slice, slice.remaining(), codecFlags, timestampUs)
            } else {
                val copy = ByteArray(slice.remaining())
                slice.get(copy)
                enqueueBoundedLocked(QueuedNal(copy, codecFlags, timestampUs))
            }
        }
    }

    private fun dropNonCriticalPendingLocked() {
        val kept = ArrayList<QueuedNal>(pendingFrames.size)
        for (f in pendingFrames) {
            if ((f.flags and (MediaCodec.BUFFER_FLAG_KEY_FRAME or MediaCodec.BUFFER_FLAG_CODEC_CONFIG)) != 0) {
                kept.add(f)
            }
        }
        pendingFrames.clear()
        pendingFrames.addAll(kept)
    }

    private fun enqueueBoundedLocked(item: QueuedNal) {
        if (pendingFrames.size >= MAX_PENDING_FRAMES) {
            val dropIdx = pendingFrames.indexOfFirst {
                (it.flags and (MediaCodec.BUFFER_FLAG_KEY_FRAME or MediaCodec.BUFFER_FLAG_CODEC_CONFIG)) == 0
            }
            if (dropIdx >= 0) {
                pendingFrames.removeAt(dropIdx)
            } else {
                val incomingCritical =
                    (item.flags and (MediaCodec.BUFFER_FLAG_KEY_FRAME or MediaCodec.BUFFER_FLAG_CODEC_CONFIG)) != 0
                if (!incomingCritical) {
                    // Never evict an IDR keyframe or SPS/PPS config in favor of a P-frame
                    return
                }
                val keyIdx = pendingFrames.indexOfFirst {
                    (it.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) == 0
                }
                if (keyIdx >= 0) {
                    pendingFrames.removeAt(keyIdx)
                } else {
                    pendingFrames.removeFirst()
                }
            }
        }
        pendingFrames.addLast(item)
    }

    private fun feedInputBufferLocked(mc: MediaCodec, index: Int, item: QueuedNal) {
        try {
            val buf = mc.getInputBuffer(index) ?: return
            buf.clear()
            if (item.data.size <= buf.remaining()) {
                buf.put(item.data)
                if (item.ptsUs > 0L && (item.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) == 0) {
                    recordSubmitTimeLocked(item.ptsUs)
                }
                mc.queueInputBuffer(index, 0, item.data.size, item.ptsUs, item.flags)
            } else {
                mc.queueInputBuffer(index, 0, 0, item.ptsUs, 0)
            }
        } catch (e: MediaCodec.CodecException) {
            handleCodecException(e)
        } catch (_: IllegalStateException) {
        }
    }

    private fun feedDirectInputBufferLocked(
        mc: MediaCodec,
        index: Int,
        src: ByteBuffer,
        size: Int,
        flags: Int,
        ptsUs: Long
    ) {
        try {
            val buf = mc.getInputBuffer(index) ?: return
            buf.clear()
            if (size <= buf.remaining()) {
                buf.put(src)
                if (ptsUs > 0L && (flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) == 0) {
                    recordSubmitTimeLocked(ptsUs)
                }
                mc.queueInputBuffer(index, 0, size, ptsUs, flags)
            } else {
                mc.queueInputBuffer(index, 0, 0, ptsUs, 0)
            }
        } catch (e: MediaCodec.CodecException) {
            handleCodecException(e)
        } catch (_: IllegalStateException) {
        }
    }

    private fun recordSubmitTimeLocked(ptsUs: Long) {
        submitPtsRing[submitRingIdx] = ptsUs
        submitNsRing[submitRingIdx] = System.nanoTime()
        submitRingIdx = (submitRingIdx + 1) % SUBMIT_RING_SIZE
    }

    private fun consumeDecodeLatencyMsLocked(ptsUs: Long): Double {
        if (ptsUs <= 0L) return -1.0
        for (i in 0 until SUBMIT_RING_SIZE) {
            if (submitPtsRing[i] == ptsUs) {
                submitPtsRing[i] = 0L
                val elapsedNs = System.nanoTime() - submitNsRing[i]
                return (elapsedNs / 1_000_000.0).coerceIn(0.0, 500.0)
            }
        }
        return -1.0
    }

    private fun handleCodecException(e: MediaCodec.CodecException) {
        if (!running.get()) return
        if (e.isRecoverable) {
            if (!safeFlushWithCooldown()) {
                scheduleRecreateCodec()
            }
        } else if (!e.isTransient) {
            scheduleRecreateCodec()
        }
    }

    private fun scheduleRecreateCodec() {
        val now = System.currentTimeMillis()
        val prev = lastRecreateMs.get()
        if (now - prev < RECREATE_COOLDOWN_MS || !lastRecreateMs.compareAndSet(prev, now)) {
            return
        }
        codecHandler?.post { recreateCodec() }
    }

    private fun recreateCodec() {
        val handler = codecHandler ?: return
        val old: MediaCodec?
        synchronized(codecLock) {
            if (!running.get() || !surface.isValid) return
            old = codec
            codec = null
            availableInputIndices.clear()
            pendingFrames.clear()
        }
        releaseCodecSafely(old)

        val fresh = try {
            createAndStartCodec(handler)
        } catch (_: Exception) {
            if (useHevc) {
                hevcInitFailed = true
                useHevc = false
                try {
                    createAndStartCodec(handler)
                } catch (_: Exception) {
                    null
                }
            } else {
                null
            }
        } ?: return

        var discardFresh: MediaCodec? = null
        synchronized(codecLock) {
            if (!running.get() || !surface.isValid) {
                discardFresh = fresh
            } else {
                codec = fresh
                lastCodecConfig?.let { csd ->
                    pendingFrames.addLast(
                        QueuedNal(csd, MediaCodec.BUFFER_FLAG_CODEC_CONFIG, 0L)
                    )
                }
            }
        }
        releaseCodecSafely(discardFresh)
    }

    fun safeFlushWithCooldown(): Boolean {
        val now = System.currentTimeMillis()
        val prev = lastFlushMs.get()
        if (now - prev < FLUSH_COOLDOWN_MS || !lastFlushMs.compareAndSet(prev, now)) {
            return false
        }
        synchronized(codecLock) {
            if (!running.get()) return false
            availableInputIndices.clear()
            pendingFrames.clear()
            return try {
                codec?.flush()
                codec?.start()
                true
            } catch (e: MediaCodec.CodecException) {
                if (!e.isTransient) {
                    scheduleRecreateCodec()
                }
                false
            } catch (_: IllegalStateException) {
                false
            }
        }
    }

    fun stopAndRelease() {
        if (!running.getAndSet(false)) return
        val old: MediaCodec?
        synchronized(codecLock) {
            old = codec
            codec = null
            availableInputIndices.clear()
            pendingFrames.clear()
            lastCodecConfig = null
            pendingSwitchTarget = null
        }
        releaseCodecSafely(old)
        codecThread?.quitSafely()
        codecThread = null
        codecHandler = null
    }

    companion object {
        private const val FLUSH_COOLDOWN_MS = 350L
        private const val RECREATE_COOLDOWN_MS = 500L
        private const val MAX_PENDING_FRAMES = 2
        private const val SUBMIT_RING_SIZE = 16

        fun supportsHardwareHevcDecoder(): Boolean {
            return try {
                val infos = MediaCodecList(MediaCodecList.REGULAR_CODECS).codecInfos
                infos.any { info ->
                    !info.isEncoder &&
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
