package com.screenmirror.receiver

import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import android.media.MediaCodec
import android.media.MediaFormat
import android.media.PlaybackParams
import android.os.Build
import com.screenmirror.protocol.WirePacket
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.abs

/**
 * Low-latency Opus &amp; PCM16 audio receiver backed by {@link AudioTrack}
 * ({@code PERFORMANCE_MODE_LOW_LATENCY} on API 26+, routing to AAudio fast path),
 * with a bounded 30 ms jitter/pacing queue and PTS drift clamp.
 */
class AudioReceiver(
    private val sampleRateHz: Int = 48_000,
    private val channelCount: Int = 2
) {
    private data class QueuedAudio(
        val data: ByteArray,
        val isOpus: Boolean,
        val ptsUs: Long
    )

    private val running = AtomicBoolean(false)
    private val audioLock = Any()
    private val queueLock = Object()
    private val jitterQueue = ArrayDeque<QueuedAudio>(MAX_QUEUE_FRAMES)
    private var audioTrack: AudioTrack? = null
    private var opusDecoder: MediaCodec? = null
    private var audioOutThread: Thread? = null
    private val outInfo = MediaCodec.BufferInfo()
    private var pcmScratchBuffer = ByteArray(PCM_SCRATCH_BYTES)
    private var lastPlayedPtsUs = 0L
    private var currentPlaybackSpeed = 1.0f

    @Volatile
    private var volumeGain: Float = 0.7f
    @Volatile
    private var latestVideoPtsUs = -1L
    @Volatile
    private var latestVideoRxMonoMs = 0L

    fun setVolume(gain: Float) {
        val clamped = gain.coerceIn(0f, 1f)
        volumeGain = clamped
        synchronized(audioLock) {
            try {
                audioTrack?.setVolume(clamped)
            } catch (_: Exception) {
            }
        }
    }

    fun getVolume(): Float = volumeGain

    fun updateVideoPlaybackClock(videoPtsUs: Long) {
        if (videoPtsUs >= 0L) {
            latestVideoPtsUs = videoPtsUs
            latestVideoRxMonoMs = System.nanoTime() / 1_000_000L
        }
    }

    fun start() {
        if (running.getAndSet(true)) return

        val channelMask = if (channelCount == 1) {
            AudioFormat.CHANNEL_OUT_MONO
        } else {
            AudioFormat.CHANNEL_OUT_STEREO
        }
        val minBuf = AudioTrack.getMinBufferSize(
            sampleRateHz,
            channelMask,
            AudioFormat.ENCODING_PCM_16BIT
        ).coerceAtLeast(3840 * 8)

        val attrs = AudioAttributes.Builder()
            .setUsage(AudioAttributes.USAGE_MEDIA)
            .setContentType(AudioAttributes.CONTENT_TYPE_MOVIE)
            .build()

        val format = AudioFormat.Builder()
            .setSampleRate(sampleRateHz)
            .setChannelMask(channelMask)
            .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
            .build()

        val builder = AudioTrack.Builder()
            .setAudioAttributes(attrs)
            .setAudioFormat(format)
            .setBufferSizeInBytes(minBuf)
            .setTransferMode(AudioTrack.MODE_STREAM)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            builder.setPerformanceMode(AudioTrack.PERFORMANCE_MODE_LOW_LATENCY)
        }

        val track = try {
            builder.build()
        } catch (_: Exception) {
            running.set(false)
            return
        }
        if (track.state != AudioTrack.STATE_INITIALIZED) {
            try {
                track.release()
            } catch (_: Exception) {
            }
            running.set(false)
            return
        }
        try {
            track.setVolume(volumeGain)
        } catch (_: Exception) {
        }
        track.play()
        synchronized(audioLock) {
            audioTrack = track
        }

        var mc: MediaCodec? = null
        try {
            val opusFmt = MediaFormat.createAudioFormat(
                MediaFormat.MIMETYPE_AUDIO_OPUS,
                sampleRateHz,
                channelCount
            )
            // Standard 19-byte OpusHead CSD-0 header for 48kHz stereo
            val opusHead = byteArrayOf(
                'O'.code.toByte(), 'p'.code.toByte(), 'u'.code.toByte(), 's'.code.toByte(),
                'H'.code.toByte(), 'e'.code.toByte(), 'a'.code.toByte(), 'd'.code.toByte(),
                1, channelCount.toByte(), 0, 0,
                (sampleRateHz and 0xFF).toByte(),
                ((sampleRateHz shr 8) and 0xFF).toByte(),
                ((sampleRateHz shr 16) and 0xFF).toByte(),
                ((sampleRateHz shr 24) and 0xFF).toByte(),
                0, 0, 0
            )
            opusFmt.setByteBuffer("csd-0", ByteBuffer.wrap(opusHead))
            mc = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_AUDIO_OPUS)
            mc.configure(opusFmt, null, null, 0)
            mc.start()
            synchronized(audioLock) {
                opusDecoder = mc
            }
        } catch (_: Exception) {
            // Raw PCM fallback remains active on devices lacking hardware/software Opus MediaCodec
            try {
                mc?.release()
            } catch (_: Exception) {
            }
            synchronized(audioLock) {
                opusDecoder = null
            }
        }

        audioOutThread = Thread({ runPacingLoop() }, "sm-audio-out").apply { start() }
    }

    fun submitFrame(payload: ByteArray, flags: Int, ptsUs: Long) {
        submitOpusOrPcm(payload, (flags and WirePacket.FLAG_AUDIO_OPUS) != 0, ptsUs)
    }

    fun submitFrame(payload: ByteBuffer, len: Int, flags: Int, ptsUs: Long) {
        submitOpusOrPcm(payload, len, (flags and WirePacket.FLAG_AUDIO_OPUS) != 0, ptsUs)
    }

    fun submitOpusOrPcm(payload: ByteArray, isOpus: Boolean, ptsUs: Long) {
        if (!running.get() || payload.isEmpty()) return
        synchronized(queueLock) {
            if (!running.get()) return
            if (isStaleAudioLocked(ptsUs)) return
            enqueueAudioLocked(QueuedAudio(payload, isOpus, ptsUs))
        }
    }

    fun submitOpusOrPcm(payload: ByteBuffer, len: Int, isOpus: Boolean, ptsUs: Long) {
        if (!running.get() || len <= 0) return
        synchronized(queueLock) {
            if (!running.get()) return
            if (isStaleAudioLocked(ptsUs)) return
            val dup = payload.duplicate()
            dup.position(0)
            dup.limit(len.coerceAtMost(dup.capacity()))
            val actualLen = dup.remaining()
            if (actualLen <= 0) return
            val copy = ByteArray(actualLen)
            dup.get(copy)
            enqueueAudioLocked(QueuedAudio(copy, isOpus, ptsUs))
        }
    }

    private fun isStaleAudioLocked(ptsUs: Long): Boolean {
        // Drop stale packets arriving far behind current playback PTS
        return lastPlayedPtsUs > 0L && ptsUs > 0L && (lastPlayedPtsUs - ptsUs) > MAX_STALE_PACKET_US
    }

    private fun enqueueAudioLocked(item: QueuedAudio) {
        if (jitterQueue.isEmpty() || item.ptsUs >= jitterQueue.last().ptsUs) {
            jitterQueue.addLast(item)
        } else {
            // Keep small out-of-order audio frames sorted by PTS
            val tmp = ArrayList<QueuedAudio>(jitterQueue.size + 1)
            var inserted = false
            for (existing in jitterQueue) {
                if (!inserted && item.ptsUs < existing.ptsUs) {
                    tmp.add(item)
                    inserted = true
                }
                tmp.add(existing)
            }
            if (!inserted) tmp.add(item)
            jitterQueue.clear()
            jitterQueue.addAll(tmp)
        }

        // PTS drift clamp: cap queued span to <= MAX_DRIFT_CLAMP_US (60 ms) by trimming to TARGET_JITTER_US (30 ms)
        while (jitterQueue.size > MAX_QUEUE_FRAMES) {
            jitterQueue.removeFirst()
        }
        while (jitterQueue.size > 2 &&
            (jitterQueue.last().ptsUs - jitterQueue.first().ptsUs) > MAX_DRIFT_CLAMP_US
        ) {
            jitterQueue.removeFirst()
        }
        queueLock.notifyAll()
    }

    private fun runPacingLoop() {
        var primed = false
        while (running.get()) {
            val next: QueuedAudio? = synchronized(queueLock) {
                while (running.get() && jitterQueue.isEmpty()) {
                    primed = false
                    try {
                        queueLock.wait(50L)
                    } catch (_: InterruptedException) {
                        return@synchronized null
                    }
                }
                if (!running.get() || jitterQueue.isEmpty()) {
                    return@synchronized null
                }

                if (!primed) {
                    val deadlineMs = System.nanoTime() / 1_000_000L + TARGET_JITTER_MS
                    while (running.get() && jitterQueue.isNotEmpty()) {
                        val spanUs = jitterQueue.last().ptsUs - jitterQueue.first().ptsUs
                        if (spanUs >= TARGET_JITTER_US || jitterQueue.size >= 3) {
                            break
                        }
                        val remMs = deadlineMs - (System.nanoTime() / 1_000_000L)
                        if (remMs <= 0L) break
                        try {
                            queueLock.wait(remMs)
                        } catch (_: InterruptedException) {
                            return@synchronized null
                        }
                    }
                    primed = true
                }

                while (jitterQueue.size > 1 &&
                    latestVideoPtsUs >= 0L &&
                    ((System.nanoTime() / 1_000_000L) - latestVideoRxMonoMs) <= VIDEO_CLOCK_STALE_MS &&
                    jitterQueue.first().ptsUs > 0L &&
                    (latestVideoPtsUs - jitterQueue.first().ptsUs) > AV_HARD_DROP_LAG_US
                ) {
                    jitterQueue.removeFirst()
                }

                jitterQueue.removeFirstOrNull()?.also {
                    lastPlayedPtsUs = it.ptsUs
                }
            }

            if (next != null) {
                renderAudioItem(next)
            }
        }
    }

    private fun applyAvSyncDriftControl(track: AudioTrack, audioPtsUs: Long) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return
        val vPts = latestVideoPtsUs
        val nowMs = System.nanoTime() / 1_000_000L
        val targetSpeed = if (vPts >= 0L && audioPtsUs > 0L && (nowMs - latestVideoRxMonoMs) <= VIDEO_CLOCK_STALE_MS) {
            val driftUs = audioPtsUs - vPts
            when {
                driftUs < -AV_DRIFT_THRESHOLD_US -> 1.02f
                driftUs > AV_DRIFT_THRESHOLD_US -> 0.98f
                else -> 1.00f
            }
        } else {
            1.00f
        }
        if (targetSpeed != currentPlaybackSpeed) {
            try {
                track.playbackParams = PlaybackParams().setSpeed(targetSpeed)
                currentPlaybackSpeed = targetSpeed
            } catch (_: Exception) {
            }
        }
    }

    private fun renderAudioItem(item: QueuedAudio) {
        synchronized(audioLock) {
            if (!running.get()) return
            val track = audioTrack ?: return

            if (!item.isOpus) {
                if (shouldDropSilentLaggingFrame(item.data, item.data.size, item.ptsUs)) {
                    return
                }
                try {
                    track.write(item.data, 0, item.data.size, AudioTrack.WRITE_BLOCKING)
                } catch (_: IllegalStateException) {
                }
                return
            }

            // Opus-flagged packet requires Opus MediaCodec; drop cleanly if decoder unavailable
            val mc = opusDecoder ?: return
            try {
                val inIdx = mc.dequeueInputBuffer(5_000L)
                if (inIdx >= 0) {
                    val buf = mc.getInputBuffer(inIdx)
                    if (buf != null) {
                        buf.clear()
                        if (buf.remaining() >= item.data.size) {
                            buf.put(item.data)
                            mc.queueInputBuffer(inIdx, 0, item.data.size, item.ptsUs, 0)
                        } else {
                            mc.queueInputBuffer(inIdx, 0, 0, item.ptsUs, 0)
                        }
                    } else {
                        mc.queueInputBuffer(inIdx, 0, 0, item.ptsUs, 0)
                    }
                }
                var outIdx = mc.dequeueOutputBuffer(outInfo, 0)
                while (outIdx >= 0) {
                    val outBuf = mc.getOutputBuffer(outIdx)
                    if (outBuf != null && outInfo.size > 0) {
                        outBuf.position(outInfo.offset)
                        outBuf.limit(outInfo.offset + outInfo.size)
                        if (outInfo.size > pcmScratchBuffer.size) {
                            pcmScratchBuffer = ByteArray(outInfo.size)
                        }
                        outBuf.get(pcmScratchBuffer, 0, outInfo.size)
                        if (!shouldDropSilentLaggingFrame(pcmScratchBuffer, outInfo.size, outInfo.presentationTimeUs)) {
                            track.write(pcmScratchBuffer, 0, outInfo.size, AudioTrack.WRITE_BLOCKING)
                        }
                    }
                    mc.releaseOutputBuffer(outIdx, false)
                    outIdx = mc.dequeueOutputBuffer(outInfo, 0)
                }
            } catch (_: IllegalStateException) {
            }
        }
    }

    private fun shouldDropSilentLaggingFrame(pcm: ByteArray, len: Int, audioPtsUs: Long): Boolean {
        val vPts = latestVideoPtsUs
        if (vPts < 0L || audioPtsUs <= 0L) return false
        val nowMs = System.nanoTime() / 1_000_000L
        if ((nowMs - latestVideoRxMonoMs) > VIDEO_CLOCK_STALE_MS) return false
        if (abs(audioPtsUs - vPts) <= SILENCE_DRIFT_THRESHOLD_US || audioPtsUs >= vPts) return false
        var i = 0
        while (i + 1 < len) {
            val lo = pcm[i].toInt() and 0xFF
            val hi = pcm[i + 1].toInt()
            val sample = (hi shl 8) or lo
            if (abs(sample) >= SILENCE_PEAK_THRESHOLD) {
                return false
            }
            i += 2
        }
        return true
    }

    fun stopAndRelease() {
        if (!running.getAndSet(false)) return
        synchronized(queueLock) {
            jitterQueue.clear()
            lastPlayedPtsUs = 0L
            latestVideoPtsUs = -1L
            latestVideoRxMonoMs = 0L
            queueLock.notifyAll()
        }
        val outThread = audioOutThread
        audioOutThread = null
        try {
            outThread?.interrupt()
            outThread?.join(500L)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
        synchronized(audioLock) {
            currentPlaybackSpeed = 1.0f
            try {
                opusDecoder?.stop()
            } catch (_: Exception) {
            }
            try {
                opusDecoder?.release()
            } catch (_: Exception) {
            }
            opusDecoder = null
            try {
                audioTrack?.pause()
                audioTrack?.flush()
                audioTrack?.release()
            } catch (_: Exception) {
            }
            audioTrack = null
        }
    }

    companion object {
        private const val TARGET_JITTER_MS = 60L
        private const val TARGET_JITTER_US = 60_000L
        private const val MAX_DRIFT_CLAMP_US = 140_000L
        private const val MAX_STALE_PACKET_US = 120_000L
        private const val AV_DRIFT_THRESHOLD_US = 35_000L
        private const val AV_HARD_DROP_LAG_US = 350_000L
        private const val SILENCE_DRIFT_THRESHOLD_US = 120_000L
        private const val SILENCE_PEAK_THRESHOLD = 64
        private const val VIDEO_CLOCK_STALE_MS = 500L
        private const val PCM_SCRATCH_BYTES = 8192
        private const val MAX_QUEUE_FRAMES = 16
    }
}
