package com.screenmirror.nativecore

import android.view.Surface
import java.nio.ByteBuffer
import java.util.Arrays
import java.util.concurrent.atomic.AtomicLong

/**
 * Fail-closed JNI bridge connecting the Android Kotlin control plane to `:native-core` (Rust NDK).
 *
 * <p>Never falls back to unencrypted UDP transport: if {@code libscreenmirror_native.so}
 * is unavailable or directional 256-bit keys / 4-byte prefixes are invalid, initialization
 * and transport operations fail closed and report an explicit error.
 */
class NativeEngine(
    txKey: ByteArray,
    rxKey: ByteArray,
    txPrefix: ByteArray,
    rxPrefix: ByteArray
) {

    interface FrameListener {
        fun onNativeFrame(data: ByteArray, flags: Int, timestampUs: Long)
        fun onNativeDirectFrame(data: ByteBuffer, len: Int, flags: Int, timestampUs: Long) {
            val copy = ByteArray(len)
            val dup = data.duplicate()
            dup.position(0)
            dup.limit(len)
            dup.get(copy)
            onNativeFrame(copy, flags, timestampUs)
        }
        fun onAudioFrame(data: ByteArray, flags: Int, timestampUs: Long) {}
        fun onAudioDirectFrame(data: ByteBuffer, len: Int, flags: Int, timestampUs: Long) {
            val copy = ByteArray(len)
            val dup = data.duplicate()
            dup.position(0)
            dup.limit(len)
            dup.get(copy)
            onAudioFrame(copy, flags, timestampUs)
        }
        fun onPliRequested() {}
        fun onInputEvent(action: Int, normX: Int, normY: Int) {}
        fun onVolumeControl(volumePct: Int) {}
        fun onTransportError(reason: String) {}
    }

    private class NativeCallbackBridge(
        private val listener: FrameListener,
        private val videoBuf: ByteBuffer,
        private val audioBuf: ByteBuffer
    ) {
        @Suppress("unused")
        fun onNativeDirectFrame(len: Int, flags: Int, ptsUs: Long) {
            if (len <= 0 || len > videoBuf.capacity()) return
            val view = videoBuf.duplicate()
            view.position(0)
            view.limit(len)
            listener.onNativeDirectFrame(view, len, flags, ptsUs)
        }

        @Suppress("unused")
        fun onAudioDirectFrame(len: Int, flags: Int, ptsUs: Long) {
            if (len <= 0 || len > audioBuf.capacity()) return
            val view = audioBuf.duplicate()
            view.position(0)
            view.limit(len)
            listener.onAudioDirectFrame(view, len, flags, ptsUs)
        }

        @Suppress("unused")
        fun onNativeFrame(data: ByteArray, flags: Int, timestampUs: Long) {
            listener.onNativeFrame(data, flags, timestampUs)
        }

        @Suppress("unused")
        fun onAudioFrame(data: ByteArray, flags: Int, timestampUs: Long) {
            listener.onAudioFrame(data, flags, timestampUs)
        }

        @Suppress("unused")
        fun onPliRequested() {
            listener.onPliRequested()
        }

        @Suppress("unused")
        fun onInputEvent(action: Int, normX: Int, normY: Int) {
            listener.onInputEvent(action, normX, normY)
        }

        @Suppress("unused")
        fun onVolumeControl(volumePct: Int) {
            listener.onVolumeControl(volumePct)
        }
    }

    data class TelemetrySnapshot(
        val rttMs: Double,
        val packetsTx: Long,
        val packetsRx: Long,
        val fecRepairs: Long,
        val droppedFrames: Long,
        val pliCount: Long,
        val nativeActive: Boolean
    )

    private val nativeHandle = AtomicLong(0L)
    private var initError: String? = null
    private val videoDirectBuf: ByteBuffer = ByteBuffer.allocateDirect(VIDEO_DIRECT_BUF_BYTES)
    private val audioDirectBuf: ByteBuffer = ByteBuffer.allocateDirect(AUDIO_DIRECT_BUF_BYTES)

    init {
        val txK = txKey.copyOf()
        val rxK = rxKey.copyOf()
        val txP = txPrefix.copyOf()
        val rxP = rxPrefix.copyOf()
        try {
            when {
                !isNativeLoaded -> {
                    initError = "Encrypted native transport unavailable (libscreenmirror_native.so failed to load)"
                }
                txK.size != 32 || rxK.size != 32 || txP.size != 4 || rxP.size != 4 -> {
                    initError = "Invalid directional AEAD key or prefix length"
                }
                isAllZero(txK) || isAllZero(rxK) -> {
                    initError = "All-zero AEAD session key rejected"
                }
                else -> {
                    val handle = nativeInit(txK, rxK, txP, rxP)
                    nativeHandle.set(handle)
                    if (handle == 0L) {
                        initError = "Native AEAD transport initialization failed"
                    } else {
                        nativeSetDirectBuffers(handle, videoDirectBuf, audioDirectBuf)
                    }
                }
            }
        } finally {
            Arrays.fill(txK, 0.toByte())
            Arrays.fill(rxK, 0.toByte())
            Arrays.fill(txP, 0.toByte())
            Arrays.fill(rxP, 0.toByte())
        }
    }

    fun isReady(): Boolean = nativeHandle.get() != 0L && initError == null

    fun getInitError(): String? = initError

    fun start(localBind: String, remotePeer: String?, listener: FrameListener): Boolean {
        val handle = nativeHandle.get()
        if (handle == 0L) {
            listener.onTransportError(initError ?: "Native transport not initialized")
            return false
        }
        val safeBind = normalizeLiteralIpv4Endpoint(localBind, allowZeroPort = true)
        if (safeBind == null) {
            listener.onTransportError("Invalid literal local bind endpoint: $localBind")
            return false
        }
        val safePeer = if (remotePeer.isNullOrBlank()) {
            null
        } else {
            normalizeLiteralIpv4Endpoint(remotePeer, allowZeroPort = false) ?: run {
                listener.onTransportError("Invalid literal remote peer endpoint: $remotePeer")
                return false
            }
        }
        val bridge = NativeCallbackBridge(listener, videoDirectBuf, audioDirectBuf)
        val started = nativeStart(handle, safeBind, safePeer, bridge)
        if (!started) {
            listener.onTransportError("Failed to bind/start encrypted native UDP transport on $safeBind")
        }
        return started
    }

    fun setSurface(surface: Surface, width: Int, height: Int): Boolean {
        return width > 0 && height > 0 && surface.isValid
    }

    fun sendAckNack(fecRepairs: Long, droppedFrames: Long): Boolean {
        val handle = nativeHandle.get()
        if (handle == 0L) return false
        return nativeSendAckNack(handle, fecRepairs.coerceAtLeast(0L), droppedFrames.coerceAtLeast(0L))
    }

    fun sendVideoFrame(nalBytes: ByteArray, flags: Int, timestampUs: Long, fecGroupSize: Int): Boolean {
        val handle = nativeHandle.get()
        if (handle == 0L) return false
        return nativeSendVideoFrame(handle, nalBytes, flags, timestampUs, fecGroupSize)
    }

    fun sendAudioFrame(audioBytes: ByteArray, flags: Int, timestampUs: Long): Boolean {
        val handle = nativeHandle.get()
        if (handle == 0L) return false
        return nativeSendAudioFrame(handle, audioBytes, flags, timestampUs)
    }

    fun sendInputEvent(action: Int, normX: Int, normY: Int): Boolean {
        val handle = nativeHandle.get()
        if (handle == 0L) return false
        if (action !in 0..2 || normX !in 0..65535 || normY !in 0..65535) return false
        return nativeSendInputEvent(handle, action, normX, normY)
    }

    fun sendControlVolume(volumePct: Int): Boolean {
        val handle = nativeHandle.get()
        if (handle == 0L) return false
        return nativeSendControlVolume(handle, volumePct.coerceIn(0, 100))
    }

    fun rebindNetwork(newLocalBind: String, remotePeer: String?): Boolean {
        val handle = nativeHandle.get()
        if (handle == 0L) return false
        val safeBind = normalizeLiteralIpv4Endpoint(newLocalBind, allowZeroPort = true) ?: return false
        val safePeer = if (remotePeer.isNullOrBlank()) {
            null
        } else {
            normalizeLiteralIpv4Endpoint(remotePeer, allowZeroPort = false) ?: return false
        }
        return nativeRebindNetwork(handle, safeBind, safePeer)
    }

    fun getTelemetry(): TelemetrySnapshot {
        val handle = nativeHandle.get()
        if (handle != 0L) {
            val raw = nativeGetTelemetry(handle)
            if (raw.size >= 6) {
                return TelemetrySnapshot(
                    rttMs = raw[0] / 1000.0,
                    packetsTx = raw[1],
                    packetsRx = raw[2],
                    fecRepairs = raw[3],
                    droppedFrames = raw[4],
                    pliCount = raw[5],
                    nativeActive = true
                )
            }
        }
        return TelemetrySnapshot(
            rttMs = 0.0,
            packetsTx = 0L,
            packetsRx = 0L,
            fecRepairs = 0L,
            droppedFrames = 0L,
            pliCount = 0L,
            nativeActive = false
        )
    }

    fun stop() {
        val handle = nativeHandle.getAndSet(0L)
        if (handle != 0L) {
            nativeStop(handle)
        }
    }

    private fun isAllZero(data: ByteArray): Boolean {
        var acc = 0
        for (b in data) {
            acc = acc or (b.toInt() and 0xFF)
        }
        return acc == 0
    }

    private fun normalizeLiteralIpv4Endpoint(spec: String, allowZeroPort: Boolean): String? {
        val trimmed = spec.trim()
        val colonIdx = trimmed.lastIndexOf(':')
        if (colonIdx <= 0 || colonIdx == trimmed.length - 1 || trimmed.indexOf(':') != colonIdx) {
            return null
        }
        val host = trimmed.substring(0, colonIdx).trim()
        val port = trimmed.substring(colonIdx + 1).trim().toIntOrNull() ?: return null
        val minPort = if (allowZeroPort) 0 else 1024
        if (port !in minPort..65535) return null
        val parts = host.split('.')
        if (parts.size != 4) return null
        for (p in parts) {
            val v = p.toIntOrNull() ?: return null
            if (v !in 0..255) return null
        }
        return "$host:$port"
    }

    companion object {
        const val VIDEO_DIRECT_BUF_BYTES = 2 * 1024 * 1024
        const val AUDIO_DIRECT_BUF_BYTES = 8 * 1024

        val isNativeLoaded: Boolean = try {
            System.loadLibrary("screenmirror_native")
            true
        } catch (_: UnsatisfiedLinkError) {
            false
        }

        @JvmStatic
        external fun nativeInit(
            txKey: ByteArray,
            rxKey: ByteArray,
            txPrefix: ByteArray,
            rxPrefix: ByteArray
        ): Long

        @JvmStatic
        external fun nativeSetDirectBuffers(
            handle: Long,
            videoBuf: ByteBuffer,
            audioBuf: ByteBuffer
        ): Boolean

        @JvmStatic
        external fun nativeStart(
            handle: Long,
            localBind: String,
            remotePeer: String?,
            callbackObj: Any
        ): Boolean

        @JvmStatic
        external fun nativeSendAckNack(
            handle: Long,
            fecRepairs: Long,
            droppedFrames: Long
        ): Boolean

        @JvmStatic
        external fun nativeSendVideoFrame(
            handle: Long,
            nalBytes: ByteArray,
            flags: Int,
            timestampUs: Long,
            fecGroupSize: Int
        ): Boolean

        @JvmStatic
        external fun nativeSendAudioFrame(
            handle: Long,
            audioBytes: ByteArray,
            flags: Int,
            timestampUs: Long
        ): Boolean

        @JvmStatic
        external fun nativeSendInputEvent(
            handle: Long,
            action: Int,
            normX: Int,
            normY: Int
        ): Boolean

        @JvmStatic
        external fun nativeSendControlVolume(
            handle: Long,
            volumePct: Int
        ): Boolean

        @JvmStatic
        external fun nativeRebindNetwork(
            handle: Long,
            newLocalBind: String,
            remotePeer: String?
        ): Boolean

        @JvmStatic
        external fun nativeGetTelemetry(handle: Long): LongArray

        @JvmStatic
        external fun nativeStop(handle: Long)
    }
}
