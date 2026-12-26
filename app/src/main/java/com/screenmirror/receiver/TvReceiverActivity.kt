package com.screenmirror.receiver

import android.app.Activity
import android.graphics.Bitmap
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.KeyEvent
import android.view.Surface
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import com.screenmirror.R
import com.screenmirror.discovery.DiscoveryManager
import com.screenmirror.nativecore.NativeEngine
import com.screenmirror.protocol.PairingAuth
import com.screenmirror.protocol.WirePacket
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

/**
 * TV Receiver Activity designed for Android TV / Google TV boxes:
 * - {@code SurfaceView} HWC overlay (never {@code TextureView})
 * - {@code FLAG_KEEP_SCREEN_ON} while active
 * - Real P-256 ECDH + PIN mutual pairing handshake before starting {@link NativeEngine}
 * - Fail-closed if native encrypted transport is unavailable
 */
class TvReceiverActivity : Activity(), SurfaceHolder.Callback {

    private lateinit var surfaceView: SurfaceView
    private lateinit var laserPointerView: LaserPointerView
    private lateinit var pairingOverlay: LinearLayout
    private lateinit var tvStatusTitle: TextView
    private lateinit var tvPinDisplay: TextView
    private lateinit var ivPairingQr: ImageView
    private lateinit var tvDeepLink: TextView
    private lateinit var tvTelemetryHud: TextView
    private lateinit var tvStreamBanner: TextView
    private lateinit var btnToggleQrPin: Button

    private val mainHandler = Handler(Looper.getMainLooper())
    private val pairingAuth = PairingAuth()
    private lateinit var discovery: DiscoveryManager

    private val pairingRunning = AtomicBoolean(false)
    private val activityActive = AtomicBoolean(false)
    private val pipelineLock = Any()
    private var pairingSocket: DatagramSocket? = null
    private var pairingThread: Thread? = null

    @Volatile
    private var engine: NativeEngine? = null
    @Volatile
    private var decoder: LowLatencyDecoder? = null
    @Volatile
    private var audioReceiver: AudioReceiver? = null
    private var hudVisible = true
    private var includePinInQr = false
    private var lastQrPayload: String? = null
    private var currentQrBitmap: Bitmap? = null
    @Volatile
    private var lastDispatchedPin: String = ""
    @Volatile
    private var streamingActive = false
    @Volatile
    private var streamWarningShown = false
    @Volatile
    private var lastVideoFrameRxMs = 0L
    @Volatile
    private var lastPacketRxMs = 0L
    @Volatile
    private var lastPacketsRxCount = 0L
    @Volatile
    private var lastLockoutUiPostMs = 0L
    @Volatile
    private var verifiedPeerEndpoint: String? = null
    private var videoWidth = 1920
    private var videoHeight = 1080
    private var hasVideoDimensions = false
    private val tvCodecCaps: Byte by lazy {
        if (LowLatencyDecoder.supportsHardwareHevcDecoder()) {
            (PairingAuth.CODEC_CAP_H264.toInt() or PairingAuth.CODEC_CAP_HEVC.toInt()).toByte()
        } else {
            PairingAuth.CODEC_CAP_H264
        }
    }

    private var lastFrameCount = 0L
    private var lastStatsTimeMs = monotonicMs()

    private val autoHideHudTask = Runnable {
        if (streamingActive) {
            hudVisible = false
            tvTelemetryHud.visibility = View.GONE
        }
    }

    private val telemetryTicker = object : Runnable {
        override fun run() {
            updateHud()
            mainHandler.postDelayed(this, 1000L)
        }
    }

    private val streamWatchdogTicker = object : Runnable {
        override fun run() {
            if (streamingActive) {
                val nowMs = monotonicMs()
                val snap = engine?.getTelemetry()
                if (snap != null && snap.packetsRx > lastPacketsRxCount) {
                    lastPacketsRxCount = snap.packetsRx
                    lastPacketRxMs = nowMs
                    if (streamWarningShown) {
                        streamWarningShown = false
                        tvStreamBanner.visibility = View.GONE
                    }
                }
                val latestActivityMs = maxOf(lastVideoFrameRxMs, lastPacketRxMs)
                val silenceMs = nowMs - latestActivityMs
                if (silenceMs >= STREAM_RESET_MS) {
                    streamWarningShown = false
                    tvStreamBanner.visibility = View.GONE
                    resetSession()
                } else if (silenceMs >= STREAM_WARN_MS && !streamWarningShown) {
                    streamWarningShown = true
                    tvStreamBanner.setText(R.string.tv_stream_paused)
                    tvStreamBanner.visibility = View.VISIBLE
                }
            }
            mainHandler.postDelayed(this, WATCHDOG_TICK_MS)
        }
    }

    private val ackNackTicker = object : Runnable {
        override fun run() {
            if (streamingActive) {
                val eng = engine
                if (eng != null) {
                    val snap = eng.getTelemetry()
                    eng.sendAckNack(snap.fecRepairs, snap.droppedFrames)
                }
            }
            mainHandler.postDelayed(this, ACK_NACK_INTERVAL_MS)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        setContentView(R.layout.activity_tv_receiver)

        surfaceView = findViewById(R.id.tvSurfaceView)
        laserPointerView = findViewById(R.id.laserPointerView)
        pairingOverlay = findViewById(R.id.pairingOverlay)
        tvStatusTitle = findViewById(R.id.tvStatusTitle)
        tvPinDisplay = findViewById(R.id.tvPinDisplay)
        ivPairingQr = findViewById(R.id.ivPairingQr)
        tvDeepLink = findViewById(R.id.tvDeepLink)
        tvTelemetryHud = findViewById(R.id.tvTelemetryHud)
        tvStreamBanner = findViewById(R.id.tvStreamBanner)
        btnToggleQrPin = findViewById(R.id.btnToggleQrPin)

        discovery = DiscoveryManager(this)
        surfaceView.holder.addCallback(this)
        (surfaceView.parent as? View)?.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ ->
            if (hasVideoDimensions) {
                updateSurfaceAspectRatio(videoWidth, videoHeight)
            }
        }

        findViewById<Button>(R.id.btnRotatePin).apply {
            setOnClickListener { rotatePinAndAdvertise() }
            requestFocus()
        }
        btnToggleQrPin.setOnClickListener {
            includePinInQr = !includePinInQr
            btnToggleQrPin.setText(
                if (includePinInQr) R.string.tv_qr_with_pin else R.string.tv_qr_ip_only
            )
            refreshPairingCard(currentPin)
        }
        findViewById<Button>(R.id.btnToggleHud).setOnClickListener {
            toggleHud()
        }
        findViewById<Button>(R.id.btnDisconnectTv).setOnClickListener {
            resetSession()
        }
    }

    override fun onStart() {
        super.onStart()
        activityActive.set(true)
        rotatePinAndAdvertise()
        discovery.watchNetworkChanges {
            engine?.rebindNetwork("0.0.0.0:${DiscoveryManager.DEFAULT_PORT}", verifiedPeerEndpoint)
            mainHandler.post { refreshPairingCard(currentPin) }
        }
        mainHandler.post(telemetryTicker)
        mainHandler.postDelayed(streamWatchdogTicker, WATCHDOG_TICK_MS)
        mainHandler.postDelayed(ackNackTicker, ACK_NACK_INTERVAL_MS)

        val surf = surfaceView.holder.surface
        if (surf != null && surf.isValid && engine == null && !pairingRunning.get()) {
            startReceiverPipeline(surf)
        }
    }

    override fun onStop() {
        super.onStop()
        activityActive.set(false)
        mainHandler.removeCallbacks(telemetryTicker)
        mainHandler.removeCallbacks(streamWatchdogTicker)
        mainHandler.removeCallbacks(ackNackTicker)
        mainHandler.removeCallbacks(autoHideHudTask)
        discovery.unregisterTvService()
        discovery.stopWatchingNetwork()
        teardownMediaAndTransport()
    }

    override fun onDestroy() {
        ivPairingQr.setImageBitmap(null)
        currentQrBitmap?.let {
            if (!it.isRecycled) it.recycle()
        }
        currentQrBitmap = null
        discovery.release()
        pairingAuth.clearSecrets()
        super.onDestroy()
    }

    override fun onKeyDown(keyCode: Int, event: KeyEvent?): Boolean {
        if (keyCode == KeyEvent.KEYCODE_INFO || keyCode == KeyEvent.KEYCODE_MENU) {
            toggleHud()
            return true
        }
        if (keyCode == KeyEvent.KEYCODE_BACK && streamingActive && pairingOverlay.visibility != View.VISIBLE) {
            pairingOverlay.visibility = View.VISIBLE
            findViewById<Button>(R.id.btnDisconnectTv).requestFocus()
            return true
        }
        return super.onKeyDown(keyCode, event)
    }

    private var currentPin: String = ""

    private fun rotatePinAndAdvertise() {
        currentPin = pairingAuth.rotatePairingSecret()
        lastDispatchedPin = currentPin
        refreshPairingCard(currentPin)
        val serviceName = DiscoveryManager.sanitizeServiceName("ScreenMirror-${Build.MODEL}")
        discovery.registerTvService(serviceName, DiscoveryManager.DEFAULT_PORT) {}
    }

    private fun refreshPairingCard(pin: String) {
        val ip = DiscoveryManager.getLocalIpv4Address(this)
        val baseLink = DiscoveryManager.buildDeepLink(ip, DiscoveryManager.DEFAULT_PORT)
        val qrPayload = if (includePinInQr && pin.isNotEmpty()) "$baseLink?pin=$pin" else baseLink
        tvPinDisplay.text = pin
        tvDeepLink.text = qrPayload
        if (qrPayload != lastQrPayload) {
            lastQrPayload = qrPayload
            val bmp = QrBitmapGenerator.generateBitmap(qrPayload, targetSizePx = 360)
            val prev = currentQrBitmap
            ivPairingQr.setImageBitmap(bmp)
            currentQrBitmap = bmp
            if (prev != null && prev !== bmp && !prev.isRecycled) {
                prev.recycle()
            }
        }
    }

    private fun toggleHud() {
        hudVisible = !hudVisible
        tvTelemetryHud.visibility = if (hudVisible) View.VISIBLE else View.GONE
        if (hudVisible && streamingActive) {
            mainHandler.removeCallbacks(autoHideHudTask)
            mainHandler.postDelayed(autoHideHudTask, 5000L)
        }
    }

    private fun resetSession() {
        streamingActive = false
        streamWarningShown = false
        hasVideoDimensions = false
        tvStreamBanner.visibility = View.GONE
        pairingOverlay.visibility = View.VISIBLE
        tvStatusTitle.setText(R.string.tv_waiting)
        surfaceView.layoutParams = FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            FrameLayout.LayoutParams.MATCH_PARENT,
            Gravity.CENTER
        )
        laserPointerView.layoutParams = FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            FrameLayout.LayoutParams.MATCH_PARENT,
            Gravity.CENTER
        )
        laserPointerView.clearPointer()
        teardownMediaAndTransport()
        rotatePinAndAdvertise()
        surfaceView.holder.surface?.let { surf ->
            if (surf.isValid) {
                startReceiverPipeline(surf)
            }
        }
    }

    override fun surfaceCreated(holder: SurfaceHolder) {
        startReceiverPipeline(holder.surface)
    }

    override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {
        // SurfaceView HWC handles scaling directly
    }

    override fun surfaceDestroyed(holder: SurfaceHolder) {
        teardownMediaAndTransport()
    }

    private fun startReceiverPipeline(surface: Surface) {
        teardownMediaAndTransport()
        if (!NativeEngine.isNativeLoaded) {
            tvStatusTitle.text = "Encrypted native transport unavailable"
            return
        }
        startPairingServer(surface)
    }

    private fun startPairingServer(surface: Surface) {
        stopPairingServer()
        pairingRunning.set(true)
        pairingThread = Thread({
            var sock: DatagramSocket? = null
            try {
                sock = DatagramSocket(null).apply {
                    reuseAddress = true
                    soTimeout = 200
                    bind(InetSocketAddress(DiscoveryManager.DEFAULT_PORT))
                }
                pairingSocket = sock
                val buf = ByteArray(WirePacket.MAX_UDP_DATAGRAM)

                while (pairingRunning.get()) {
                    val dgram = DatagramPacket(buf, buf.size)
                    try {
                        sock.receive(dgram)
                    } catch (_: Exception) {
                        continue
                    }

                    val pkt = try {
                        WirePacket.decode(dgram.data, dgram.offset, dgram.length)
                    } catch (_: Exception) {
                        continue
                    }

                    val senderIp = dgram.address?.hostAddress ?: continue
                    if (!DiscoveryManager.isValidLanIpv4(senderIp)) continue
                    val peerKey = "$senderIp:${dgram.port}"
                    val senderSockAddr = InetSocketAddress(dgram.address, dgram.port)

                    when (pkt.type) {
                        WirePacket.TYPE_AUTH_HELLO -> {
                            if (pairingAuth.isLockedOutForPeer(peerKey)) {
                                val remSec = ((pairingAuth.remainingLockoutMsForPeer(peerKey) + 999L) / 1000L)
                                    .coerceAtLeast(1L)
                                sendAuthLockedReply(sock, senderSockAddr, pkt.seqNum, remSec)
                                postLockoutUiThrottled(remSec)
                                continue
                            }
                            val challenge = pairingAuth.handleAuthHello(peerKey, pkt.payload, tvCodecCaps) ?: continue
                            val reply = WirePacket(
                                WirePacket.TYPE_AUTH_CHALLENGE,
                                0, 0, pkt.seqNum, 0L, 0, 1, 0L, 0, challenge
                            ).encode()
                            sock.send(DatagramPacket(reply, reply.size, senderSockAddr))
                        }

                        WirePacket.TYPE_AUTH_OK -> {
                            if ((pkt.flags and PairingAuth.AUTH_ROLE_CLIENT_PROOF) == 0) continue
                            val result = pairingAuth.handleClientAuthProof(peerKey, pkt.payload)
                            if (result == null) {
                                val locked = pairingAuth.isLockedOutForPeer(peerKey)
                                if (locked) {
                                    val remSec = ((pairingAuth.remainingLockoutMsForPeer(peerKey) + 999L) / 1000L)
                                        .coerceAtLeast(1L)
                                    sendAuthLockedReply(sock, senderSockAddr, pkt.seqNum, remSec)
                                    postLockoutUiThrottled(remSec)
                                } else {
                                    mainHandler.post {
                                        tvStatusTitle.text = "PIN verification failed"
                                    }
                                }
                                continue
                            }

                            val serverOk = WirePacket(
                                WirePacket.TYPE_AUTH_OK,
                                PairingAuth.AUTH_ROLE_SERVER_OK,
                                0, pkt.seqNum, 0L, 0, 1, 0L, 0, result.serverOkPayload
                            ).encode()
                            sock.send(DatagramPacket(serverOk, serverOk.size, senderSockAddr))
                            pairingRunning.set(false)
                            sock.close()
                            pairingSocket = null

                            startAuthenticatedMediaPipeline(
                                surface,
                                result.keys,
                                peerKey,
                                result.negotiatedCodec == PairingAuth.CODEC_CAP_HEVC
                            )
                            return@Thread
                        }
                    }
                }
            } catch (e: Exception) {
                if (pairingRunning.get()) {
                    mainHandler.post {
                        tvStatusTitle.text = "Pairing socket error: ${e.message ?: "bind failed"}"
                    }
                }
            } finally {
                try {
                    sock?.close()
                } catch (_: Exception) {
                }
                if (pairingSocket === sock) {
                    pairingSocket = null
                }
            }
        }, "sm-tv-pair").apply { start() }
    }

    private fun sendAuthLockedReply(
        sock: DatagramSocket,
        target: InetSocketAddress,
        seqNum: Long,
        remainingSeconds: Long
    ) {
        try {
            val lockedPkt = WirePacket(
                WirePacket.TYPE_AUTH_LOCKED,
                0, 0, seqNum, 0L, 0, 1, 0L, 0,
                WirePacket.encodeAuthLockedPayload(remainingSeconds)
            ).encode()
            sock.send(DatagramPacket(lockedPkt, lockedPkt.size, target))
        } catch (_: Exception) {
        }
    }

    private fun postLockoutUiThrottled(remSec: Long) {
        val activePin = pairingAuth.getCurrentPin()
        val pinChanged = activePin.isNotEmpty() && activePin != lastDispatchedPin
        if (pinChanged) {
            lastDispatchedPin = activePin
        }
        val nowMs = monotonicMs()
        val shouldUpdateStatus = (nowMs - lastLockoutUiPostMs) >= LOCKOUT_UI_THROTTLE_MS
        if (shouldUpdateStatus) {
            lastLockoutUiPostMs = nowMs
        }
        if (!pinChanged && !shouldUpdateStatus) {
            return
        }
        mainHandler.post {
            if (shouldUpdateStatus) {
                tvStatusTitle.text = "Locked out (${remSec}s)"
            }
            if (pinChanged) {
                currentPin = activePin
                refreshPairingCard(activePin)
            }
        }
    }

    private fun onVideoFrameArrived() {
        val nowMs = monotonicMs()
        lastVideoFrameRxMs = nowMs
        lastPacketRxMs = nowMs
        if (!streamingActive) {
            streamingActive = true
            streamWarningShown = false
            mainHandler.post {
                pairingOverlay.visibility = View.GONE
                tvStreamBanner.visibility = View.GONE
                mainHandler.removeCallbacks(autoHideHudTask)
                mainHandler.postDelayed(autoHideHudTask, 5000L)
            }
        } else if (streamWarningShown) {
            streamWarningShown = false
            mainHandler.post {
                tvStreamBanner.visibility = View.GONE
            }
        }
    }

    private fun stopPairingServer() {
        pairingRunning.set(false)
        try {
            pairingSocket?.close()
        } catch (_: Exception) {
        }
        pairingSocket = null
        val thread = pairingThread
        pairingThread = null
        thread?.interrupt()
        if (thread != null && thread !== Thread.currentThread()) {
            try {
                thread.join(300L)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
    }

    private fun updateSurfaceAspectRatio(videoW: Int, videoH: Int) {
        if (videoW <= 0 || videoH <= 0) return
        videoWidth = videoW
        videoHeight = videoH
        hasVideoDimensions = true
        val parent = surfaceView.parent as? View ?: return
        val parentW = parent.width
        val parentH = parent.height
        if (parentW <= 0 || parentH <= 0) return

        val parentRatio = parentW.toDouble() / parentH.toDouble()
        val videoRatio = videoW.toDouble() / videoH.toDouble()
        val targetW: Int
        val targetH: Int
        if (videoRatio > parentRatio) {
            targetW = parentW
            targetH = (parentW / videoRatio).toInt().coerceAtLeast(1)
        } else {
            targetH = parentH
            targetW = (parentH * videoRatio).toInt().coerceAtLeast(1)
        }
        val lp = (surfaceView.layoutParams as? FrameLayout.LayoutParams)
            ?: FrameLayout.LayoutParams(targetW, targetH, Gravity.CENTER)
        if (lp.width != targetW || lp.height != targetH || lp.gravity != Gravity.CENTER) {
            lp.width = targetW
            lp.height = targetH
            lp.gravity = Gravity.CENTER
            surfaceView.layoutParams = lp
        }
        val laserLp = (laserPointerView.layoutParams as? FrameLayout.LayoutParams)
            ?: FrameLayout.LayoutParams(targetW, targetH, Gravity.CENTER)
        if (laserLp.width != targetW || laserLp.height != targetH || laserLp.gravity != Gravity.CENTER) {
            laserLp.width = targetW
            laserLp.height = targetH
            laserLp.gravity = Gravity.CENTER
            laserPointerView.layoutParams = laserLp
        }
    }

    private fun startAuthenticatedMediaPipeline(
        surface: Surface,
        keys: PairingAuth.DirectionalKeys,
        peerEndpoint: String,
        useHevc: Boolean
    ) {
        try {
            synchronized(pipelineLock) {
                if (!activityActive.get() || !surface.isValid) return
                val dec = LowLatencyDecoder(surface, 1920, 1080, initialUseHevc = useHevc)
                val aud = AudioReceiver()
                dec.onVideoSizeChanged = { w, h ->
                    mainHandler.post { updateSurfaceAspectRatio(w, h) }
                }
                dec.onFrameRendered = { ptsUs ->
                    aud.updateVideoPlaybackClock(ptsUs)
                }
                try {
                    dec.start()
                    aud.start()
                } catch (e: Exception) {
                    dec.stopAndRelease()
                    aud.stopAndRelease()
                    mainHandler.post {
                        tvStatusTitle.text = "Decoder init error: ${e.message ?: "failed"}"
                    }
                    return
                }
                val eng = NativeEngine(keys.txKey, keys.rxKey, keys.txPrefix, keys.rxPrefix)
                if (!eng.isReady()) {
                    eng.stop()
                    dec.stopAndRelease()
                    aud.stopAndRelease()
                    val errMsg = eng.getInitError() ?: "Encrypted native transport unavailable"
                    mainHandler.post {
                        tvStatusTitle.text = errMsg
                    }
                    return
                }

                verifiedPeerEndpoint = peerEndpoint
                val nowMs = monotonicMs()
                lastVideoFrameRxMs = nowMs
                lastPacketRxMs = nowMs
                lastPacketsRxCount = 0L
                streamWarningShown = false
                val started = eng.start(
                    "0.0.0.0:${DiscoveryManager.DEFAULT_PORT}",
                    peerEndpoint,
                    object : NativeEngine.FrameListener {
                        override fun onNativeDirectFrame(
                            data: ByteBuffer,
                            len: Int,
                            flags: Int,
                            timestampUs: Long
                        ) {
                            onVideoFrameArrived()
                            dec.submitFrame(data, len, flags, timestampUs)
                        }

                        override fun onNativeFrame(data: ByteArray, flags: Int, timestampUs: Long) {
                            onVideoFrameArrived()
                            dec.submitFrame(data, flags, timestampUs)
                        }

                        override fun onAudioDirectFrame(
                            data: ByteBuffer,
                            len: Int,
                            flags: Int,
                            timestampUs: Long
                        ) {
                            aud.submitFrame(data, len, flags, timestampUs)
                        }

                        override fun onAudioFrame(data: ByteArray, flags: Int, timestampUs: Long) {
                            aud.submitFrame(data, flags, timestampUs)
                        }

                        override fun onInputEvent(action: Int, normX: Int, normY: Int) {
                            mainHandler.post {
                                laserPointerView.onPointerEvent(action, normX, normY)
                            }
                        }

                        override fun onTransportError(reason: String) {
                            mainHandler.post {
                                tvStatusTitle.text = reason
                                resetSession()
                            }
                        }
                    }
                )

                if (!started) {
                    eng.stop()
                    dec.stopAndRelease()
                    aud.stopAndRelease()
                    verifiedPeerEndpoint = null
                    mainHandler.post {
                        tvStatusTitle.text = "Failed to start encrypted receiver"
                    }
                    return
                }

                decoder = dec
                audioReceiver = aud
                engine = eng
            }
        } finally {
            keys.zeroizeAll()
        }
    }

    private fun teardownMediaAndTransport() {
        stopPairingServer()
        synchronized(pipelineLock) {
            streamingActive = false
            streamWarningShown = false
            verifiedPeerEndpoint = null
            engine?.stop()
            engine = null
            decoder?.stopAndRelease()
            decoder = null
            audioReceiver?.stopAndRelease()
            audioReceiver = null
            mainHandler.post {
                if (::laserPointerView.isInitialized) {
                    laserPointerView.clearPointer()
                }
            }
        }
    }

    private fun updateHud() {
        val snap = engine?.getTelemetry() ?: return
        val dec = decoder ?: return
        val now = monotonicMs()
        val elapsedSec = ((now - lastStatsTimeMs).coerceAtLeast(1L)) / 1000.0
        val framesDelta = dec.decodedFrameCount - lastFrameCount
        lastFrameCount = dec.decodedFrameCount
        lastStatsTimeMs = now
        val fps = (framesDelta / elapsedSec).toInt()
        val lossPct = if (snap.packetsRx > 0) {
            (snap.droppedFrames * 100.0 / (dec.decodedFrameCount + snap.droppedFrames).coerceAtLeast(1L))
        } else {
            0.0
        }

        tvTelemetryHud.text = String.format(
            Locale.US,
            "RTT: %.1f ms | Loss: %.1f%% | FPS: %d | FEC: %d | %s",
            snap.rttMs,
            lossPct,
            fps,
            snap.fecRepairs,
            dec.modeLabel
        )
    }

    private fun monotonicMs(): Long = System.nanoTime() / 1_000_000L

    companion object {
        private const val ACK_NACK_INTERVAL_MS = 250L
        private const val WATCHDOG_TICK_MS = 500L
        private const val STREAM_WARN_MS = 2_500L
        private const val STREAM_RESET_MS = 30_000L
        private const val LOCKOUT_UI_THROTTLE_MS = 1_000L
    }
}
