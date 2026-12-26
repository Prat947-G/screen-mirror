package com.screenmirror.receiver

import android.app.Activity
import android.content.Context
import android.graphics.Bitmap
import android.media.AudioManager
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
import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.util.Locale
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.roundToInt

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
    private var pairingTcpSocket: ServerSocket? = null
    private var pairingThread: Thread? = null
    private var pairingTcpThread: Thread? = null

    @Volatile
    private var engine: NativeEngine? = null
    @Volatile
    private var decoder: LowLatencyDecoder? = null
    @Volatile
    private var audioReceiver: AudioReceiver? = null
    private var hudVisible = false
    private var fitMode = true
    private var tvVolume = 0.7f
    private var preMuteVolume = 0.7f
    private var includePinInQr = true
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
    private var volumeHudUntilMs = 0L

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
        volumeControlStream = AudioManager.STREAM_MUSIC
        tvVolume = getSharedPreferences(PREFS_TV_RECEIVER, Context.MODE_PRIVATE)
            .getFloat(KEY_TV_VOLUME, 0.7f)
            .coerceIn(0f, 1f)
        if (tvVolume > 0f) {
            preMuteVolume = tvVolume
        }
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
        surfaceView.setOnLongClickListener {
            if (streamingActive) {
                toggleFitMode()
                true
            } else {
                false
            }
        }
        (surfaceView.parent as? View)?.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ ->
            if (hasVideoDimensions) {
                updateSurfaceAspectRatio(videoWidth, videoHeight)
            }
        }

        findViewById<Button>(R.id.btnRotatePin).apply {
            setOnClickListener { rotatePinAndAdvertise() }
            requestFocus()
        }
        syncQrPinButtonLabel()
        btnToggleQrPin.setOnClickListener {
            includePinInQr = !includePinInQr
            syncQrPinButtonLabel()
            refreshPairingCard(currentPin)
        }
        findViewById<Button>(R.id.btnToggleHud).setOnClickListener {
            toggleHud()
        }
        findViewById<Button>(R.id.btnDisconnectTv).setOnClickListener {
            resetSession()
        }

        Thread({
            try {
                PairingAuth.prewarm()
                tvCodecCaps
            } catch (_: Throwable) {
            }
        }, "sm-tv-prewarm").start()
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
        ivPairingQr.setImageBitmap(null)
        currentQrBitmap?.let {
            if (!it.isRecycled) it.recycle()
        }
        currentQrBitmap = null
        lastQrPayload = null
    }

    override fun onDestroy() {
        surfaceView.holder.removeCallback(this)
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
        if ((keyCode == KeyEvent.KEYCODE_DPAD_CENTER || keyCode == KeyEvent.KEYCODE_ENTER)
            && streamingActive
            && pairingOverlay.visibility != View.VISIBLE
        ) {
            toggleFitMode()
            return true
        }
        if (keyCode == KeyEvent.KEYCODE_BACK && streamingActive) {
            if (pairingOverlay.visibility == View.VISIBLE) {
                pairingOverlay.visibility = View.GONE
            } else {
                pairingOverlay.visibility = View.VISIBLE
                findViewById<Button>(R.id.btnDisconnectTv).requestFocus()
            }
            return true
        }
        if (streamingActive && pairingOverlay.visibility != View.VISIBLE) {
            when (keyCode) {
                KeyEvent.KEYCODE_VOLUME_UP,
                KeyEvent.KEYCODE_DPAD_UP -> {
                    applyTvVolume(tvVolume + 0.1f)
                    return true
                }
                KeyEvent.KEYCODE_VOLUME_DOWN,
                KeyEvent.KEYCODE_DPAD_DOWN -> {
                    applyTvVolume(tvVolume - 0.1f)
                    return true
                }
                KeyEvent.KEYCODE_VOLUME_MUTE,
                KeyEvent.KEYCODE_MUTE -> {
                    if (tvVolume > 0f) {
                        preMuteVolume = tvVolume
                        applyTvVolume(0f)
                    } else {
                        applyTvVolume(if (preMuteVolume > 0f) preMuteVolume else 0.7f)
                    }
                    return true
                }
            }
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

    private fun syncQrPinButtonLabel() {
        btnToggleQrPin.setText(
            if (includePinInQr) R.string.tv_qr_with_pin else R.string.tv_qr_ip_only
        )
    }

    private fun applyTvVolume(newVolume: Float) {
        val rounded = ((newVolume.coerceIn(0f, 1f) * 10f).roundToInt() / 10f)
        tvVolume = rounded
        if (rounded > 0f) {
            preMuteVolume = rounded
        }
        audioReceiver?.setVolume(rounded)
        getSharedPreferences(PREFS_TV_RECEIVER, Context.MODE_PRIVATE)
            .edit()
            .putFloat(KEY_TV_VOLUME, rounded)
            .apply()
        val pct = (rounded * 100f).roundToInt()
        volumeHudUntilMs = monotonicMs() + 2500L
        tvTelemetryHud.text = "Volume: $pct%"
        tvTelemetryHud.visibility = View.VISIBLE
        mainHandler.removeCallbacks(autoHideHudTask)
        mainHandler.postDelayed(autoHideHudTask, 2500L)
    }

    private fun toggleHud() {
        hudVisible = !hudVisible
        tvTelemetryHud.visibility = if (hudVisible) View.VISIBLE else View.GONE
        if (hudVisible && streamingActive) {
            mainHandler.removeCallbacks(autoHideHudTask)
            mainHandler.postDelayed(autoHideHudTask, 5000L)
        }
    }

    private fun toggleFitMode() {
        fitMode = !fitMode
        if (hasVideoDimensions) {
            updateSurfaceAspectRatio(videoWidth, videoHeight)
        }
        hudVisible = true
        tvTelemetryHud.visibility = View.VISIBLE
        updateHud()
        mainHandler.removeCallbacks(autoHideHudTask)
        mainHandler.postDelayed(autoHideHudTask, 5000L)
    }

    private fun resetSession() {
        streamingActive = false
        streamWarningShown = false
        hasVideoDimensions = false
        fitMode = true
        hudVisible = false
        mainHandler.removeCallbacks(autoHideHudTask)
        tvTelemetryHud.visibility = View.GONE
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
        val handoffClaimed = AtomicBoolean(false)
        val tcpSemaphore = Semaphore(MAX_TCP_PAIR_HANDLERS)

        mainHandler.post {
            tvStatusTitle.text = "Ready to Pair (UDP+TCP:${DiscoveryManager.DEFAULT_PORT})"
        }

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
                    } catch (_: Throwable) {
                        continue
                    }

                    val senderIp = DiscoveryManager.normalizeLanIpv4(dgram.address?.hostAddress) ?: continue
                    val peerKey = "$senderIp:${dgram.port}"
                    val senderSockAddr = InetSocketAddress(dgram.address, dgram.port)

                    val won = processPairingPacket(
                        pkt = pkt,
                        peerKey = peerKey,
                        mediaPeerEndpoint = peerKey,
                        surface = surface,
                        handoffClaimed = handoffClaimed,
                        sendBytes = { replyBytes ->
                            sock.send(DatagramPacket(replyBytes, replyBytes.size, senderSockAddr))
                        }
                    )
                    if (won) return@Thread
                }
            } catch (t: Throwable) {
                if (pairingRunning.get()) {
                    mainHandler.post {
                        tvStatusTitle.text = "UDP pairing error: ${t.javaClass.simpleName}: ${t.message ?: "bind failed"}"
                    }
                }
            } finally {
                try {
                    sock?.close()
                } catch (_: Throwable) {
                }
                if (pairingSocket === sock) {
                    pairingSocket = null
                }
            }
        }, "sm-tv-pair-udp").apply { start() }

        pairingTcpThread = Thread({
            var srvSock: ServerSocket? = null
            try {
                srvSock = ServerSocket().apply {
                    reuseAddress = true
                    soTimeout = 250
                    bind(InetSocketAddress(DiscoveryManager.DEFAULT_PORT))
                }
                pairingTcpSocket = srvSock

                while (pairingRunning.get()) {
                    val client = try {
                        srvSock.accept()
                    } catch (_: Exception) {
                        continue
                    }
                    if (!tcpSemaphore.tryAcquire()) {
                        closeQuietly(client)
                        continue
                    }
                    try {
                        Thread({
                            try {
                                handleTcpPairingClient(client, surface, handoffClaimed)
                            } finally {
                                tcpSemaphore.release()
                            }
                        }, "sm-tv-pair-tcp-client").start()
                    } catch (_: Throwable) {
                        tcpSemaphore.release()
                        closeQuietly(client)
                    }
                }
            } catch (t: Throwable) {
                if (pairingRunning.get()) {
                    mainHandler.post {
                        tvStatusTitle.text = "TCP pairing error: ${t.javaClass.simpleName}: ${t.message ?: "bind failed"}"
                    }
                }
            } finally {
                try {
                    srvSock?.close()
                } catch (_: Throwable) {
                }
                if (pairingTcpSocket === srvSock) {
                    pairingTcpSocket = null
                }
            }
        }, "sm-tv-pair-tcp").apply { start() }
    }

    private fun handleTcpPairingClient(
        client: Socket,
        surface: Surface,
        handoffClaimed: AtomicBoolean
    ) {
        try {
            client.tcpNoDelay = true
            val deadlineNs = System.nanoTime() + TCP_PAIR_MAX_WALL_MS * 1_000_000L
            val rawHost = client.inetAddress?.hostAddress
            val isDebug = (applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0
            val senderIp = DiscoveryManager.normalizeLanIpv4(rawHost)
                ?: if (isDebug && (rawHost == "127.0.0.1" || rawHost == "::ffff:127.0.0.1")) "127.0.0.1" else null
            if (senderIp == null) {
                mainHandler.post {
                    if (pairingRunning.get()) {
                        tvStatusTitle.text = "Rejected TCP IP: ${rawHost ?: "null"}"
                    }
                }
                return
            }
            val peerKey = "$senderIp:${client.port}"
            val mediaPeerEndpoint = "$senderIp:0"
            val dis = DataInputStream(BufferedInputStream(client.getInputStream(), 2048))
            val dos = DataOutputStream(client.getOutputStream())

            var framesRead = 0
            while (pairingRunning.get() && !handoffClaimed.get() && framesRead < MAX_FRAMES_PER_TCP_CONN) {
                val remainingMs = (deadlineNs - System.nanoTime()) / 1_000_000L
                if (remainingMs <= 0L) break
                client.soTimeout = remainingMs
                    .coerceAtMost(TCP_PAIR_SO_TIMEOUT_MS.toLong())
                    .toInt()
                    .coerceAtLeast(1)
                val frameLen = dis.readUnsignedShort()
                if (frameLen !in 1..TCP_PAIR_MAX_FRAME_BYTES) break
                val raw = ByteArray(frameLen)
                dis.readFully(raw)
                framesRead++
                val pkt = try {
                    WirePacket.decode(raw, 0, raw.size)
                } catch (_: Throwable) {
                    break
                }
                val won = processPairingPacket(
                    pkt = pkt,
                    peerKey = peerKey,
                    mediaPeerEndpoint = mediaPeerEndpoint,
                    surface = surface,
                    handoffClaimed = handoffClaimed,
                    sendBytes = { replyBytes ->
                        if (replyBytes.size <= TCP_PAIR_MAX_FRAME_BYTES) {
                            dos.writeShort(replyBytes.size)
                            dos.write(replyBytes)
                            dos.flush()
                        }
                    }
                )
                if (won) return
            }
        } catch (t: Throwable) {
            if (t !is java.io.EOFException && t !is java.net.SocketTimeoutException && pairingRunning.get()) {
                mainHandler.post {
                    if (pairingRunning.get()) {
                        tvStatusTitle.text = "TCP err: ${t.javaClass.simpleName}: ${t.message ?: ""}"
                    }
                }
            }
        } finally {
            closeQuietly(client)
        }
    }

    private fun closeQuietly(socket: Socket?) {
        try {
            socket?.close()
        } catch (_: Throwable) {
        }
    }

    /**
     * Processes one decoded pairing packet from either UDP or TCP transport.
     * Returns {@code true} if this call claimed the single-winner session handoff.
     */
    private fun processPairingPacket(
        pkt: WirePacket,
        peerKey: String,
        mediaPeerEndpoint: String,
        surface: Surface,
        handoffClaimed: AtomicBoolean,
        sendBytes: (ByteArray) -> Unit
    ): Boolean {
        if (!pairingRunning.get() || handoffClaimed.get()) return false
        when (pkt.type) {
            WirePacket.TYPE_AUTH_HELLO -> {
                mainHandler.post {
                    if (pairingRunning.get()) {
                        tvStatusTitle.text = "Pairing: HELLO received..."
                    }
                }
                if (pairingAuth.isLockedOutForPeer(peerKey)) {
                    val remSec = ((pairingAuth.remainingLockoutMsForPeer(peerKey) + 999L) / 1000L)
                        .coerceAtLeast(1L)
                    sendAuthLockedReply(pkt.seqNum, remSec, sendBytes)
                    postLockoutUiThrottled(remSec)
                    return false
                }
                val challenge = pairingAuth.handleAuthHello(peerKey, pkt.payload, tvCodecCaps) ?: return false
                val reply = WirePacket(
                    WirePacket.TYPE_AUTH_CHALLENGE,
                    0, 0, pkt.seqNum, 0L, 0, 1, 0L, 0, challenge
                ).encode()
                sendBytes(reply)
            }

            WirePacket.TYPE_AUTH_OK -> {
                if ((pkt.flags and PairingAuth.AUTH_ROLE_CLIENT_PROOF) == 0) return false
                val result = pairingAuth.handleClientAuthProof(peerKey, pkt.payload)
                if (result == null) {
                    val locked = pairingAuth.isLockedOutForPeer(peerKey)
                    if (locked) {
                        val remSec = ((pairingAuth.remainingLockoutMsForPeer(peerKey) + 999L) / 1000L)
                            .coerceAtLeast(1L)
                        sendAuthLockedReply(pkt.seqNum, remSec, sendBytes)
                        postLockoutUiThrottled(remSec)
                    } else {
                        mainHandler.post {
                            tvStatusTitle.text = "PIN verification failed"
                        }
                    }
                    return false
                }

                if (!handoffClaimed.compareAndSet(false, true)) {
                    result.keys.zeroizeAll()
                    return false
                }

                val serverOk = WirePacket(
                    WirePacket.TYPE_AUTH_OK,
                    PairingAuth.AUTH_ROLE_SERVER_OK,
                    0, pkt.seqNum, 0L, 0, 1, 0L, 0, result.serverOkPayload
                ).encode()
                try {
                    sendBytes(serverOk)
                    if (!mediaPeerEndpoint.endsWith(":0")) {
                        Thread.sleep(25L)
                        sendBytes(serverOk)
                    }
                } catch (_: Throwable) {
                }
                pairingRunning.set(false)
                closePairingSockets()

                val pipelineStarted = startAuthenticatedMediaPipeline(
                    surface,
                    result.keys,
                    mediaPeerEndpoint,
                    result.negotiatedCodec == PairingAuth.CODEC_CAP_HEVC
                )
                if (!pipelineStarted) {
                    mainHandler.post {
                        if (activityActive.get() && surface.isValid && engine == null) {
                            startPairingServer(surface)
                        }
                    }
                }
                return true
            }
        }
        return false
    }

    private fun sendAuthLockedReply(
        seqNum: Long,
        remainingSeconds: Long,
        sendBytes: (ByteArray) -> Unit
    ) {
        try {
            val lockedPkt = WirePacket(
                WirePacket.TYPE_AUTH_LOCKED,
                0, 0, seqNum, 0L, 0, 1, 0L, 0,
                WirePacket.encodeAuthLockedPayload(remainingSeconds)
            ).encode()
            sendBytes(lockedPkt)
        } catch (_: Throwable) {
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
                hudVisible = true
                tvTelemetryHud.visibility = View.VISIBLE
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

    private fun closePairingSockets() {
        try {
            pairingSocket?.close()
        } catch (_: Throwable) {
        }
        pairingSocket = null
        try {
            pairingTcpSocket?.close()
        } catch (_: Throwable) {
        }
        pairingTcpSocket = null
    }

    private fun stopPairingServer() {
        pairingRunning.set(false)
        closePairingSockets()
        val udpT = pairingThread
        pairingThread = null
        val tcpT = pairingTcpThread
        pairingTcpThread = null
        udpT?.interrupt()
        tcpT?.interrupt()
        if (udpT != null && udpT !== Thread.currentThread()) {
            try {
                udpT.join(300L)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
        if (tcpT != null && tcpT !== Thread.currentThread()) {
            try {
                tcpT.join(300L)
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

        val scale = if (fitMode) {
            minOf(parentW.toDouble() / videoW.toDouble(), parentH.toDouble() / videoH.toDouble())
        } else {
            maxOf(parentW.toDouble() / videoW.toDouble(), parentH.toDouble() / videoH.toDouble())
        }
        val targetW = (videoW * scale).toInt().coerceAtLeast(1)
        val targetH = (videoH * scale).toInt().coerceAtLeast(1)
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
    ): Boolean {
        try {
            synchronized(pipelineLock) {
                if (!activityActive.get() || !surface.isValid) return false
                val dec = LowLatencyDecoder(surface, 1920, 1080, initialUseHevc = useHevc)
                val aud = AudioReceiver().apply {
                    setVolume(tvVolume)
                }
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
                    return false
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
                    return false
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

                        override fun onVolumeControl(volumePct: Int) {
                            aud.setVolume((volumePct.coerceIn(0, 100)) / 100f)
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
                    return false
                }

                decoder = dec
                audioReceiver = aud
                engine = eng
                // Punch open stateful TV/hotspot UDP firewall immediately toward verified peer
                eng.sendAckNack(0, 0)
                return true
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
            lastFrameCount = 0L
            lastStatsTimeMs = monotonicMs()
            mainHandler.post {
                if (::laserPointerView.isInitialized) {
                    laserPointerView.clearPointer()
                }
            }
        }
    }

    private fun updateHud() {
        if (monotonicMs() < volumeHudUntilMs) return
        val snap = engine?.getTelemetry() ?: return
        val dec = decoder ?: return
        val now = monotonicMs()
        val elapsedSec = ((now - lastStatsTimeMs).coerceAtLeast(1L)) / 1000.0
        val framesDelta = (dec.decodedFrameCount - lastFrameCount).coerceAtLeast(0L)
        lastFrameCount = dec.decodedFrameCount
        lastStatsTimeMs = now
        val fps = (framesDelta / elapsedSec).toInt()
        val lossPct = if (snap.packetsRx > 0) {
            (snap.droppedFrames * 100.0 / (dec.decodedFrameCount + snap.droppedFrames).coerceAtLeast(1L))
        } else {
            0.0
        }

        val fpsLabel = if (streamingActive && fps <= 2) "Idle" else "FPS: $fps"
        val aspectLabel = if (fitMode) "Fit" else "Fill"
        tvTelemetryHud.text = String.format(
            Locale.US,
            "RTT: %.1f ms | Dec: %.1f ms | Loss: %.1f%% | %s | FEC: %d | %s | %s",
            snap.rttMs,
            dec.lastDecodeMs,
            lossPct,
            fpsLabel,
            snap.fecRepairs,
            dec.modeLabel,
            aspectLabel
        )
    }

    private fun monotonicMs(): Long = System.nanoTime() / 1_000_000L

    companion object {
        private const val ACK_NACK_INTERVAL_MS = 250L
        private const val WATCHDOG_TICK_MS = 500L
        private const val STREAM_WARN_MS = 2_500L
        private const val STREAM_RESET_MS = 30_000L
        private const val LOCKOUT_UI_THROTTLE_MS = 1_000L
        private const val MAX_TCP_PAIR_HANDLERS = 4
        private const val MAX_FRAMES_PER_TCP_CONN = 4
        private const val TCP_PAIR_SO_TIMEOUT_MS = 4_000
        private const val TCP_PAIR_MAX_WALL_MS = 8_000L
        private const val TCP_PAIR_MAX_FRAME_BYTES = 1280
        private const val PREFS_TV_RECEIVER = "velicast_tv_prefs"
        private const val KEY_TV_VOLUME = "tv_volume"
    }
}
