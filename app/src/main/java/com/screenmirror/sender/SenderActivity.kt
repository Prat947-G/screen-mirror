package com.screenmirror.sender

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.BroadcastReceiver
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.media.projection.MediaProjectionConfig
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Bundle
import android.view.MotionEvent
import android.view.View
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.SeekBar
import android.widget.TextView
import com.screenmirror.R
import com.screenmirror.discovery.DiscoveryManager
import com.screenmirror.nativecore.NativeEngine
import com.screenmirror.protocol.PairingAuth
import com.screenmirror.protocol.WirePacket
import com.screenmirror.receiver.QrBitmapGenerator
import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Sender Activity: discovers TV receivers (mDNS + Wi-Fi Direct + validated sm:// deep links),
 * prompts for MediaProjection consent FIRST, performs an authenticated P-256 ECDH + PIN
 * mutual handshake, and hands directional AEAD keys off to {@link ScreenCaptureService}.
 */
class SenderActivity : Activity() {

    private lateinit var discovery: DiscoveryManager
    private lateinit var statusText: TextView
    private lateinit var warningBanner: TextView
    private lateinit var telemetryText: TextView
    private lateinit var targetInput: EditText
    private lateinit var pinInput: EditText
    private lateinit var chkSingleAppCast: CheckBox
    private lateinit var chkBrowserTvMode: CheckBox
    private lateinit var browserInfoText: TextView
    private lateinit var ivBrowserQr: ImageView
    private lateinit var laserPointerCard: LinearLayout
    private lateinit var laserPointerPad: View
    private lateinit var btnHideLaser: Button
    private lateinit var btnMuteAudio: Button
    private lateinit var volumeSeekBar: SeekBar
    private lateinit var volumePercentText: TextView
    private lateinit var btnQualityPreset: Button
    private lateinit var btnStartCast: Button
    private lateinit var btnRecordCast: Button
    private lateinit var btnTrustedReconnect: Button
    private lateinit var listAdapter: ArrayAdapter<String>

    private val discoveredReceivers = ArrayList<DiscoveryManager.DiscoveredReceiver>()
    private val pairingInFlight = AtomicBoolean(false)
    private var p2pConnectingMac: String? = null
    private var audioPermissionPromptPending = false
    private var isCasting = false
    private var isMuted = false
    private var audioVolume = 0.7f
    private var isRecording = false
    private var currentPreset = ScreenCaptureService.PRESET_BALANCED
    private var lastSelectedReceiverName: String? = null
    private var lastBrowserQrUrl: String? = null
    private var browserQrBitmap: Bitmap? = null
    private var lastLaserMoveMs = 0L
    private var laserDownTimeMs = 0L
    private var laserDownX = 0f
    private var laserDownY = 0f

    private val serviceStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                ScreenCaptureService.ACTION_STATE_CHANGED -> {
                    val active = intent.getBooleanExtra(ScreenCaptureService.EXTRA_IS_RUNNING, false)
                    val browserUrl = intent.getStringExtra(ScreenCaptureService.EXTRA_BROWSER_URL)
                    val browserPin = intent.getStringExtra(ScreenCaptureService.EXTRA_BROWSER_PIN)
                    val browserErr = intent.getStringExtra(ScreenCaptureService.EXTRA_BROWSER_ERROR)
                    syncCastingUi(active, browserUrl, browserPin, browserErr)
                    if (!active) {
                        if (!browserErr.isNullOrBlank()) {
                            showUserError(browserErr)
                        } else {
                            telemetryText.text = "Stopped"
                        }
                    } else if (!browserUrl.isNullOrBlank() && !browserPin.isNullOrBlank()) {
                        statusText.text = "Browser TV ready — open $browserUrl on TV"
                    }
                }
                ScreenCaptureService.ACTION_TELEMETRY -> {
                    if (intent.getBooleanExtra(ScreenCaptureService.EXTRA_BROWSER_MODE, false)
                        && !intent.hasExtra(ScreenCaptureService.EXTRA_RTT_MS)
                    ) {
                        val viewers = intent.getIntExtra(ScreenCaptureService.EXTRA_BROWSER_VIEWERS, 0)
                        val bUrl = intent.getStringExtra(ScreenCaptureService.EXTRA_BROWSER_URL)
                        val bErr = intent.getStringExtra(ScreenCaptureService.EXTRA_BROWSER_ERROR)
                        telemetryText.text = "Browser TVs: $viewers | ${bUrl ?: (bErr ?: "Starting...")}"
                        return
                    }
                    val rtt = intent.getDoubleExtra(ScreenCaptureService.EXTRA_RTT_MS, 0.0)
                    val fps = intent.getIntExtra(ScreenCaptureService.EXTRA_FPS, 0)
                    val w = intent.getIntExtra(ScreenCaptureService.EXTRA_WIDTH, 0)
                    val h = intent.getIntExtra(ScreenCaptureService.EXTRA_HEIGHT, 0)
                    val kbps = intent.getIntExtra(ScreenCaptureService.EXTRA_BITRATE_KBPS, 0)
                    val fec = intent.getLongExtra(ScreenCaptureService.EXTRA_FEC_REPAIRS, 0L)
                    val thermal = intent.getIntExtra(ScreenCaptureService.EXTRA_THERMAL_STATUS, 0)
                    val codec = intent.getStringExtra(ScreenCaptureService.EXTRA_CODEC) ?: "H.264"
                    val muted = intent.getBooleanExtra(ScreenCaptureService.EXTRA_MUTED, false)
                    val muteTag = if (muted) " | MUTED" else ""
                    val fpsLabel = if (fps <= 2) "Idle (Static)" else "$fps fps"
                    telemetryText.text = String.format(
                        Locale.US,
                        "RTT: %.1f ms | %dx%d @ %s | %d kbps | %s | FEC: %d | Thermal: %d%s",
                        rtt, w, h, fpsLabel, kbps, codec, fec, thermal, muteTag
                    )
                }
            }
        }
    }

    private class AuthLockedException(val remainingSeconds: Long) : RuntimeException()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_sender)

        discovery = DiscoveryManager(this)
        statusText = findViewById(R.id.senderDiscoveryStatus)
        warningBanner = findViewById(R.id.senderWarningBanner)
        telemetryText = findViewById(R.id.senderTelemetryText)
        targetInput = findViewById(R.id.inputTargetUri)
        pinInput = findViewById(R.id.inputPin)
        chkSingleAppCast = findViewById(R.id.chkSingleAppCast)
        chkBrowserTvMode = findViewById(R.id.chkBrowserTvMode)
        browserInfoText = findViewById(R.id.senderBrowserInfoText)
        ivBrowserQr = findViewById(R.id.ivBrowserQr)
        laserPointerCard = findViewById(R.id.laserPointerCard)
        laserPointerPad = findViewById(R.id.laserPointerPad)
        btnHideLaser = findViewById(R.id.btnHideLaser)
        btnMuteAudio = findViewById(R.id.btnMuteAudio)
        volumeSeekBar = findViewById(R.id.volumeSeekBar)
        volumePercentText = findViewById(R.id.volumePercentText)
        btnQualityPreset = findViewById(R.id.btnQualityPreset)
        btnStartCast = findViewById(R.id.btnStartCast)
        btnRecordCast = findViewById(R.id.btnRecordCast)
        btnTrustedReconnect = findViewById(R.id.btnTrustedReconnect)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            chkSingleAppCast.visibility = View.VISIBLE
        }
        setupLaserPointerPad()
        updatePresetButtonUi()
        refreshTrustedDeviceUi(autoFillTarget = true)

        btnTrustedReconnect.setOnClickListener {
            val prefs = getSharedPreferences(PREFS_TRUSTED_DEVICES, Context.MODE_PRIVATE)
            val savedEndpoint = prefs.getString(KEY_TRUSTED_ENDPOINT, null) ?: return@setOnClickListener
            val savedName = prefs.getString(KEY_TRUSTED_NAME, null)
            lastSelectedReceiverName = savedName
            targetInput.setText(savedEndpoint)
            val pin = pinInput.text.toString().trim()
            if (PairingAuth.isValidPinFormat(pin) && !isCasting && !pairingInFlight.get()) {
                requestScreenCaptureConsent()
            } else {
                pinInput.requestFocus()
                statusText.text = "Loaded trusted TV (${savedName ?: savedEndpoint}). Enter TV PIN and tap Start Mirroring."
            }
        }

        val listView = findViewById<ListView>(R.id.receiverListView)
        listAdapter = ArrayAdapter(this, android.R.layout.simple_list_item_1, ArrayList())
        listView.adapter = listAdapter
        listView.setOnItemClickListener { _, _, position, _ ->
            val picked = discoveredReceivers.getOrNull(position) ?: return@setOnItemClickListener
            if (picked.isP2pPending()) {
                val mac = picked.p2pDeviceAddress ?: return@setOnItemClickListener
                if (p2pConnectingMac != null) {
                    statusText.text = "Wi-Fi Direct connection already in progress..."
                    return@setOnItemClickListener
                }
                p2pConnectingMac = mac
                statusText.text = "Wi-Fi Direct: negotiating group owner with ${picked.name}..."
                telemetryText.text = "Waiting for Wi-Fi Direct group formation..."
                discovery.connectWifiDirectPeer(
                    mac,
                    onConnected = { resolved ->
                        runOnUiThread {
                            p2pConnectingMac = null
                            lastSelectedReceiverName = picked.name
                            targetInput.setText(resolved.asEndpoint())
                            statusText.text = "Wi-Fi Direct Group Owner connected: ${resolved.asEndpoint()}"
                            telemetryText.text = "P2P Group Owner ready (${resolved.asEndpoint()}). Enter TV PIN and tap Start Mirroring."
                        }
                    },
                    onFailure = { reason ->
                        runOnUiThread {
                            p2pConnectingMac = null
                            statusText.text = "Wi-Fi Direct failed: $reason"
                            telemetryText.text = "P2P connection failed ($reason). Retry scan or enter TV IP manually."
                        }
                    }
                )
                return@setOnItemClickListener
            }
            lastSelectedReceiverName = picked.name
            targetInput.setText(picked.asEndpoint())
            if (!picked.pinHint.isNullOrBlank() && PairingAuth.isValidPinFormat(picked.pinHint)) {
                pinInput.setText(picked.pinHint)
            }
        }

        findViewById<Button>(R.id.btnScanReceivers).setOnClickListener {
            scanReceivers()
        }
        findViewById<Button>(R.id.btnScanQr).setOnClickListener {
            launchQrScanner()
        }
        btnMuteAudio.setOnClickListener {
            isMuted = !isMuted
            if (!isMuted && volumeSeekBar.progress == 0) {
                volumeSeekBar.progress = 50
                audioVolume = 0.5f
                volumePercentText.text = "50%"
                if (isCasting) {
                    startService(Intent(this, ScreenCaptureService::class.java).apply {
                        action = ScreenCaptureService.ACTION_SET_VOLUME
                        putExtra(ScreenCaptureService.EXTRA_VOLUME, audioVolume)
                    })
                }
            }
            updateMuteButtonUi()
            if (isCasting) {
                startService(Intent(this, ScreenCaptureService::class.java).apply {
                    action = ScreenCaptureService.ACTION_SET_MUTED
                    putExtra(ScreenCaptureService.EXTRA_MUTED, isMuted)
                })
            }
        }
        volumeSeekBar.progress = 70
        volumePercentText.text = "70%"
        volumeSeekBar.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(seekBar: SeekBar?, progress: Int, fromUser: Boolean) {
                audioVolume = (progress / 100f).coerceIn(0f, 1f)
                volumePercentText.text = "$progress%"
                if (fromUser && isCasting) {
                    startService(Intent(this@SenderActivity, ScreenCaptureService::class.java).apply {
                        action = ScreenCaptureService.ACTION_SET_VOLUME
                        putExtra(ScreenCaptureService.EXTRA_VOLUME, audioVolume)
                    })
                }
            }

            override fun onStartTrackingTouch(seekBar: SeekBar?) {}
            override fun onStopTrackingTouch(seekBar: SeekBar?) {}
        })
        btnQualityPreset.setOnClickListener {
            currentPreset = when (currentPreset) {
                ScreenCaptureService.PRESET_HIGH_QUALITY,
                ScreenCaptureService.PRESET_AUTO_1080P -> ScreenCaptureService.PRESET_SHARP_TEXT
                ScreenCaptureService.PRESET_SHARP_TEXT -> ScreenCaptureService.PRESET_BALANCED
                ScreenCaptureService.PRESET_BALANCED,
                ScreenCaptureService.PRESET_BALANCED_720P -> ScreenCaptureService.PRESET_LOW_LATENCY
                ScreenCaptureService.PRESET_LOW_LATENCY -> ScreenCaptureService.PRESET_CHEAP_TV_540P
                else -> ScreenCaptureService.PRESET_HIGH_QUALITY
            }
            updatePresetButtonUi()
            if (isCasting) {
                startService(Intent(this, ScreenCaptureService::class.java).apply {
                    action = ScreenCaptureService.ACTION_SET_PRESET
                    putExtra(ScreenCaptureService.EXTRA_PRESET, currentPreset)
                })
            }
        }

        btnStartCast.setOnClickListener {
            if (isCasting) {
                stopCasting()
            } else if (!pairingInFlight.get()) {
                requestScreenCaptureConsent()
            }
        }
        btnRecordCast.setOnClickListener {
            isRecording = !isRecording
            updateRecordButtonUi()
            if (isCasting) {
                startService(Intent(this, ScreenCaptureService::class.java).apply {
                    action = ScreenCaptureService.ACTION_SET_RECORDING
                    putExtra(ScreenCaptureService.EXTRA_RECORDING, isRecording)
                })
            }
        }

        Thread({
            try {
                PairingAuth.prewarm()
                ScreenCaptureService.supportsHardwareHevcEncoder()
            } catch (_: Throwable) {
            }
        }, "sm-sender-prewarm").start()

        handleDeepLinkIntent(intent)
        requestRuntimePermissions()
    }

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        handleDeepLinkIntent(intent)
    }

    override fun onStart() {
        super.onStart()
        val filter = IntentFilter().apply {
            addAction(ScreenCaptureService.ACTION_STATE_CHANGED)
            addAction(ScreenCaptureService.ACTION_TELEMETRY)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(serviceStateReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(serviceStateReceiver, filter)
        }
        syncCastingUi(
            ScreenCaptureService.isRunning,
            ScreenCaptureService.currentBrowserUrl,
            ScreenCaptureService.currentBrowserPin,
            ScreenCaptureService.currentBrowserError
        )
        if (ScreenCaptureService.isRunning) {
            isMuted = ScreenCaptureService.currentMuted
            audioVolume = ScreenCaptureService.currentVolume
            val volPct = (audioVolume * 100f).toInt().coerceIn(0, 100)
            volumeSeekBar.progress = volPct
            volumePercentText.text = "$volPct%"
            currentPreset = ScreenCaptureService.currentPreset
            isRecording = ScreenCaptureService.currentRecording
            updateMuteButtonUi()
            updatePresetButtonUi()
            updateRecordButtonUi()
        }
        if (!audioPermissionPromptPending) {
            updateAudioPermissionBanner()
        }
        scanReceivers()
    }

    override fun onStop() {
        super.onStop()
        try {
            unregisterReceiver(serviceStateReceiver)
        } catch (_: IllegalArgumentException) {
        }
        discovery.stopDiscovery()
    }

    private fun showUserError(message: String) {
        statusText.text = message
        telemetryText.text = message
    }

    private fun updateMuteButtonUi() {
        btnMuteAudio.setText(if (isMuted) R.string.sender_unmute_audio else R.string.sender_mute_audio)
    }

    private fun updateRecordButtonUi() {
        btnRecordCast.setText(if (isRecording) R.string.sender_stop_record else R.string.sender_record_mp4)
    }

    private fun updatePresetButtonUi() {
        btnQualityPreset.setText(
            when (currentPreset) {
                ScreenCaptureService.PRESET_HIGH_QUALITY -> R.string.sender_preset_high_quality
                ScreenCaptureService.PRESET_SHARP_TEXT -> R.string.sender_preset_sharp_text
                ScreenCaptureService.PRESET_BALANCED,
                ScreenCaptureService.PRESET_BALANCED_720P -> R.string.sender_preset_balanced
                ScreenCaptureService.PRESET_LOW_LATENCY -> R.string.sender_preset_low_latency
                ScreenCaptureService.PRESET_CHEAP_TV_540P -> R.string.sender_preset_cheap_tv
                else -> R.string.sender_preset_auto
            }
        )
    }

    private fun refreshTrustedDeviceUi(autoFillTarget: Boolean = false) {
        val prefs = getSharedPreferences(PREFS_TRUSTED_DEVICES, Context.MODE_PRIVATE)
        val savedEndpoint = prefs.getString(KEY_TRUSTED_ENDPOINT, null)
        val savedName = prefs.getString(KEY_TRUSTED_NAME, null)
        if (savedEndpoint.isNullOrBlank()) {
            btnTrustedReconnect.visibility = View.GONE
            return
        }
        val label = if (!savedName.isNullOrBlank() && savedName != savedEndpoint) {
            "$savedName ($savedEndpoint)"
        } else {
            savedEndpoint
        }
        btnTrustedReconnect.text = getString(R.string.sender_reconnect_trusted, label)
        btnTrustedReconnect.visibility = View.VISIBLE
        if (autoFillTarget && targetInput.text.isNullOrBlank()) {
            targetInput.setText(savedEndpoint)
        }
    }

    private fun saveTrustedDevice(endpoint: String, name: String?) {
        val cleanName = name?.trim()?.takeIf { it.isNotEmpty() }
            ?: discoveredReceivers.firstOrNull { it.asEndpoint() == endpoint }?.name
            ?: endpoint
        getSharedPreferences(PREFS_TRUSTED_DEVICES, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_TRUSTED_ENDPOINT, endpoint)
            .putString(KEY_TRUSTED_NAME, cleanName)
            .apply()
        refreshTrustedDeviceUi(autoFillTarget = false)
    }

    private fun syncCastingUi(
        active: Boolean,
        browserUrl: String? = ScreenCaptureService.currentBrowserUrl,
        browserPin: String? = ScreenCaptureService.currentBrowserPin,
        browserErr: String? = ScreenCaptureService.currentBrowserError
    ) {
        isCasting = active
        if (!active) {
            isRecording = false
        } else {
            isRecording = ScreenCaptureService.currentRecording
        }
        updateRecordButtonUi()
        btnStartCast.isEnabled = true
        btnStartCast.setText(if (active) R.string.sender_stop_cast else R.string.sender_start_cast)
        laserPointerCard.visibility = if (active) View.VISIBLE else View.GONE
        if (active && !browserUrl.isNullOrBlank() && !browserPin.isNullOrBlank()) {
            browserInfoText.text = "Browser TV: $browserUrl\nBrowser PIN: $browserPin"
            browserInfoText.visibility = View.VISIBLE
        } else if (active && !browserErr.isNullOrBlank()) {
            browserInfoText.text = browserErr
            browserInfoText.visibility = View.VISIBLE
        } else {
            browserInfoText.visibility = View.GONE
        }
        if (active && !browserUrl.isNullOrBlank()) {
            if (browserUrl != lastBrowserQrUrl || browserQrBitmap == null || browserQrBitmap?.isRecycled == true) {
                val bmp = QrBitmapGenerator.generateBitmap(browserUrl, 320)
                if (bmp != null) {
                    ivBrowserQr.setImageBitmap(bmp)
                    if (browserQrBitmap != null && browserQrBitmap !== bmp && !browserQrBitmap!!.isRecycled) {
                        browserQrBitmap!!.recycle()
                    }
                    browserQrBitmap = bmp
                    lastBrowserQrUrl = browserUrl
                    ivBrowserQr.visibility = View.VISIBLE
                } else {
                    ivBrowserQr.visibility = View.GONE
                }
            } else {
                ivBrowserQr.visibility = View.VISIBLE
            }
        } else {
            ivBrowserQr.visibility = View.GONE
            ivBrowserQr.setImageBitmap(null)
            browserQrBitmap?.let { if (!it.isRecycled) it.recycle() }
            browserQrBitmap = null
            lastBrowserQrUrl = null
        }
    }

    @SuppressLint("ClickableViewAccessibility")
    private fun setupLaserPointerPad() {
        btnHideLaser.setOnClickListener {
            sendLaserEvent(WirePacket.INPUT_ACTION_HIDE, 0, 0)
        }
        laserPointerPad.setOnTouchListener { v, event ->
            if (!isCasting || v.width <= 0 || v.height <= 0) return@setOnTouchListener false
            val nx = ((event.x / v.width.toFloat()) * 65535f).toInt().coerceIn(0, 65535)
            val ny = ((event.y / v.height.toFloat()) * 65535f).toInt().coerceIn(0, 65535)
            val nowMs = System.nanoTime() / 1_000_000L
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    v.parent?.requestDisallowInterceptTouchEvent(true)
                    laserDownTimeMs = nowMs
                    laserDownX = event.x
                    laserDownY = event.y
                    lastLaserMoveMs = nowMs
                    sendLaserEvent(WirePacket.INPUT_ACTION_MOVE, nx, ny)
                    true
                }
                MotionEvent.ACTION_MOVE -> {
                    if (nowMs - lastLaserMoveMs >= LASER_THROTTLE_MS) {
                        lastLaserMoveMs = nowMs
                        sendLaserEvent(WirePacket.INPUT_ACTION_MOVE, nx, ny)
                    }
                    true
                }
                MotionEvent.ACTION_UP -> {
                    v.parent?.requestDisallowInterceptTouchEvent(false)
                    val dx = event.x - laserDownX
                    val dy = event.y - laserDownY
                    val isTap = (nowMs - laserDownTimeMs) < 240L && (dx * dx + dy * dy) < (28f * 28f)
                    sendLaserEvent(
                        if (isTap) WirePacket.INPUT_ACTION_TAP else WirePacket.INPUT_ACTION_MOVE,
                        nx,
                        ny
                    )
                    true
                }
                MotionEvent.ACTION_CANCEL -> {
                    v.parent?.requestDisallowInterceptTouchEvent(false)
                    sendLaserEvent(WirePacket.INPUT_ACTION_HIDE, 0, 0)
                    true
                }
                else -> false
            }
        }
    }

    private fun sendLaserEvent(action: Int, normX: Int, normY: Int) {
        if (!isCasting) return
        ScreenCaptureService.dispatchInputEvent(action, normX, normY)
    }

    override fun onDestroy() {
        ivBrowserQr.setImageBitmap(null)
        browserQrBitmap?.let { if (!it.isRecycled) it.recycle() }
        browserQrBitmap = null
        lastBrowserQrUrl = null
        discovery.release()
        super.onDestroy()
    }

    private fun handleDeepLinkIntent(intent: Intent?) {
        val rawUri = intent?.dataString ?: return
        val parsed = DiscoveryManager.parseDeepLink(rawUri)
        if (parsed == null) {
            showUserError("Rejected invalid or non-LAN deep link")
            return
        }
        // Populate UI only — never auto-start casting from a deep link without explicit user tap
        targetInput.setText(parsed.asEndpoint())
        if (!parsed.pinHint.isNullOrBlank() && PairingAuth.isValidPinFormat(parsed.pinHint)) {
            pinInput.setText(parsed.pinHint)
        }
        telemetryText.text = "Deep link loaded (${parsed.asEndpoint()}). Verify PIN and tap Start Mirroring."
    }

    private fun scanReceivers() {
        discoveredReceivers.clear()
        listAdapter.clear()
        statusText.text = "Searching for TVs on Wi-Fi..."

        discovery.startDiscovery { rec ->
            runOnUiThread {
                if (discoveredReceivers.none { it.host == rec.host && it.port == rec.port }) {
                    discoveredReceivers.add(rec)
                    listAdapter.add("${rec.name} (${rec.asEndpoint()})")
                    statusText.text = "Found ${discoveredReceivers.size} receiver(s)"
                }
            }
        }

        discovery.startWifiDirectFallback { peers ->
            runOnUiThread {
                for (p in peers) {
                    val alreadyListed = if (p.isP2pPending()) {
                        discoveredReceivers.any { it.p2pDeviceAddress == p.p2pDeviceAddress }
                    } else {
                        discoveredReceivers.any { it.host == p.host && it.port == p.port }
                    }
                    if (!alreadyListed) {
                        discoveredReceivers.add(p)
                        val label = if (p.isP2pPending()) {
                            "${p.name} (Tap to connect P2P)"
                        } else {
                            "${p.name} (${p.asEndpoint()})"
                        }
                        listAdapter.add(label)
                        statusText.text = "Found ${discoveredReceivers.size} receiver(s)"
                    }
                }
            }
        }
    }

    private fun launchQrScanner() {
        val builtInIntent = Intent(this, QrScannerActivity::class.java)
        @Suppress("DEPRECATION")
        startActivityForResult(builtInIntent, REQ_QR_SCAN)
    }

    private fun launchExternalQrScannerFallback() {
        val scanIntent = Intent("com.google.zxing.client.android.SCAN").apply {
            putExtra("SCAN_MODE", "QR_CODE_MODE")
        }
        if (scanIntent.resolveActivity(packageManager) != null) {
            @Suppress("DEPRECATION")
            startActivityForResult(
                Intent.createChooser(scanIntent, getString(R.string.sender_scan_qr)),
                REQ_QR_SCAN_EXTERNAL
            )
            return
        }
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        val clipText = cm?.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()
        val parsed = clipText?.let { DiscoveryManager.parseDeepLink(it) }
        if (parsed != null) {
            targetInput.setText(parsed.asEndpoint())
            if (!parsed.pinHint.isNullOrBlank() && PairingAuth.isValidPinFormat(parsed.pinHint)) {
                pinInput.setText(parsed.pinHint)
            }
            telemetryText.text = "Loaded sm:// link from clipboard (${parsed.asEndpoint()})."
        } else {
            showUserError("Camera permission denied — copy TV sm:// link to clipboard or enter IP:Port & PIN")
        }
    }

    private fun requestScreenCaptureConsent() {
        val browserMode = chkBrowserTvMode.isChecked
        val rawTarget = targetInput.text.toString().trim()
        val pin = pinInput.text.toString().trim()
        val wantsNativePairing = !browserMode || (rawTarget.isNotEmpty() && pin.isNotEmpty())
        if (wantsNativePairing) {
            if (!NativeEngine.isNativeLoaded) {
                showUserError("Encrypted native transport unavailable; cannot start insecure stream")
                return
            }
            val parsed = DiscoveryManager.parseTargetEndpoint(rawTarget, isDebuggable())
            if (parsed == null) {
                showUserError("Enter a valid TV IP:port (or enable Browser TV Mode)")
                return
            }
            if (!PairingAuth.isValidPinFormat(pin)) {
                showUserError("Enter the 6-digit TV PIN shown on your TV")
                return
            }
        }
        val mpm = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
        val captureIntent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val cfg = if (chkSingleAppCast.isChecked) {
                MediaProjectionConfig.createConfigForUserChoice()
            } else {
                MediaProjectionConfig.createConfigForDefaultDisplay()
            }
            mpm.createScreenCaptureIntent(cfg)
        } else {
            mpm.createScreenCaptureIntent()
        }
        @Suppress("DEPRECATION")
        startActivityForResult(captureIntent, REQ_MEDIA_PROJECTION)
    }

    @Deprecated("Required for minimal zero-appcompat Activity")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_QR_SCAN) {
            if (resultCode == QrScannerActivity.RESULT_PERMISSION_DENIED) {
                launchExternalQrScannerFallback()
                return
            }
            if (resultCode != RESULT_OK || data == null) return
            val raw = data.getStringExtra(QrScannerActivity.EXTRA_SCANNED_URI)
                ?: data.getStringExtra("SCAN_RESULT")
                ?: data.dataString
                ?: return
            applyScannedDeepLink(raw)
            return
        }
        if (requestCode == REQ_QR_SCAN_EXTERNAL) {
            if (resultCode != RESULT_OK || data == null) return
            val raw = data.getStringExtra("SCAN_RESULT") ?: data.dataString ?: return
            applyScannedDeepLink(raw)
            return
        }
        if (requestCode != REQ_MEDIA_PROJECTION) return
        if (resultCode != RESULT_OK || data == null) {
            showUserError("Screen capture permission denied")
            return
        }

        val browserMode = chkBrowserTvMode.isChecked
        val rawTarget = targetInput.text.toString().trim()
        val pin = pinInput.text.toString().trim()
        val wantsNativePairing = !browserMode || (rawTarget.isNotEmpty() && pin.isNotEmpty())
        if (!wantsNativePairing && browserMode) {
            startBrowserOnlyService(resultCode, data)
            return
        }

        val parsed = DiscoveryManager.parseTargetEndpoint(rawTarget, isDebuggable())
        if (parsed == null || !PairingAuth.isValidPinFormat(pin)) {
            showUserError("Enter a valid TV IP:port and 6-digit TV PIN")
            return
        }
        if (!pairingInFlight.compareAndSet(false, true)) return
        btnStartCast.isEnabled = false
        statusText.text = "Connecting to TV (${parsed.asEndpoint()})..."
        telemetryText.text = "Connecting to TV (${parsed.asEndpoint()})..."

        Thread({
            performHandshakeAndStart(resultCode, data, parsed, pin, browserMode)
        }, "sm-sender-pair").start()
    }

    private fun applyScannedDeepLink(raw: String) {
        val parsed = DiscoveryManager.parseDeepLink(raw)
        if (parsed == null) {
            showUserError("Rejected invalid or non-LAN scanned QR link")
            return
        }
        targetInput.setText(parsed.asEndpoint())
        val hasValidPin = !parsed.pinHint.isNullOrBlank() && PairingAuth.isValidPinFormat(parsed.pinHint)
        if (hasValidPin) {
            pinInput.setText(parsed.pinHint)
            telemetryText.text = "QR loaded (${parsed.asEndpoint()}). Starting pairing..."
            requestScreenCaptureConsent()
        } else {
            telemetryText.text = "QR loaded (${parsed.asEndpoint()}). Enter 6-digit TV PIN and tap Start Mirroring."
        }
    }

    private fun startBrowserOnlyService(resultCode: Int, data: Intent) {
        val svcIntent = Intent(this, ScreenCaptureService::class.java).apply {
            action = ScreenCaptureService.ACTION_START
            putExtra(ScreenCaptureService.EXTRA_RESULT_CODE, resultCode)
            putExtra(ScreenCaptureService.EXTRA_DATA_INTENT, data)
            putExtra(ScreenCaptureService.EXTRA_BROWSER_MODE, true)
            putExtra(ScreenCaptureService.EXTRA_PRESET, currentPreset)
            putExtra(ScreenCaptureService.EXTRA_MUTED, isMuted)
            putExtra(ScreenCaptureService.EXTRA_VOLUME, audioVolume)
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(svcIntent)
            } else {
                startService(svcIntent)
            }
            syncCastingUi(true)
            statusText.text = "Starting Browser TV Mode..."
            telemetryText.text = "Starting Browser TV Mode..."
        } catch (e: Exception) {
            syncCastingUi(false)
            showUserError(
                "Cannot start mirroring while app is in background (${e.message ?: "start disallowed"})"
            )
        }
    }

    private fun isDebuggable(): Boolean =
        (applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0

    private fun performHandshakeAndStart(
        resultCode: Int,
        data: Intent,
        parsed: DiscoveryManager.DiscoveredReceiver,
        pin: String,
        browserMode: Boolean
    ) {
        var keys: PairingAuth.DirectionalKeys? = null
        val hs = PairingAuth.SenderHandshake(pin)
        try {
            val targetIp = InetAddress.getByName(parsed.host)
            val targetSockAddr = InetSocketAddress(targetIp, parsed.port)
            val offeredCaps: Byte = if (currentPreset == ScreenCaptureService.PRESET_HIGH_QUALITY
                && ScreenCaptureService.supportsHardwareHevcEncoder()
            ) {
                (PairingAuth.CODEC_CAP_H264.toInt() or PairingAuth.CODEC_CAP_HEVC.toInt()).toByte()
            } else {
                PairingAuth.CODEC_CAP_H264
            }
            val helloRaw = WirePacket(
                WirePacket.TYPE_AUTH_HELLO,
                0, 0, 1L, 0L, 0, 1, 0L, 0,
                hs.createHelloPayload(offeredCaps)
            ).encode()

            var localPort = 0
            var udpChallenge: WirePacket? = null
            DatagramSocket(0).use { sock ->
                if (parsed.host != "127.0.0.1") discovery.bindSocketToLan(sock)
                localPort = sock.localPort
                sock.soTimeout = UDP_HELLO_RETRY_MS
                sock.send(DatagramPacket(helloRaw, helloRaw.size, targetSockAddr))
                udpChallenge = receiveAuthPacket(sock, targetIp, parsed.port, WirePacket.TYPE_AUTH_CHALLENGE, UDP_HELLO_RETRY_MS.toLong())

                if (udpChallenge != null) {
                    sock.soTimeout = HANDSHAKE_TIMEOUT_MS.toInt()
                    val clientAuth = hs.processChallengeAndCreateAuth(pin, udpChallenge!!.payload)
                    val authOkRaw = WirePacket(
                        WirePacket.TYPE_AUTH_OK,
                        PairingAuth.AUTH_ROLE_CLIENT_PROOF,
                        0, 2L, 0L, 0, 1, 0L, 0,
                        clientAuth
                    ).encode()
                    sock.send(DatagramPacket(authOkRaw, authOkRaw.size, targetSockAddr))

                    val serverOkPkt = receiveAuthPacket(sock, targetIp, parsed.port, WirePacket.TYPE_AUTH_OK, HANDSHAKE_TIMEOUT_MS)
                        ?: throw IllegalStateException("Receiver rejected PIN or timed out")
                    if ((serverOkPkt.flags and PairingAuth.AUTH_ROLE_SERVER_OK) == 0) {
                        throw IllegalStateException("Invalid server confirmation role")
                    }
                    keys = hs.verifyServerOkAndFinish(serverOkPkt.payload)
                        ?: throw IllegalStateException("Mutual HMAC verification failed")
                }
            }

            if (udpChallenge == null) {
                // Automatic TCP 53515 fallback when UDP challenge is blocked/dropped
                keys = performTcpPairingFallback(targetSockAddr, hs, pin, helloRaw)
            }

            val derived = keys!!
            val handoffId = SessionKeyHandoff.put(parsed.asEndpoint(), derived)
            derived.zeroizeAll()
            val useHevc = hs.negotiatedCodec == PairingAuth.CODEC_CAP_HEVC
            val svcIntent = Intent(this, ScreenCaptureService::class.java).apply {
                action = ScreenCaptureService.ACTION_START
                putExtra(ScreenCaptureService.EXTRA_RESULT_CODE, resultCode)
                putExtra(ScreenCaptureService.EXTRA_DATA_INTENT, data)
                putExtra(ScreenCaptureService.EXTRA_ENDPOINT, parsed.asEndpoint())
                putExtra(ScreenCaptureService.EXTRA_LOCAL_PORT, localPort)
                putExtra(ScreenCaptureService.EXTRA_HANDOFF_ID, handoffId)
                putExtra(ScreenCaptureService.EXTRA_USE_HEVC, useHevc)
                putExtra(ScreenCaptureService.EXTRA_PRESET, currentPreset)
                putExtra(ScreenCaptureService.EXTRA_MUTED, isMuted)
                putExtra(ScreenCaptureService.EXTRA_VOLUME, audioVolume)
                putExtra(ScreenCaptureService.EXTRA_RECORDING, isRecording)
                putExtra(ScreenCaptureService.EXTRA_BROWSER_MODE, browserMode)
            }

            runOnUiThread {
                try {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        startForegroundService(svcIntent)
                    } else {
                        startService(svcIntent)
                    }
                    saveTrustedDevice(parsed.asEndpoint(), lastSelectedReceiverName)
                    syncCastingUi(true)
                    statusText.text = "Mirroring live to ${parsed.asEndpoint()}"
                    telemetryText.text = "Mirroring live to ${parsed.asEndpoint()}"
                } catch (e: Exception) {
                    // Handles ForegroundServiceStartNotAllowedException (API 31+) & IllegalStateException
                    SessionKeyHandoff.take(handoffId)?.keys?.zeroizeAll()
                    syncCastingUi(false)
                    showUserError(
                        "Cannot start mirroring while app is in background (${e.message ?: "start disallowed"})"
                    )
                }
            }
        } catch (e: AuthLockedException) {
            hs.abort()
            keys?.zeroizeAll()
            runOnUiThread {
                btnStartCast.isEnabled = true
                showUserError("TV locked out — retry in ${e.remainingSeconds}s")
            }
        } catch (e: Exception) {
            hs.abort()
            keys?.zeroizeAll()
            val localIp = discovery.getLocalLanIpv4()
            val userMsg = when {
                localIp != null && localIp.substringBeforeLast('.') != parsed.host.substringBeforeLast('.') ->
                    "Phone ($localIp) and TV (${parsed.host}) are on different Wi-Fi networks. Connect both to the same Wi-Fi or use Browser TV Mode."
                e is java.net.SocketTimeoutException || e is java.net.ConnectException ->
                    "Could not reach TV at ${parsed.asEndpoint()}. Make sure TV Receiver Mode is open on the same Wi-Fi, or try Browser TV Mode."
                e.message?.contains("PIN", ignoreCase = true) == true ||
                    e.message?.contains("HMAC", ignoreCase = true) == true ->
                    "Connection failed: TV rejected the PIN or connection timed out. Check the 6-digit PIN on your TV and try again."
                else ->
                    "Could not connect to TV: ${e.message ?: e.javaClass.simpleName}. Verify the TV is on the same Wi-Fi and try again."
            }
            runOnUiThread {
                btnStartCast.isEnabled = true
                showUserError(userMsg)
            }
        } finally {
            pairingInFlight.set(false)
        }
    }

    private fun performTcpPairingFallback(
        targetSockAddr: InetSocketAddress,
        hs: PairingAuth.SenderHandshake,
        pin: String,
        helloRaw: ByteArray
    ): PairingAuth.DirectionalKeys {
        Socket().use { tcp ->
            if (targetSockAddr.address?.hostAddress != "127.0.0.1") {
                discovery.bindSocketToLan(tcp)
            }
            tcp.tcpNoDelay = true
            tcp.connect(targetSockAddr, TCP_CONNECT_TIMEOUT_MS)
            tcp.soTimeout = HANDSHAKE_TIMEOUT_MS.toInt()
            val dis = DataInputStream(BufferedInputStream(tcp.getInputStream(), 2048))
            val dos = DataOutputStream(tcp.getOutputStream())

            writeTcpFrame(dos, helloRaw)
            val challengePkt = readTcpAuthPacket(dis, WirePacket.TYPE_AUTH_CHALLENGE)
                ?: throw IllegalStateException("Pairing challenge timed out or rejected")

            val clientAuth = hs.processChallengeAndCreateAuth(pin, challengePkt.payload)
            val authOkRaw = WirePacket(
                WirePacket.TYPE_AUTH_OK,
                PairingAuth.AUTH_ROLE_CLIENT_PROOF,
                0, 2L, 0L, 0, 1, 0L, 0,
                clientAuth
            ).encode()
            writeTcpFrame(dos, authOkRaw)

            val serverOkPkt = readTcpAuthPacket(dis, WirePacket.TYPE_AUTH_OK)
                ?: throw IllegalStateException("Receiver rejected PIN or timed out")
            if ((serverOkPkt.flags and PairingAuth.AUTH_ROLE_SERVER_OK) == 0) {
                throw IllegalStateException("Invalid server confirmation role")
            }
            return hs.verifyServerOkAndFinish(serverOkPkt.payload)
                ?: throw IllegalStateException("Mutual HMAC verification failed")
        }
    }

    private fun writeTcpFrame(dos: DataOutputStream, bytes: ByteArray) {
        if (bytes.size !in 1..TCP_PAIR_MAX_FRAME_BYTES) {
            throw IllegalStateException("Pairing packet size out of bounds")
        }
        dos.writeShort(bytes.size)
        dos.write(bytes)
        dos.flush()
    }

    private fun readTcpAuthPacket(dis: DataInputStream, expectedType: Int): WirePacket? {
        val len = dis.readUnsignedShort()
        if (len !in 1..TCP_PAIR_MAX_FRAME_BYTES) return null
        val raw = ByteArray(len)
        dis.readFully(raw)
        val pkt = WirePacket.decode(raw, 0, raw.size)
        if (pkt.type == WirePacket.TYPE_AUTH_LOCKED) {
            val remSec = try {
                WirePacket.decodeAuthLockedSeconds(pkt.payload).coerceAtLeast(1L)
            } catch (_: Exception) {
                1L
            }
            throw AuthLockedException(remSec)
        }
        return if (pkt.type == expectedType) pkt else null
    }

    private fun receiveAuthPacket(
        sock: DatagramSocket,
        expectedIp: InetAddress,
        expectedPort: Int,
        expectedType: Int,
        timeoutMs: Long
    ): WirePacket? {
        val buf = ByteArray(WirePacket.MAX_UDP_DATAGRAM)
        val deadline = System.nanoTime() + timeoutMs * 1_000_000L
        while (System.nanoTime() < deadline) {
            val dgram = DatagramPacket(buf, buf.size)
            try {
                sock.receive(dgram)
            } catch (_: Exception) {
                return null
            }
            if (dgram.address != expectedIp || dgram.port != expectedPort) {
                continue
            }
            val pkt = try {
                WirePacket.decode(dgram.data, dgram.offset, dgram.length)
            } catch (_: Exception) {
                continue
            }
            if (pkt.type == WirePacket.TYPE_AUTH_LOCKED) {
                val remSec = try {
                    WirePacket.decodeAuthLockedSeconds(pkt.payload).coerceAtLeast(1L)
                } catch (_: Exception) {
                    1L
                }
                throw AuthLockedException(remSec)
            }
            if (pkt.type == expectedType) {
                return pkt
            }
        }
        return null
    }

    private fun stopCasting() {
        startService(Intent(this, ScreenCaptureService::class.java).apply {
            action = ScreenCaptureService.ACTION_STOP
        })
        syncCastingUi(false, null, null)
        statusText.text = "Mirroring stopped"
        telemetryText.text = "Stopped"
    }

    private fun requestRuntimePermissions() {
        val needed = ArrayList<String>()
        if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
            needed.add(Manifest.permission.RECORD_AUDIO)
            audioPermissionPromptPending = true
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                needed.add(Manifest.permission.POST_NOTIFICATIONS)
            }
            if (checkSelfPermission(Manifest.permission.NEARBY_WIFI_DEVICES) != PackageManager.PERMISSION_GRANTED) {
                needed.add(Manifest.permission.NEARBY_WIFI_DEVICES)
            }
        } else if (checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED) {
            needed.add(Manifest.permission.ACCESS_FINE_LOCATION)
        }
        if (needed.isNotEmpty()) {
            requestPermissions(needed.toTypedArray(), REQ_PERMISSIONS)
        } else {
            updateAudioPermissionBanner()
        }
    }

    private fun updateAudioPermissionBanner() {
        val audioGranted =
            checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
        warningBanner.visibility = if (audioGranted) View.GONE else View.VISIBLE
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_PERMISSIONS) {
            audioPermissionPromptPending = false
            updateAudioPermissionBanner()
            if (grantResults.any { it == PackageManager.PERMISSION_GRANTED }) {
                scanReceivers()
            }
        }
    }

    companion object {
        private const val REQ_MEDIA_PROJECTION = 101
        private const val REQ_PERMISSIONS = 102
        private const val REQ_QR_SCAN = 103
        private const val REQ_QR_SCAN_EXTERNAL = 104
        private const val HANDSHAKE_TIMEOUT_MS = 8000L
        private const val UDP_HELLO_RETRY_MS = 2500
        private const val TCP_CONNECT_TIMEOUT_MS = 2000
        private const val TCP_PAIR_MAX_FRAME_BYTES = 1280
        private const val LASER_THROTTLE_MS = 16L
        private const val PREFS_TRUSTED_DEVICES = "trusted_devices_prefs"
        private const val KEY_TRUSTED_ENDPOINT = "last_trusted_endpoint"
        private const val KEY_TRUSTED_NAME = "last_trusted_name"
    }
}
