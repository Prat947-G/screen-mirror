package com.screenmirror.sender

import com.screenmirror.discovery.DiscoveryManager
import com.screenmirror.protocol.PairingAuth
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Arrays
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.Semaphore
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Zero-dependency pure-Java LAN HTTP + RFC 6455 WebSocket bridge for non-Android
 * Smart TVs (Samsung Tizen, LG webOS, or desktop browsers).
 *
 * <p>Security properties:
 * <ul>
 *   <li>CSPRNG 6-digit PIN + 128-bit session token verified with {@link MessageDigest#isEqual}</li>
 *   <li>Per-IP exponential backoff (30s -&gt; 60s -&gt; 120s) + cross-IP cumulative PIN/token rotation</li>
 *   <li>Bounded client handler pool ({@code MAX_CONCURRENT_CLIENT_HANDLERS = 8})</li>
 *   <li>Strict pre-auth WS pool ({@code MAX_PRE_AUTH_WS = 4}, 10s auth timeout) separated from
 *       authenticated viewer slots ({@code MAX_VIEWERS = 2}, 120s idle timeout)</li>
 *   <li>Strict {@code Host} (explicit port required when != 80) + {@code Origin} validation on WS upgrade</li>
 *   <li>CSP / {@code X-Frame-Options: DENY} / {@code nosniff} / {@code no-referrer} headers</li>
 *   <li>Max 64 KB incoming WS payload, {@code latestFrameOnly} backpressure</li>
 * </ul>
 */
class BrowserMirrorServer @JvmOverloads constructor(
    @Volatile private var onPinRotated: ((String) -> Unit)? = null
) {

    private val rng = SecureRandom()
    private val running = AtomicBoolean(false)
    private val viewers = CopyOnWriteArrayList<ViewerSession>()
    private val viewersLock = Any()
    private val lockoutMap = LinkedHashMap<String, IpLockout>(16, 0.75f, true)
    private val clientSemaphore = Semaphore(MAX_CONCURRENT_CLIENT_HANDLERS)
    private val droppedVideoFrames = AtomicLong(0L)

    private var clientExecutor: ThreadPoolExecutor? = null
    private var serverSocket: ServerSocket? = null
    private var acceptThread: Thread? = null

    private var pinBytes: ByteArray = ByteArray(0)
    private var sessionTokenBytes: ByteArray = ByteArray(0)
    private var totalFailedAttempts: Int = 0
    private val adpcmState = IntArray(4) // [leftPred, leftIdx, rightPred, rightIdx]

    @Volatile
    var boundPort: Int = 0
        private set

    @Volatile
    var currentPin: String = ""
        private set

    private data class IpLockout(
        var failedAttempts: Int = 0,
        var consecutiveLockouts: Int = 0,
        var lockedUntilMs: Long = 0L
    )

    fun setOnPinRotatedListener(listener: ((String) -> Unit)?) {
        onPinRotated = listener
    }

    fun start(): Boolean {
        if (running.get()) return true

        synchronized(this) {
            rotateCredentialsLocked()
            lockoutMap.clear()
            totalFailedAttempts = 0
        }

        val sock = try {
            ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(InetAddress.getByName("0.0.0.0"), DEFAULT_PORT))
            }
        } catch (_: IOException) {
            try {
                ServerSocket().apply {
                    reuseAddress = true
                    bind(InetSocketAddress(InetAddress.getByName("0.0.0.0"), 0))
                }
            } catch (_: IOException) {
                return false
            }
        }

        val threadNum = AtomicInteger(1)
        val executor = ThreadPoolExecutor(
            0,
            MAX_CONCURRENT_CLIENT_HANDLERS,
            30L,
            TimeUnit.SECONDS,
            SynchronousQueue(),
            ThreadFactory { r ->
                Thread(r, "sm-browser-client-${threadNum.getAndIncrement()}").apply {
                    isDaemon = true
                }
            }
        )

        clientExecutor = executor
        serverSocket = sock
        boundPort = sock.localPort
        running.set(true)

        acceptThread = Thread({
            while (running.get()) {
                val client = try {
                    sock.accept()
                } catch (_: IOException) {
                    break
                }
                if (!clientSemaphore.tryAcquire()) {
                    try {
                        client.close()
                    } catch (_: IOException) {
                    }
                    continue
                }
                try {
                    executor.execute {
                        try {
                            handleClientSocket(client)
                        } finally {
                            clientSemaphore.release()
                        }
                    }
                } catch (_: RejectedExecutionException) {
                    clientSemaphore.release()
                    try {
                        client.close()
                    } catch (_: IOException) {
                    }
                }
            }
        }, "sm-browser-accept").apply { start() }

        return true
    }

    fun activeAuthenticatedViewerCount(): Int {
        var count = 0
        for (v in viewers) {
            if (v.authenticated && !v.closed.get()) count++
        }
        return count
    }

    fun broadcastJpegFrame(jpegBytes: ByteArray) {
        if (!running.get() || jpegBytes.isEmpty()) return
        val tagged = ByteArray(1 + jpegBytes.size)
        tagged[0] = FRAME_TAG_VIDEO
        System.arraycopy(jpegBytes, 0, tagged, 1, jpegBytes.size)
        for (viewer in viewers) {
            if (viewer.authenticated && !viewer.closed.get()) {
                viewer.enqueueLatestFrame(tagged)
            }
        }
    }

    fun broadcastAudioPcm(pcm16: ByteArray, len: Int) {
        if (!running.get() || len < 4 || len > pcm16.size) return
        var hasViewer = false
        for (viewer in viewers) {
            if (viewer.authenticated && viewer.audioEnabled && !viewer.closed.get()) {
                hasViewer = true
                break
            }
        }
        if (!hasViewer) return
        val tagged = encodeImaAdpcmStereo(pcm16, len)
        for (viewer in viewers) {
            if (viewer.authenticated && viewer.audioEnabled && !viewer.closed.get()) {
                viewer.enqueueAudioFrame(tagged)
            }
        }
    }

    private fun encodeImaAdpcmStereo(pcm16: ByteArray, len: Int): ByteArray {
        val frames = len / 4
        val out = ByteArray(7 + (frames - 1))
        out[0] = FRAME_TAG_AUDIO_ADPCM
        val l0 = (pcm16[1].toInt() shl 8) or (pcm16[0].toInt() and 0xFF)
        val r0 = (pcm16[3].toInt() shl 8) or (pcm16[2].toInt() and 0xFF)
        adpcmState[0] = l0
        adpcmState[2] = r0
        out[1] = (l0 and 0xFF).toByte()
        out[2] = ((l0 shr 8) and 0xFF).toByte()
        out[3] = adpcmState[1].coerceIn(0, 88).toByte()
        out[4] = (r0 and 0xFF).toByte()
        out[5] = ((r0 shr 8) and 0xFF).toByte()
        out[6] = adpcmState[3].coerceIn(0, 88).toByte()
        var inOff = 4
        var outOff = 7
        for (i in 1 until frames) {
            val lSample = (pcm16[inOff + 1].toInt() shl 8) or (pcm16[inOff].toInt() and 0xFF)
            val rSample = (pcm16[inOff + 3].toInt() shl 8) or (pcm16[inOff + 2].toInt() and 0xFF)
            val ln = encodeImaNibble(lSample, adpcmState, 0)
            val rn = encodeImaNibble(rSample, adpcmState, 2)
            out[outOff++] = ((ln and 0x0F) or ((rn and 0x0F) shl 4)).toByte()
            inOff += 4
        }
        return out
    }

    private fun encodeImaNibble(sample: Int, state: IntArray, idxOffset: Int): Int {
        var pred = state[idxOffset]
        var index = state[idxOffset + 1]
        val step = IMA_STEP_TABLE[index]
        var diff = sample - pred
        var code = 0
        if (diff < 0) {
            code = 8
            diff = -diff
        }
        var vpdiff = step shr 3
        if (diff >= step) {
            code = code or 4
            diff -= step
            vpdiff += step
        }
        if (diff >= (step shr 1)) {
            code = code or 2
            diff -= (step shr 1)
            vpdiff += (step shr 1)
        }
        if (diff >= (step shr 2)) {
            code = code or 1
            vpdiff += (step shr 2)
        }
        pred = if ((code and 8) != 0) pred - vpdiff else pred + vpdiff
        pred = pred.coerceIn(-32768, 32767)
        index = (index + IMA_INDEX_TABLE[code]).coerceIn(0, 88)
        state[idxOffset] = pred
        state[idxOffset + 1] = index
        return code
    }

    fun consumeDroppedVideoFrames(): Long = droppedVideoFrames.getAndSet(0L)

    fun stop() {
        running.set(false)
        try {
            serverSocket?.close()
        } catch (_: IOException) {
        }
        serverSocket = null
        boundPort = 0

        val snapshot = synchronized(viewersLock) {
            viewers.toList().also { viewers.clear() }
        }
        if (snapshot.isNotEmpty()) {
            val closeThread = Thread({
                for (v in snapshot) {
                    try {
                        v.closeWithCode(1000, "Cast stopped")
                    } catch (_: Exception) {
                    }
                }
            }, "sm-browser-close").apply {
                isDaemon = true
                start()
            }
            try {
                closeThread.join(150L)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
            for (v in snapshot) {
                try {
                    v.close()
                } catch (_: Exception) {
                }
            }
        }

        clientExecutor?.shutdownNow()
        clientExecutor = null

        val t = acceptThread
        acceptThread = null
        if (t != null && t !== Thread.currentThread()) {
            try {
                t.join(300L)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }

        synchronized(this) {
            PairingAuth.zeroize(pinBytes)
            PairingAuth.zeroize(sessionTokenBytes)
            pinBytes = ByteArray(0)
            sessionTokenBytes = ByteArray(0)
            currentPin = ""
            lockoutMap.clear()
            totalFailedAttempts = 0
        }
    }

    private fun handleClientSocket(socket: Socket) {
        try {
            socket.tcpNoDelay = true
            socket.soTimeout = HTTP_READ_TIMEOUT_MS
            val remoteIp = socket.inetAddress?.hostAddress ?: ""
            if (!isAllowedClientIp(remoteIp)) {
                socket.close()
                return
            }

            val input = BufferedInputStream(socket.getInputStream(), 8192)
            val output = socket.getOutputStream()
            val req = readHttpHeaders(input) ?: run {
                sendHttpError(output, 400, "Bad Request")
                socket.close()
                return
            }

            val hostHeader = req.headers["host"] ?: run {
                sendHttpError(output, 400, "Missing Host")
                socket.close()
                return
            }
            val parsedHost = parseValidHostHeader(hostHeader) ?: run {
                sendHttpError(output, 403, "Forbidden Host")
                socket.close()
                return
            }

            val isUpgrade = req.headers["upgrade"]?.equals("websocket", ignoreCase = true) == true
                    && (req.headers["connection"]?.lowercase(Locale.US)?.contains("upgrade") == true)

            if (!isUpgrade) {
                if (req.method != "GET" || (req.path != "/" && !req.path.startsWith("/?"))) {
                    sendHttpError(output, 404, "Not Found")
                    socket.close()
                    return
                }
                sendViewerHtml(output)
                socket.close()
                return
            }

            if (req.path != "/ws" || req.method != "GET") {
                sendHttpError(output, 404, "Not Found")
                socket.close()
                return
            }

            val wsVersion = req.headers["sec-websocket-version"]
            val wsKey = req.headers["sec-websocket-key"]
            val origin = req.headers["origin"]
            if (wsVersion != "13" || wsKey.isNullOrBlank() || !isValidWsOrigin(origin, parsedHost)) {
                sendHttpError(output, 403, "Forbidden Origin or WebSocket Headers")
                socket.close()
                return
            }

            val session = ViewerSession(socket, input, output, remoteIp)
            var evictedOldest: ViewerSession? = null
            synchronized(viewersLock) {
                if (activeAuthenticatedViewerCount() >= MAX_VIEWERS) {
                    sendHttpError(output, 429, "Max Viewers Reached")
                    socket.close()
                    return
                }
                var preAuthCount = 0
                var oldestPreAuth: ViewerSession? = null
                for (v in viewers) {
                    if (!v.authenticated && !v.closed.get()) {
                        preAuthCount++
                        if (oldestPreAuth == null) {
                            oldestPreAuth = v
                        }
                    }
                }
                if (preAuthCount >= MAX_PRE_AUTH_WS && oldestPreAuth != null) {
                    viewers.remove(oldestPreAuth)
                    evictedOldest = oldestPreAuth
                }

                val acceptKey = computeWebSocketAccept(wsKey.trim())
                val handshake = buildString {
                    append("HTTP/1.1 101 Switching Protocols\r\n")
                    append("Upgrade: websocket\r\n")
                    append("Connection: Upgrade\r\n")
                    append("Sec-WebSocket-Accept: ").append(acceptKey).append("\r\n")
                    append("X-Content-Type-Options: nosniff\r\n")
                    append("Cache-Control: no-store\r\n\r\n")
                }
                output.write(handshake.toByteArray(StandardCharsets.US_ASCII))
                output.flush()

                // Short pre-auth socket timeout; raised to WS_IDLE_TIMEOUT_MS only after auth_ok
                socket.soTimeout = WS_AUTH_TIMEOUT_MS
                viewers.add(session)
            }
            evictedOldest?.closeWithCode(1008, "Pre-auth pool full")
            session.runLoop()
        } catch (_: Exception) {
            try {
                socket.close()
            } catch (_: IOException) {
            }
        }
    }

    private data class HttpRequest(
        val method: String,
        val path: String,
        val headers: Map<String, String>
    )

    private fun readHttpHeaders(input: InputStream): HttpRequest? {
        val buf = ByteArrayOutputStream(1024)
        var prev3 = 0
        var prev2 = 0
        var prev1 = 0
        while (buf.size() < MAX_HTTP_HEADER_BYTES) {
            val b = input.read()
            if (b < 0) return null
            buf.write(b)
            if (prev3 == '\r'.code && prev2 == '\n'.code && prev1 == '\r'.code && b == '\n'.code) {
                break
            }
            prev3 = prev2
            prev2 = prev1
            prev1 = b
        }
        val raw = buf.toString(StandardCharsets.ISO_8859_1.name())
        if (!raw.endsWith("\r\n\r\n")) return null
        val lines = raw.split("\r\n")
        if (lines.isEmpty()) return null
        val reqParts = lines[0].split(' ')
        if (reqParts.size < 3) return null
        val method = reqParts[0].trim().uppercase(Locale.US)
        val path = reqParts[1].trim()
        val headers = HashMap<String, String>()
        for (i in 1 until lines.size) {
            val line = lines[i]
            if (line.isEmpty()) continue
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val name = line.substring(0, colon).trim().lowercase(Locale.US)
            val value = line.substring(colon + 1).trim()
            headers[name] = value
        }
        return HttpRequest(method, path, headers)
    }

    private data class HostPort(val host: String, val port: Int)

    private fun parseValidHostHeader(rawHost: String): HostPort? {
        val activePort = boundPort
        if (activePort <= 0) return null
        val trimmed = rawHost.trim()
        if (trimmed.isEmpty() || trimmed.length > 64) return null
        val parts = trimmed.split(':')
        if (parts.size > 2) return null
        val host = parts[0].trim()
        if (!isAllowedHostLiteral(host)) return null
        val port = if (parts.size == 2) {
            parts[1].trim().toIntOrNull() ?: return null
        } else {
            if (activePort != 80) return null
            80
        }
        if (port != activePort) return null
        return HostPort(host, port)
    }

    private fun isValidWsOrigin(origin: String?, hostHeader: HostPort): Boolean {
        if (origin.isNullOrBlank() || origin.length > 128) return false
        return try {
            val uri = URI(origin.trim())
            val scheme = uri.scheme?.lowercase(Locale.US) ?: return false
            if (scheme != "http" && scheme != "https") return false
            val originHost = uri.host ?: return false
            val originPort = if (uri.port != -1) uri.port else if (scheme == "https") 443 else 80
            originHost == hostHeader.host && originPort == hostHeader.port
        } catch (_: Exception) {
            false
        }
    }

    private fun isAllowedClientIp(ip: String): Boolean {
        return ip == "127.0.0.1" || DiscoveryManager.isValidLanIpv4(ip)
    }

    private fun isAllowedHostLiteral(host: String): Boolean {
        return host == "127.0.0.1" || DiscoveryManager.isValidLanIpv4(host)
    }

    private fun computeWebSocketAccept(key: String): String {
        val md = MessageDigest.getInstance("SHA-1")
        val combined = (key + WS_GUID).toByteArray(StandardCharsets.US_ASCII)
        val digest = md.digest(combined)
        return android.util.Base64.encodeToString(digest, android.util.Base64.NO_WRAP)
    }

    private fun sendHttpError(output: OutputStream, code: Int, reason: String) {
        val body = reason.toByteArray(StandardCharsets.UTF_8)
        val header = buildString {
            append("HTTP/1.1 ").append(code).append(' ').append(reason).append("\r\n")
            append("Content-Type: text/plain; charset=utf-8\r\n")
            append("Content-Length: ").append(body.size).append("\r\n")
            append("X-Content-Type-Options: nosniff\r\n")
            append("X-Frame-Options: DENY\r\n")
            append("Cache-Control: no-store\r\n")
            append("Connection: close\r\n\r\n")
        }
        output.write(header.toByteArray(StandardCharsets.US_ASCII))
        output.write(body)
        output.flush()
    }

    private fun sendViewerHtml(output: OutputStream) {
        val nonceRaw = ByteArray(16)
        rng.nextBytes(nonceRaw)
        val nonce = toHex(nonceRaw)
        val body = VIEWER_HTML.replace("__CSP_NONCE__", nonce).toByteArray(StandardCharsets.UTF_8)
        val header = buildString {
            append("HTTP/1.1 200 OK\r\n")
            append("Content-Type: text/html; charset=utf-8\r\n")
            append("Content-Length: ").append(body.size).append("\r\n")
            append("Content-Security-Policy: default-src 'none'; script-src 'nonce-").append(nonce)
                .append("'; style-src 'nonce-").append(nonce)
                .append("'; img-src blob: data:; connect-src 'self' ws: wss:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n")
            append("X-Content-Type-Options: nosniff\r\n")
            append("X-Frame-Options: DENY\r\n")
            append("Referrer-Policy: no-referrer\r\n")
            append("Cache-Control: no-store\r\n")
            append("Connection: close\r\n\r\n")
        }
        output.write(header.toByteArray(StandardCharsets.US_ASCII))
        output.write(body)
        output.flush()
    }

    private fun rotateCredentialsLocked(): String {
        PairingAuth.zeroize(pinBytes)
        PairingAuth.zeroize(sessionTokenBytes)

        val pinInt = 1 + rng.nextInt(999_999)
        val pinStr = String.format(Locale.US, "%06d", pinInt)
        val tokenRaw = ByteArray(16)
        rng.nextBytes(tokenRaw)
        val tokenHex = toHex(tokenRaw)
        Arrays.fill(tokenRaw, 0.toByte())

        currentPin = pinStr
        pinBytes = pinStr.toByteArray(StandardCharsets.US_ASCII)
        sessionTokenBytes = tokenHex.toByteArray(StandardCharsets.US_ASCII)
        return pinStr
    }

    private fun verifyAuthForIp(ip: String, candidatePin: String?, candidateToken: String?): AuthOutcome {
        var rotatedPin: String? = null
        val outcome: AuthOutcome = synchronized(this) {
            val nowMs = monotonicMs()
            val state = lockoutMap[ip]
            if (state != null && state.lockedUntilMs > nowMs) {
                return@synchronized AuthOutcome(false, state.lockedUntilMs - nowMs, null)
            }
            if (state != null && state.lockedUntilMs > 0L && state.lockedUntilMs <= nowMs) {
                state.lockedUntilMs = 0L
            }

            if (candidateToken != null && sessionTokenBytes.isNotEmpty()) {
                val candTokBytes = candidateToken.toByteArray(StandardCharsets.US_ASCII)
                val tokOk = try {
                    MessageDigest.isEqual(sessionTokenBytes, candTokBytes)
                } finally {
                    PairingAuth.zeroize(candTokBytes)
                }
                if (tokOk) {
                    lockoutMap.remove(ip)
                    totalFailedAttempts = 0
                    return@synchronized AuthOutcome(
                        true, 0L, String(sessionTokenBytes, StandardCharsets.US_ASCII)
                    )
                }
            }

            val pinOk = if (candidatePin != null
                && PairingAuth.isValidPinFormat(candidatePin)
                && pinBytes.isNotEmpty()
            ) {
                val candPinBytes = candidatePin.toByteArray(StandardCharsets.US_ASCII)
                try {
                    MessageDigest.isEqual(pinBytes, candPinBytes)
                } finally {
                    PairingAuth.zeroize(candPinBytes)
                }
            } else {
                false
            }

            if (pinOk) {
                lockoutMap.remove(ip)
                totalFailedAttempts = 0
                return@synchronized AuthOutcome(
                    true, 0L, String(sessionTokenBytes, StandardCharsets.US_ASCII)
                )
            }

            totalFailedAttempts++
            val entry = lockoutMap[ip] ?: run {
                evictLockoutIfFull(nowMs)
                IpLockout().also { lockoutMap[ip] = it }
            }
            entry.failedAttempts++
            var lockedMs = 0L
            if (entry.failedAttempts >= MAX_PIN_ATTEMPTS) {
                entry.failedAttempts = 0
                val shift = entry.consecutiveLockouts.coerceAtMost(2)
                val durationMs = (LOCKOUT_BASE_MS shl shift).coerceAtMost(MAX_LOCKOUT_MS)
                entry.consecutiveLockouts++
                entry.lockedUntilMs = nowMs + durationMs
                lockedMs = durationMs
            }

            if (entry.consecutiveLockouts >= LOCKOUTS_BEFORE_ROTATE
                || totalFailedAttempts >= MAX_TOTAL_FAILED_ATTEMPTS_BEFORE_ROTATE
            ) {
                rotatedPin = rotateCredentialsLocked()
                totalFailedAttempts = 0
            }

            AuthOutcome(false, lockedMs, null)
        }

        val newPin = rotatedPin
        if (newPin != null) {
            try {
                onPinRotated?.invoke(newPin)
            } catch (_: Exception) {
            }
        }
        return outcome
    }

    private fun evictLockoutIfFull(nowMs: Long) {
        if (lockoutMap.size < MAX_LOCKOUT_IPS) return
        val it = lockoutMap.entries.iterator()
        while (it.hasNext()) {
            val e = it.next()
            if (e.value.lockedUntilMs <= nowMs) {
                it.remove()
                return
            }
        }
        val fallback = lockoutMap.entries.iterator()
        if (fallback.hasNext()) {
            fallback.next()
            fallback.remove()
        }
    }

    private data class AuthOutcome(
        val success: Boolean,
        val lockedRemainingMs: Long,
        val sessionToken: String?
    )

    private inner class ViewerSession(
        private val socket: Socket,
        private val input: InputStream,
        private val output: OutputStream,
        private val remoteIp: String
    ) {
        val closed = AtomicBoolean(false)
        @Volatile
        var authenticated = false
        @Volatile
        var audioEnabled = false

        private val frameLock = Object()
        private var pendingJpeg: ByteArray? = null
        private val pendingAudio = ArrayDeque<ByteArray>(MAX_PENDING_AUDIO_FRAMES)
        private val writeLock = Any()
        private var writerThread: Thread? = null

        fun enqueueLatestFrame(taggedJpeg: ByteArray) {
            synchronized(frameLock) {
                if (closed.get() || !authenticated) return
                if (pendingJpeg != null) {
                    droppedVideoFrames.incrementAndGet()
                }
                pendingJpeg = taggedJpeg
                frameLock.notifyAll()
            }
        }

        fun enqueueAudioFrame(taggedPcm: ByteArray) {
            synchronized(frameLock) {
                if (closed.get() || !authenticated || !audioEnabled) return
                if (pendingAudio.size >= MAX_PENDING_AUDIO_FRAMES) {
                    pendingAudio.removeFirst()
                }
                pendingAudio.addLast(taggedPcm)
                frameLock.notifyAll()
            }
        }

        private fun startWriterThread() {
            synchronized(frameLock) {
                if (closed.get() || writerThread != null) return
                writerThread = Thread({
                    while (!closed.get() && running.get()) {
                        val frame: ByteArray? = synchronized(frameLock) {
                            while (!closed.get() && running.get() && pendingJpeg == null && pendingAudio.isEmpty()) {
                                try {
                                    frameLock.wait(1000L)
                                } catch (_: InterruptedException) {
                                    return@synchronized null
                                }
                            }
                            if (pendingAudio.isNotEmpty()) {
                                pendingAudio.removeFirst()
                            } else {
                                val next = pendingJpeg
                                pendingJpeg = null
                                next
                            }
                        }
                        if (frame == null) continue
                        if (!writeWsFrame(WS_OPCODE_BINARY, frame)) {
                            close()
                            break
                        }
                    }
                }, "sm-browser-tx").apply { start() }
            }
        }

        fun runLoop() {
            try {
                val fragBuffer = ByteArrayOutputStream(1024)
                var fragActive = false
                while (!closed.get() && running.get()) {
                    val frame = readWsFrame() ?: break
                    when (frame.opcode) {
                        WS_OPCODE_CLOSE -> {
                            closeWithCode(1000, "bye")
                            break
                        }
                        WS_OPCODE_PING -> {
                            writeWsFrame(WS_OPCODE_PONG, frame.payload)
                        }
                        WS_OPCODE_PONG -> {
                            // Keepalive ack
                        }
                        WS_OPCODE_TEXT -> {
                            if (frame.fin && !fragActive) {
                                handleTextMessage(frame.payload)
                            } else {
                                if (fragActive || frame.payload.size > MAX_WS_INCOMING_BYTES) {
                                    closeWithCode(1002, "bad fragment")
                                    break
                                }
                                fragActive = true
                                fragBuffer.reset()
                                fragBuffer.write(frame.payload)
                            }
                        }
                        WS_OPCODE_CONTINUATION -> {
                            if (!fragActive || fragBuffer.size() + frame.payload.size > MAX_WS_INCOMING_BYTES) {
                                closeWithCode(1009, "payload too large")
                                break
                            }
                            fragBuffer.write(frame.payload)
                            if (frame.fin) {
                                fragActive = false
                                handleTextMessage(fragBuffer.toByteArray())
                                fragBuffer.reset()
                            }
                        }
                        else -> {
                            closeWithCode(1003, "unsupported opcode")
                            break
                        }
                    }
                }
            } catch (_: IOException) {
            } finally {
                close()
                synchronized(viewersLock) {
                    viewers.remove(this)
                }
                val wt = synchronized(frameLock) { writerThread }
                if (wt != null && wt !== Thread.currentThread()) {
                    try {
                        wt.join(200L)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                    }
                }
            }
        }

        private fun handleTextMessage(payload: ByteArray) {
            val text = String(payload, StandardCharsets.UTF_8)
            val obj = try {
                JSONObject(text)
            } catch (_: Exception) {
                return
            }
            val msgType = obj.optString("type")
            if (msgType == "audio") {
                if (!authenticated) return
                val enabledVal = obj.opt("enabled")
                if (enabledVal is Boolean) {
                    audioEnabled = enabledVal
                    if (!enabledVal) {
                        synchronized(frameLock) {
                            pendingAudio.clear()
                        }
                    }
                }
                return
            }
            if (msgType != "auth") return

            val pin = if (obj.has("pin")) obj.optString("pin", "") else null
            val token = if (obj.has("token")) obj.optString("token", "") else null
            val outcome = verifyAuthForIp(remoteIp, pin, token)
            if (outcome.success && outcome.sessionToken != null) {
                val admitted = synchronized(viewersLock) {
                    if (closed.get() || (!authenticated && activeAuthenticatedViewerCount() >= MAX_VIEWERS)) {
                        false
                    } else {
                        authenticated = true
                        try {
                            socket.soTimeout = WS_IDLE_TIMEOUT_MS
                        } catch (_: IOException) {
                        }
                        true
                    }
                }
                if (!admitted) {
                    closeWithCode(1013, "Viewer limit reached")
                    return
                }
                startWriterThread()
                val resp = JSONObject()
                    .put("type", "auth_ok")
                    .put("token", outcome.sessionToken)
                    .toString()
                writeWsFrame(WS_OPCODE_TEXT, resp.toByteArray(StandardCharsets.UTF_8))
            } else {
                val remainingSec = if (outcome.lockedRemainingMs > 0L) {
                    (outcome.lockedRemainingMs + 999L) / 1000L
                } else {
                    0L
                }
                val resp = JSONObject()
                    .put("type", if (outcome.lockedRemainingMs > 0L) "locked" else "auth_err")
                    .put("remainingMs", outcome.lockedRemainingMs)
                    .put("remainingSec", remainingSec)
                    .toString()
                writeWsFrame(WS_OPCODE_TEXT, resp.toByteArray(StandardCharsets.UTF_8))
            }
        }

        private fun readWsFrame(): WsFrame? {
            val b0 = input.read()
            if (b0 < 0) return null
            val b1 = input.read()
            if (b1 < 0) return null

            val fin = (b0 and 0x80) != 0
            val opcode = b0 and 0x0F
            val masked = (b1 and 0x80) != 0
            if (!masked) {
                closeWithCode(1002, "unmasked client frame")
                return null
            }

            var len = (b1 and 0x7F).toLong()
            if (len == 126L) {
                val hi = input.read()
                val lo = input.read()
                if (hi < 0 || lo < 0) return null
                len = ((hi shl 8) or lo).toLong()
            } else if (len == 127L) {
                val ext = readExact(8) ?: return null
                if ((ext[0].toInt() and 0x80) != 0) {
                    closeWithCode(1002, "invalid length")
                    return null
                }
                len = 0L
                for (i in 0 until 8) {
                    len = (len shl 8) or (ext[i].toLong() and 0xFFL)
                }
            }

            if (len < 0L || len > MAX_WS_INCOMING_BYTES) {
                closeWithCode(1009, "frame exceeds 64 KB limit")
                return null
            }

            val maskKey = readExact(4) ?: return null
            val payload = readExact(len.toInt()) ?: return null
            for (i in payload.indices) {
                payload[i] = (payload[i].toInt() xor (maskKey[i and 3].toInt() and 0xFF)).toByte()
            }
            return WsFrame(fin, opcode, payload)
        }

        private fun readExact(n: Int): ByteArray? {
            val out = ByteArray(n)
            var off = 0
            while (off < n) {
                val r = try {
                    input.read(out, off, n - off)
                } catch (_: EOFException) {
                    return null
                }
                if (r < 0) return null
                off += r
            }
            return out
        }

        private fun writeWsFrame(opcode: Int, payload: ByteArray): Boolean {
            if (closed.get()) return false
            synchronized(writeLock) {
                return try {
                    val len = payload.size
                    val header = when {
                        len <= 125 -> byteArrayOf(
                            (0x80 or (opcode and 0x0F)).toByte(),
                            len.toByte()
                        )
                        len <= 65535 -> byteArrayOf(
                            (0x80 or (opcode and 0x0F)).toByte(),
                            126.toByte(),
                            ((len ushr 8) and 0xFF).toByte(),
                            (len and 0xFF).toByte()
                        )
                        else -> {
                            val l = len.toLong()
                            byteArrayOf(
                                (0x80 or (opcode and 0x0F)).toByte(),
                                127.toByte(),
                                0, 0, 0, 0,
                                ((l ushr 24) and 0xFF).toByte(),
                                ((l ushr 16) and 0xFF).toByte(),
                                ((l ushr 8) and 0xFF).toByte(),
                                (l and 0xFF).toByte()
                            )
                        }
                    }
                    output.write(header)
                    if (len > 0) {
                        output.write(payload)
                    }
                    output.flush()
                    true
                } catch (_: IOException) {
                    false
                }
            }
        }

        fun closeWithCode(code: Int, reason: String) {
            val rBytes = reason.toByteArray(StandardCharsets.UTF_8)
            val maxReason = rBytes.size.coerceAtMost(120)
            val body = ByteArray(2 + maxReason)
            body[0] = ((code ushr 8) and 0xFF).toByte()
            body[1] = (code and 0xFF).toByte()
            System.arraycopy(rBytes, 0, body, 2, maxReason)
            writeWsFrame(WS_OPCODE_CLOSE, body)
            close()
        }

        fun close() {
            if (!closed.compareAndSet(false, true)) return
            authenticated = false
            audioEnabled = false
            val wt: Thread?
            synchronized(frameLock) {
                pendingJpeg = null
                pendingAudio.clear()
                wt = writerThread
                frameLock.notifyAll()
            }
            wt?.interrupt()
            try {
                socket.close()
            } catch (_: IOException) {
            }
        }
    }

    private class WsFrame(val fin: Boolean, val opcode: Int, val payload: ByteArray)

    private fun monotonicMs(): Long = System.nanoTime() / 1_000_000L

    private fun toHex(bytes: ByteArray): String {
        val hex = CharArray(bytes.size * 2)
        val digits = "0123456789abcdef"
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            hex[i * 2] = digits[v ushr 4]
            hex[i * 2 + 1] = digits[v and 0x0F]
        }
        return String(hex)
    }

    companion object {
        const val DEFAULT_PORT = 8088
        private const val MAX_VIEWERS = 2
        private const val MAX_PRE_AUTH_WS = 4
        private const val MAX_CONCURRENT_CLIENT_HANDLERS = 8
        private const val MAX_PIN_ATTEMPTS = 5
        private const val LOCKOUT_BASE_MS = 30_000L
        private const val MAX_LOCKOUT_MS = 120_000L
        private const val LOCKOUTS_BEFORE_ROTATE = 3
        private const val MAX_TOTAL_FAILED_ATTEMPTS_BEFORE_ROTATE = 30
        private const val MAX_LOCKOUT_IPS = 64
        private const val MAX_HTTP_HEADER_BYTES = 8192
        private const val MAX_WS_INCOMING_BYTES = 65_536
        private const val HTTP_READ_TIMEOUT_MS = 5_000
        private const val WS_AUTH_TIMEOUT_MS = 10_000
        private const val WS_IDLE_TIMEOUT_MS = 120_000
        private const val WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

        private const val WS_OPCODE_CONTINUATION = 0x0
        private const val WS_OPCODE_TEXT = 0x1
        private const val WS_OPCODE_BINARY = 0x2
        private const val WS_OPCODE_CLOSE = 0x8
        private const val WS_OPCODE_PING = 0x9
        private const val WS_OPCODE_PONG = 0xA
        private const val FRAME_TAG_VIDEO: Byte = 0x01
        private const val FRAME_TAG_AUDIO: Byte = 0x02
        private const val FRAME_TAG_AUDIO_ADPCM: Byte = 0x03
        private const val MAX_PENDING_AUDIO_FRAMES = 8

        private val IMA_INDEX_TABLE = intArrayOf(
            -1, -1, -1, -1, 2, 4, 6, 8,
            -1, -1, -1, -1, 2, 4, 6, 8
        )
        private val IMA_STEP_TABLE = intArrayOf(
            7, 8, 9, 10, 11, 12, 13, 14, 16, 17,
            19, 21, 23, 25, 28, 31, 34, 37, 41, 45,
            50, 55, 60, 66, 73, 80, 88, 97, 107, 118,
            130, 143, 157, 173, 190, 209, 230, 253, 279, 307,
            337, 371, 408, 449, 494, 544, 598, 658, 724, 796,
            876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066,
            2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358,
            5894, 6484, 7132, 7845, 8630, 9493, 10442, 11487, 12635, 13899,
            15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767
        )

        // Self-contained < 6 KB HTML+JS <canvas> + Web Audio viewer using textContent-only DOM updates
        private val VIEWER_HTML = """
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ScreenMirror Browser TV</title>
<style nonce="__CSP_NONCE__">
*{box-sizing:border-box;margin:0;padding:0}
body{background:#050811;color:#f8fafc;font-family:sans-serif;height:100vh;display:flex;align-items:center;justify-content:center;overflow:hidden}
#card{background:#0f172a;border:1px solid #1e293b;border-radius:12px;padding:24px;width:320px;text-align:center}
h1{font-size:18px;margin-bottom:8px;color:#38bdf8}
.badge{display:inline-block;font-size:11px;color:#cbd5e1;background:#1e293b;border:1px solid #334155;border-radius:999px;padding:3px 10px;margin-bottom:10px}
p{font-size:13px;color:#94a3b8;margin-bottom:14px}
input{width:100%;padding:10px;font-size:20px;text-align:center;letter-spacing:4px;border-radius:8px;border:1px solid #334155;background:#1e293b;color:#f8fafc;margin-bottom:12px}
button{width:100%;padding:10px;font-size:15px;border:0;border-radius:8px;background:#0284c7;color:#fff;cursor:pointer}
button:focus{outline:3px solid #38bdf8;opacity:1}
#st{margin-top:10px;font-size:12px;color:#fbbf24;min-height:16px}
#cv{display:none;width:100vw;height:100vh;object-fit:contain;background:#000}
#au,#fs{display:none;position:fixed;bottom:16px;width:auto;padding:10px 16px;font-size:14px;opacity:.92;z-index:10}
#fs{right:16px}
#au{right:136px;background:#334155}
</style>
</head>
<body>
<div id="card">
<h1>ScreenMirror TV</h1>
<div class="badge">LAN Browser Mode (PIN-protected, unencrypted HTTP/WS)</div>
<p>Enter 6-digit Browser PIN from phone</p>
<form id="f"><input id="pin" type="password" inputmode="numeric" maxlength="6" autocomplete="off" placeholder="------" required>
<button type="submit">Connect</button></form>
<div id="st">Connecting...</div>
</div>
<canvas id="cv"></canvas>
<button id="au" type="button">Audio: OFF</button>
<button id="fs" type="button">Fullscreen</button>
<script nonce="__CSP_NONCE__">
(function(){
var card=document.getElementById('card'),st=document.getElementById('st'),pin=document.getElementById('pin'),
cv=document.getElementById('cv'),ctx=cv.getContext('2d'),au=document.getElementById('au'),fs=document.getElementById('fs'),
ws=null,tok='',retries=0,busy=false,pending=null,actx=null,aOn=false,aNext=0;
function setStatus(m){st.textContent=m;}
function drawBlob(b){
if(busy){pending=b;return;}
busy=true;
if(window.createImageBitmap){
createImageBitmap(b).then(function(bmp){
if(cv.width!==bmp.width||cv.height!==bmp.height){cv.width=bmp.width;cv.height=bmp.height;}
ctx.drawImage(bmp,0,0);bmp.close();busy=false;
if(pending){var n=pending;pending=null;drawBlob(n);}
},function(){busy=false;});
}else{
var u=URL.createObjectURL(b),im=new Image();
im.onload=function(){if(cv.width!==im.width||cv.height!==im.height){cv.width=im.width;cv.height=im.height;}
ctx.drawImage(im,0,0);URL.revokeObjectURL(u);busy=false;
if(pending){var n=pending;pending=null;drawBlob(n);}};
im.onerror=function(){URL.revokeObjectURL(u);busy=false;};
im.src=u;
}}
function playPcm(buf){
if(!aOn||!actx||buf.byteLength<5||((buf.byteLength-1)&3)!==0)return;
var pcm=new Int16Array(buf.slice(1)),frames=pcm.length>>1;
if(frames<=0)return;
var ab=actx.createBuffer(2,frames,48000),l=ab.getChannelData(0),r=ab.getChannelData(1);
for(var i=0,j=0;i<frames;i++,j+=2){l[i]=pcm[j]/32768;r[i]=pcm[j+1]/32768;}
var src=actx.createBufferSource();src.buffer=ab;src.connect(actx.destination);
var now=actx.currentTime;if(aNext<now||aNext>now+0.25)aNext=now+0.02;
src.start(aNext);aNext+=ab.duration;
}
var IT=[-1,-1,-1,-1,2,4,6,8,-1,-1,-1,-1,2,4,6,8],
ST=[7,8,9,10,11,12,13,14,16,17,19,21,23,25,28,31,34,37,41,45,50,55,60,66,73,80,88,97,107,118,130,143,157,173,190,209,230,253,279,307,337,371,408,449,494,544,598,658,724,796,876,963,1060,1166,1282,1411,1552,1707,1878,2066,2272,2499,2749,3024,3327,3660,4026,4428,4871,5358,5894,6484,7132,7845,8630,9493,10442,11487,12635,13899,15289,16818,18500,20350,22385,24623,27086,29794,32767];
function decN(n,s){
var p=s[0],i=s[1],st=ST[i],d=st>>3;
if(n&4)d+=st;if(n&2)d+=(st>>1);if(n&1)d+=(st>>2);
p=(n&8)?p-d:p+d;if(p>32767)p=32767;else if(p<-32768)p=-32768;
i+=IT[n];if(i<0)i=0;else if(i>88)i=88;
s[0]=p;s[1]=i;return p/32768;
}
function playAdpcm(buf){
if(!aOn||!actx||buf.byteLength<8)return;
var u=new Uint8Array(buf),dv=new DataView(buf),frames=u.length-6,
ab=actx.createBuffer(2,frames,48000),l=ab.getChannelData(0),r=ab.getChannelData(1),
sl=[dv.getInt16(1,true),u[3]>88?88:u[3]],sr=[dv.getInt16(4,true),u[6]>88?88:u[6]];
l[0]=sl[0]/32768;r[0]=sr[0]/32768;
for(var i=1,k=7;i<frames;i++,k++){var b=u[k];l[i]=decN(b&15,sl);r[i]=decN((b>>4)&15,sr);}
var src=actx.createBufferSource();src.buffer=ab;src.connect(actx.destination);
var now=actx.currentTime;if(aNext<now||aNext>now+0.25)aNext=now+0.02;
src.start(aNext);aNext+=ab.duration;
}
function connect(){
var proto=location.protocol==='https:'?'wss://':'ws://';
ws=new WebSocket(proto+location.host+'/ws');
ws.binaryType='arraybuffer';
ws.onopen=function(){
retries=0;
setStatus(tok?'Re-authenticating...':'Connected. Enter PIN.');
if(tok){ws.send(JSON.stringify({type:'auth',token:tok}));}
};
ws.onmessage=function(e){
if(typeof e.data==='string'){
try{var m=JSON.parse(e.data);
if(m.type==='auth_ok'){tok=m.token||'';card.style.display='none';cv.style.display='block';au.style.display='block';fs.style.display='block';if(aOn&&ws&&ws.readyState===1){ws.send(JSON.stringify({type:'audio',enabled:true}));}}
else if(m.type==='locked'){var s=m.remainingSec||Math.ceil((m.remainingMs||0)/1000);setStatus('Locked out ('+s+'s)');}
else if(m.type==='auth_err'){setStatus('Wrong PIN');}}catch(_){}
}else if(e.data instanceof ArrayBuffer&&e.data.byteLength>1){
var tag=new Uint8Array(e.data,0,1)[0];
if(tag===1){drawBlob(new Blob([e.data.slice(1)],{type:'image/jpeg'}));}
else if(tag===2){playPcm(e.data);}
else if(tag===3){playAdpcm(e.data);}
}
};
ws.onclose=function(e){
if(e.code===1000||e.code===1001||e.wasClean||retries>=5){
tok='';cv.style.display='none';au.style.display='none';fs.style.display='none';card.style.display='block';
setStatus('Cast ended. Reload to reconnect.');return;
}
retries++;setStatus('Disconnected. Retrying ('+retries+'/5)...');setTimeout(connect,1500);
};
}
document.getElementById('f').addEventListener('submit',function(e){
e.preventDefault();
if(!ws||ws.readyState!==1){setStatus('Socket not ready');return;}
ws.send(JSON.stringify({type:'auth',pin:pin.value.trim()}));
});
au.addEventListener('click',function(){
aOn=!aOn;
if(aOn){
var AC=window.AudioContext||window.webkitAudioContext;
if(!actx&&AC){try{actx=new AC({sampleRate:48000});}catch(_){try{actx=new AC();}catch(__){actx=null;}}}
if(!actx){aOn=false;setStatus('Web Audio not supported on this TV');return;}
if(actx.state==='suspended')actx.resume();
aNext=0;
au.textContent='Audio: ON';au.style.background='#0284c7';
}else{
au.textContent='Audio: OFF';au.style.background='#334155';
}
if(ws&&ws.readyState===1){ws.send(JSON.stringify({type:'audio',enabled:aOn}));}
});
fs.addEventListener('click',function(){if(document.documentElement.requestFullscreen){document.documentElement.requestFullscreen();}});
connect();
})();
</script>
</body>
</html>
""".trimIndent()
    }
}
