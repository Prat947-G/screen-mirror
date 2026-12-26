package com.screenmirror.discovery

import android.annotation.SuppressLint
import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.Uri
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import android.net.wifi.p2p.WifiP2pConfig
import android.net.wifi.p2p.WifiP2pManager
import android.os.Handler
import android.os.Looper
import com.screenmirror.protocol.PairingAuth
import java.net.Inet4Address
import java.net.NetworkInterface
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Handles LAN mDNS service advertisement/discovery, validated QR/PIN deep links ({@code sm://}),
 * Wi-Fi Direct fallback for AP-isolated networks, and {@link ConnectivityManager.NetworkCallback}
 * socket rebinding on Wi-Fi transitions.
 */
class DiscoveryManager(private val context: Context) {

    data class DiscoveredReceiver(
        val name: String,
        val host: String,
        val port: Int,
        val pinHint: String? = null,
        val p2pDeviceAddress: String? = null
    ) {
        fun isP2pPending(): Boolean = host.isEmpty() && !p2pDeviceAddress.isNullOrBlank()
        fun asEndpoint(): String = if (host.isNotEmpty()) "$host:$port" else ""
    }

    private val nsdManager: NsdManager? =
        context.getSystemService(Context.NSD_SERVICE) as? NsdManager
    private val connectivityManager: ConnectivityManager? =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
    private val wifiP2pManager: WifiP2pManager? =
        context.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager

    private val mainHandler = Handler(Looper.getMainLooper())
    private val released = AtomicBoolean(false)
    private val discoveryGen = AtomicLong(0L)
    private val resolveLock = Any()
    private val resolveQueue = ArrayDeque<NsdServiceInfo>()
    @Volatile
    private var resolveInFlight = false

    private var regListener: NsdManager.RegistrationListener? = null
    private var discListener: NsdManager.DiscoveryListener? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var p2pChannel: WifiP2pManager.Channel? = null
    private var lastNetworkSignature: String? = null
    private var pendingRebindRunnable: Runnable? = null

    fun registerTvService(serviceName: String, port: Int, onRegistered: (String) -> Unit) {
        if (released.get()) return
        val mgr = nsdManager ?: return
        if (!isValidPort(port)) return
        unregisterTvService()

        val safeName = sanitizeServiceName(serviceName)
        val info = NsdServiceInfo().apply {
            this.serviceName = safeName
            this.serviceType = SERVICE_TYPE
            this.port = port
        }
        val listener = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(nsdInfo: NsdServiceInfo) {
                onRegistered(sanitizeServiceName(nsdInfo.serviceName))
            }
            override fun onRegistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
            override fun onServiceUnregistered(arg0: NsdServiceInfo) {}
            override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
        }
        regListener = listener
        mgr.registerService(info, NsdManager.PROTOCOL_DNS_SD, listener)
    }

    fun unregisterTvService() {
        regListener?.let {
            try {
                nsdManager?.unregisterService(it)
            } catch (_: Exception) {
            }
        }
        regListener = null
    }

    fun startDiscovery(onFound: (DiscoveredReceiver) -> Unit) {
        val mgr = nsdManager ?: return
        stopDiscovery()
        val gen = discoveryGen.incrementAndGet()

        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {}
            override fun onServiceFound(service: NsdServiceInfo) {
                val normalized = service.serviceType?.trim()?.trimEnd('.')
                if (normalized == null || !normalized.equals(SERVICE_TYPE_NORMALIZED, ignoreCase = true)) {
                    return
                }
                synchronized(resolveLock) {
                    if (gen != discoveryGen.get()) return
                    if (resolveQueue.none { it.serviceName == service.serviceName }) {
                        resolveQueue.addLast(service)
                    }
                }
                drainResolveQueue(mgr, gen, onFound)
            }
            override fun onServiceLost(service: NsdServiceInfo) {}
            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                stopDiscovery()
            }
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
        }
        discListener = listener
        mgr.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, listener)
    }

    private fun drainResolveQueue(
        mgr: NsdManager,
        gen: Long,
        onFound: (DiscoveredReceiver) -> Unit
    ) {
        val next: NsdServiceInfo? = synchronized(resolveLock) {
            if (gen != discoveryGen.get() || resolveInFlight || resolveQueue.isEmpty()) {
                null
            } else {
                resolveInFlight = true
                resolveQueue.removeFirst()
            }
        }
        if (next == null) return

        @Suppress("DEPRECATION")
        mgr.resolveService(next, object : NsdManager.ResolveListener {
            override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                synchronized(resolveLock) {
                    resolveInFlight = false
                }
                drainResolveQueue(mgr, gen, onFound)
            }

            override fun onServiceResolved(resolved: NsdServiceInfo) {
                try {
                    if (gen == discoveryGen.get()) {
                        @Suppress("DEPRECATION")
                        val addr = resolved.host
                        if (addr is Inet4Address
                            && !addr.isLoopbackAddress
                            && !addr.isMulticastAddress
                            && !addr.isAnyLocalAddress
                            && (addr.isSiteLocalAddress || addr.isLinkLocalAddress)
                        ) {
                            val host = addr.hostAddress
                            if (isValidLanIpv4(host) && isValidPort(resolved.port)) {
                                val safeName = sanitizeServiceName(resolved.serviceName)
                                onFound(DiscoveredReceiver(safeName, host!!, resolved.port))
                            }
                        }
                    }
                } finally {
                    synchronized(resolveLock) {
                        resolveInFlight = false
                    }
                    drainResolveQueue(mgr, gen, onFound)
                }
            }
        })
    }

    fun stopDiscovery() {
        discoveryGen.incrementAndGet()
        synchronized(resolveLock) {
            resolveQueue.clear()
            resolveInFlight = false
        }
        discListener?.let {
            try {
                nsdManager?.stopServiceDiscovery(it)
            } catch (_: Exception) {
            }
        }
        discListener = null
    }

    /**
     * Wi-Fi Direct fallback when AP isolation blocks mDNS or LAN UDP traffic.
     * Populates {@code p2pDeviceAddress} without placing a MAC address into {@code host}.
     */
    @SuppressLint("MissingPermission")
    fun startWifiDirectFallback(onPeersFound: (List<DiscoveredReceiver>) -> Unit) {
        val mgr = wifiP2pManager ?: return
        val channel = p2pChannel ?: mgr.initialize(context, context.mainLooper, null).also {
            p2pChannel = it
        }
        mgr.discoverPeers(channel, object : WifiP2pManager.ActionListener {
            override fun onSuccess() {
                mgr.requestPeers(channel) { peers ->
                    val list = peers.deviceList.map { dev ->
                        DiscoveredReceiver(
                            name = "P2P: ${sanitizeServiceName(dev.deviceName)}",
                            host = "",
                            port = DEFAULT_PORT,
                            pinHint = null,
                            p2pDeviceAddress = dev.deviceAddress
                        )
                    }
                    onPeersFound(list)
                }
            }
            override fun onFailure(reason: Int) {}
        })
    }

    @SuppressLint("MissingPermission")
    fun connectWifiDirectPeer(
        deviceAddress: String,
        onConnected: (DiscoveredReceiver) -> Unit,
        onFailure: (String) -> Unit = {}
    ) {
        val mgr = wifiP2pManager ?: run {
            onFailure("Wi-Fi Direct unavailable")
            return
        }
        if (deviceAddress.isBlank()) {
            onFailure("Invalid Wi-Fi Direct device address")
            return
        }
        val channel = p2pChannel ?: mgr.initialize(context, context.mainLooper, null).also {
            p2pChannel = it
        }
        val cfg = WifiP2pConfig().apply {
            this.deviceAddress = deviceAddress
            this.groupOwnerIntent = 0
        }
        mgr.connect(channel, cfg, object : WifiP2pManager.ActionListener {
            override fun onSuccess() {
                pollP2pConnectionInfo(mgr, channel, retriesLeft = 12, onConnected, onFailure)
            }

            override fun onFailure(reason: Int) {
                onFailure("Wi-Fi Direct connect failed ($reason)")
            }
        })
    }

    private fun pollP2pConnectionInfo(
        mgr: WifiP2pManager,
        channel: WifiP2pManager.Channel,
        retriesLeft: Int,
        onConnected: (DiscoveredReceiver) -> Unit,
        onFailure: (String) -> Unit
    ) {
        if (released.get()) return
        mgr.requestConnectionInfo(channel) { info ->
            if (released.get()) return@requestConnectionInfo
            val goIp = info?.groupOwnerAddress?.hostAddress
            if (info != null && info.groupFormed && isValidLanIpv4(goIp)) {
                onConnected(DiscoveredReceiver("P2P Receiver", goIp!!, DEFAULT_PORT))
            } else if (retriesLeft > 0) {
                mainHandler.postDelayed({
                    pollP2pConnectionInfo(mgr, channel, retriesLeft - 1, onConnected, onFailure)
                }, 500L)
            } else {
                onFailure("Wi-Fi Direct group owner IP unavailable")
            }
        }
    }

    @Suppress("DEPRECATION")
    fun findLanNetwork(): Network? {
        val cm = connectivityManager ?: return null
        return try {
            cm.allNetworks.firstOrNull { net ->
                val caps = cm.getNetworkCapabilities(net) ?: return@firstOrNull false
                (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                    || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))
                    && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            }
        } catch (_: Throwable) {
            null
        }
    }

    fun bindSocketToLan(socket: java.net.DatagramSocket) {
        val net = findLanNetwork() ?: return
        try {
            net.bindSocket(socket)
        } catch (_: Throwable) {
        }
    }

    fun bindSocketToLan(socket: java.net.Socket) {
        val net = findLanNetwork() ?: return
        try {
            net.bindSocket(socket)
        } catch (_: Throwable) {
        }
    }

    fun getLocalLanIpv4(): String? {
        val cm = connectivityManager
        val net = findLanNetwork()
        if (cm != null && net != null) {
            val lp = cm.getLinkProperties(net)
            val ip = lp?.linkAddresses
                ?.mapNotNull { (it.address as? Inet4Address)?.hostAddress }
                ?.firstOrNull { isValidLanIpv4(it) }
            if (ip != null) return ip
        }
        return try {
            Collections.list(NetworkInterface.getNetworkInterfaces())
                .asSequence()
                .filter { it.isUp && !it.isLoopback }
                .flatMap { Collections.list(it.inetAddresses).asSequence() }
                .mapNotNull { (it as? Inet4Address)?.hostAddress }
                .firstOrNull { isValidLanIpv4(it) }
        } catch (_: Throwable) {
            null
        }
    }

    /**
     * Watches active Wi-Fi/LAN network transitions to trigger debounced UDP socket rebinds
     * only when the active interface or IPv4 address actually changes.
     */
    fun watchNetworkChanges(onNetworkAvailable: () -> Unit) {
        if (released.get()) return
        val cm = connectivityManager ?: return
        stopWatchingNetwork()

        val req = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .addTransportType(NetworkCapabilities.TRANSPORT_ETHERNET)
            .build()

        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val sig = buildNetworkSignature(cm.getLinkProperties(network)) ?: return
                handleSignatureChange(sig, onNetworkAvailable)
            }

            override fun onLinkPropertiesChanged(
                network: Network,
                linkProperties: LinkProperties
            ) {
                val sig = buildNetworkSignature(linkProperties) ?: return
                handleSignatureChange(sig, onNetworkAvailable)
            }
        }
        networkCallback = cb
        cm.registerNetworkCallback(req, cb)
    }

    private fun buildNetworkSignature(lp: LinkProperties?): String? {
        if (lp == null) return null
        val ipv4s = lp.linkAddresses
            .mapNotNull { (it.address as? Inet4Address)?.hostAddress }
            .filter { isValidLanIpv4(it) }
            .sorted()
        if (ipv4s.isEmpty()) return null
        return "${lp.interfaceName ?: ""}|${ipv4s.joinToString(",")}"
    }

    @Synchronized
    private fun handleSignatureChange(sig: String, onNetworkAvailable: () -> Unit) {
        val prev = lastNetworkSignature
        if (prev == null) {
            // Initial registration callback: baseline without forcing a spurious rebind
            lastNetworkSignature = sig
            return
        }
        if (prev == sig) {
            return
        }
        lastNetworkSignature = sig
        pendingRebindRunnable?.let { mainHandler.removeCallbacks(it) }
        val task = Runnable {
            if (!released.get()) {
                onNetworkAvailable()
            }
        }
        pendingRebindRunnable = task
        mainHandler.postDelayed(task, REBIND_DEBOUNCE_MS)
    }

    fun stopWatchingNetwork() {
        pendingRebindRunnable?.let { mainHandler.removeCallbacks(it) }
        pendingRebindRunnable = null
        synchronized(this) {
            lastNetworkSignature = null
        }
        networkCallback?.let {
            try {
                connectivityManager?.unregisterNetworkCallback(it)
            } catch (_: Exception) {
            }
        }
        networkCallback = null
    }

    fun release() {
        released.set(true)
        mainHandler.removeCallbacksAndMessages(null)
        unregisterTvService()
        stopDiscovery()
        stopWatchingNetwork()
    }

    companion object {
        const val SERVICE_TYPE = "_screenmirror._udp."
        private const val SERVICE_TYPE_NORMALIZED = "_screenmirror._udp"
        const val DEFAULT_PORT = 53515
        const val MIN_UNPRIVILEGED_PORT = 1024
        const val MAX_PORT = 65535
        private const val MAX_SERVICE_NAME_LEN = 32
        private const val REBIND_DEBOUNCE_MS = 500L
        private val IPV4_LITERAL_REGEX = Regex("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$")

        fun isValidPort(port: Int): Boolean = port in MIN_UNPRIVILEGED_PORT..MAX_PORT

        /**
         * Strips optional brackets, optional {@code %zoneId}, and optional {@code ::ffff:}
         * IPv4-mapped IPv6 prefix, and returns a canonicalized literal LAN IPv4 address
         * ({@code "$o0.$o1.$o2.$o3"}), or {@code null} if invalid.
         */
        fun normalizeLanIpv4(raw: String?, allowLoopback: Boolean = false): String? {
            if (raw.isNullOrBlank()) return null
            var candidate = raw.trim()
            if (candidate.startsWith("[") && candidate.endsWith("]") && candidate.length > 2) {
                candidate = candidate.substring(1, candidate.length - 1).trim()
            }
            val zoneIdx = candidate.indexOf('%')
            if (zoneIdx >= 0) {
                candidate = candidate.substring(0, zoneIdx).trim()
            }
            if (candidate.startsWith("::ffff:", ignoreCase = true)) {
                candidate = candidate.substring(7).trim()
            }
            return parseCanonicalLanIpv4(candidate, allowLoopback)
        }

        /**
         * Validates that {@code host} is a literal RFC 1918 private or link-local IPv4 address
         * without performing DNS resolution.
         */
        fun isValidLanIpv4(host: String?, allowLoopback: Boolean = false): Boolean =
            parseCanonicalLanIpv4(host, allowLoopback) != null

        private fun parseCanonicalLanIpv4(host: String?, allowLoopback: Boolean = false): String? {
            if (host.isNullOrBlank()) return null
            val match = IPV4_LITERAL_REGEX.matchEntire(host.trim()) ?: return null
            val o0 = match.groupValues[1].toIntOrNull() ?: return null
            val o1 = match.groupValues[2].toIntOrNull() ?: return null
            val o2 = match.groupValues[3].toIntOrNull() ?: return null
            val o3 = match.groupValues[4].toIntOrNull() ?: return null
            if (o0 !in 0..255 || o1 !in 0..255 || o2 !in 0..255 || o3 !in 0..255) {
                return null
            }
            // RFC 1918 private ranges: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
            // Link-local (Wi-Fi Direct / P2P): 169.254.0.0/16
            val isLan = (o0 == 10) ||
                (o0 == 172 && o1 in 16..31) ||
                (o0 == 192 && o1 == 168) ||
                (o0 == 169 && o1 == 254) ||
                (allowLoopback && o0 == 127 && o1 == 0 && o2 == 0 && o3 == 1)
            return if (isLan) "$o0.$o1.$o2.$o3" else null
        }

        fun sanitizeServiceName(raw: String?): String {
            if (raw.isNullOrBlank()) return "Receiver"
            val cleaned = buildString(MAX_SERVICE_NAME_LEN) {
                for (ch in raw.trim()) {
                    if (length >= MAX_SERVICE_NAME_LEN) break
                    if (ch in ' '..'~') {
                        append(ch)
                    }
                }
            }.trim()
            return cleaned.ifEmpty { "Receiver" }
        }

        fun buildDeepLink(ip: String, port: Int): String = "sm://$ip:$port"

        /**
         * Safely parses a target endpoint ({@code IPv4:port}, bare {@code IPv4}, or {@code sm://})
         * without DNS resolution or unsafe {@code substringBeforeLast(':')} splitting.
         */
        fun parseTargetEndpoint(raw: String?, allowLoopback: Boolean = false): DiscoveredReceiver? {
            if (raw == null) return null
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.length > 256) return null
            if (trimmed.startsWith("sm://", ignoreCase = true)) {
                return parseDeepLink(trimmed)
            }
            val parts = trimmed.split(':')
            if (parts.size > 2) return null
            val host = parts[0].trim()
            if (!isValidLanIpv4(host, allowLoopback)) return null
            val port = if (parts.size == 2) {
                parts[1].trim().toIntOrNull() ?: return null
            } else {
                DEFAULT_PORT
            }
            if (!isValidPort(port)) return null
            return DiscoveredReceiver("Manual Receiver", host, port, null)
        }

        fun parseDeepLink(raw: String): DiscoveredReceiver? {
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.length > 256) return null

            if (trimmed.startsWith("sm://", ignoreCase = true)) {
                val uri = Uri.parse(trimmed)
                if (!uri.scheme.equals("sm", ignoreCase = true)) return null
                if (!uri.userInfo.isNullOrEmpty()) return null
                val path = uri.path
                if (!path.isNullOrEmpty() && path != "/") return null

                val host = uri.host ?: return null
                if (!isValidLanIpv4(host)) return null

                val port = if (uri.port == -1) DEFAULT_PORT else uri.port
                if (!isValidPort(port)) return null

                val pin = uri.getQueryParameter("pin")
                if (pin != null && !PairingAuth.isValidPinFormat(pin)) {
                    return null
                }
                return DiscoveredReceiver("QR Receiver", host, port, pin)
            }

            return parseTargetEndpoint(trimmed)
        }

        private fun interfacePriority(name: String?): Int {
            val n = (name ?: "").lowercase()
            if (n.startsWith("tun") || n.startsWith("tap") || n.startsWith("ppp")
                || n.startsWith("rmnet") || n.startsWith("ccmni")
                || n.startsWith("dummy") || n.startsWith("v4-")
            ) {
                return 100
            }
            if (n == "wlan0") return 0
            if (n == "eth0") return 1
            if (n.startsWith("wlan") || n.startsWith("eth") || n.startsWith("ap")) return 2
            return 10
        }

        fun getLocalIpv4Address(context: Context): String {
            try {
                var bestIp: String? = null
                var bestPrio = Int.MAX_VALUE
                val interfaces = Collections.list(NetworkInterface.getNetworkInterfaces())
                for (intf in interfaces) {
                    if (!intf.isUp || intf.isLoopback) continue
                    val prio = interfacePriority(intf.name)
                    if (prio >= 100) continue
                    for (addr in Collections.list(intf.inetAddresses)) {
                        if (addr is Inet4Address && !addr.isLoopbackAddress) {
                            val candidate = addr.hostAddress ?: continue
                            if (isValidLanIpv4(candidate) && prio < bestPrio) {
                                bestIp = candidate
                                bestPrio = prio
                            }
                        }
                    }
                }
                if (bestIp != null) return bestIp

                val wifiMgr = context.applicationContext
                    .getSystemService(Context.WIFI_SERVICE) as? WifiManager
                @Suppress("DEPRECATION")
                val ipInt = wifiMgr?.connectionInfo?.ipAddress ?: 0
                if (ipInt != 0) {
                    val candidate = "${ipInt and 0xff}.${ipInt shr 8 and 0xff}.${ipInt shr 16 and 0xff}.${ipInt shr 24 and 0xff}"
                    if (isValidLanIpv4(candidate)) {
                        return candidate
                    }
                }
            } catch (_: Exception) {
            }
            return "0.0.0.0"
        }
    }
}
