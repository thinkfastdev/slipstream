package com.slipstream.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.service.quicksettings.TileService
import android.util.Log
import androidx.core.app.NotificationCompat
import com.slipstream.android.R
import com.slipstream.android.nativebridge.NativeEngine
import com.slipstream.android.nativebridge.SocketProtector
import com.slipstream.android.ui.AppLanguage
import com.slipstream.android.ui.MainActivity
import com.slipstream.android.ui.stringsFor
import hev.htproxy.TProxyService
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.File
import java.net.Inet6Address

class SlipstreamVpnService : VpnService() {

    private var tunInterface: ParcelFileDescriptor? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var lastNetworkHandle: Long? = null
    private var currentIpv6Enabled: Boolean = false
    private var currentProxyOnly: Boolean = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
                return START_NOT_STICKY
            }
            ACTION_START_PROXY_ONLY -> {
                stopTunnel(stopService = false)
                startProxyOnly()
                return START_STICKY
            }
            ACTION_RESTART -> {
                val wasProxyOnly = currentProxyOnly
                stopTunnel(stopService = false)
                if (wasProxyOnly) startProxyOnly() else startVpnTunnel()
                return START_STICKY
            }
            else -> {
                startVpnTunnel()
                return START_STICKY
            }
        }
    }

    private fun startProxyOnly() {
        val dataDir = filesDir.absolutePath
        if (!NativeEngine.ensureInitialized(dataDir)) {
            Log.e(TAG, "NativeEngine initialization failed")
            stopSelf()
            return
        }

        val boundPort = NativeEngine.nativeStartProxy(DEFAULT_SOCKS_PORT, null)
        if (boundPort <= 0) {
            Log.e(TAG, "Failed to bind local SOCKS5 proxy")
            stopSelf()
            return
        }

        currentProxyOnly = true
        currentIpv6Enabled = detectUnderlyingIpv6()
        _proxyOnly.value = true
        _ipv6Active.value = currentIpv6Enabled
        _socksPort.value = boundPort
        _isRunning.value = true

        val s = stringsFor(AppLanguage.load(this))
        startForegroundCompat(
            buildNotification(
                title = s.notifProxyTitle,
                text = s.notifProxyText(boundPort),
                stopLabel = s.notifStop,
            )
        )
        registerNetworkCallback()
        requestTileUpdate()
        Log.i(TAG, "Slipstream started in Proxy-Only mode on 127.0.0.1:$boundPort")
    }

    private fun startVpnTunnel() {
        val dataDir = filesDir.absolutePath
        if (!NativeEngine.ensureInitialized(dataDir)) {
            Log.e(TAG, "NativeEngine initialization failed")
            stopSelf()
            return
        }

        // Clean any prior session before starting fresh.
        try {
            if (TProxyService.TProxyIsRunning()) {
                TProxyService.TProxyStopService()
            }
        } catch (_: Exception) {}
        NativeEngine.nativeStopProxy()
        try { tunInterface?.close() } catch (_: Exception) {}
        tunInterface = null

        val status = NativeEngine.getStatus()
        var cfg = status.config

        // If the user explicitly configured strict Android Private DNS (hostname mode),
        // avoid blocking TCP/853 DoT so Android's strict resolver never loses connectivity.
        val privateDnsMode = try {
            android.provider.Settings.Global.getString(contentResolver, "private_dns_mode") ?: "opportunistic"
        } catch (_: Exception) {
            "opportunistic"
        }
        if (privateDnsMode == "hostname" && cfg.blockDotPort853) {
            cfg = cfg.copy(blockDotPort853 = false)
            NativeEngine.nativeUpdateConfigJson(cfg.toJsonString())
        }

        // 1. Detect real underlying IPv6 BEFORE opening TUN so IPv4-only Wi-Fi never gets a fake IPv6 route!
        val hasIpv6 = detectUnderlyingIpv6()
        currentIpv6Enabled = hasIpv6
        currentProxyOnly = false

        // 2. Start local Rust SOCKS5 DPI + Sticky DoH engine first.
        val protector = SocketProtector { fd -> protect(fd) }
        val boundPort = NativeEngine.nativeStartProxy(DEFAULT_SOCKS_PORT, protector)
        if (boundPort <= 0) {
            Log.e(TAG, "Failed to start local Rust SOCKS5 proxy")
            _isRunning.value = false
            stopSelf()
            return
        }

        // 3. Build Android TUN interface (real public DNS IPs so fallback never blackholes!).
        val builder = Builder()
            .setSession("Slipstream DPI Bypass")
            .setMtu(TUN_MTU)
            .addAddress(TUN_IPV4, 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("94.140.14.14")
            .addDnsServer("8.8.8.8")

        if (hasIpv6) {
            builder.addAddress(TUN_IPV6, 128)
            builder.addRoute("::", 0)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        // Always exclude Slipstream itself so DoH, Auto-Tune, and outbound sockets never loop into TUN.
        try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}

        // Apply per-app split tunneling exclusions (banking apps, e-Devlet, games).
        for (pkg in cfg.excludedApps) {
            if (pkg.isBlank() || pkg == packageName) continue
            try {
                builder.addDisallowedApplication(pkg)
            } catch (_: PackageManager.NameNotFoundException) {
                // App not installed on this device.
            } catch (e: Exception) {
                Log.w(TAG, "Could not exclude app $pkg: ${e.message}")
            }
        }

        val pfd = try {
            builder.establish()
        } catch (e: Exception) {
            Log.e(TAG, "VpnService.Builder.establish() failed", e)
            null
        }

        if (pfd == null) {
            Log.e(TAG, "VPN permission missing or TUN establish returned null")
            NativeEngine.nativeStopProxy()
            _isRunning.value = false
            requestTileUpdate()
            stopSelf()
            return
        }

        tunInterface = pfd

        // 4. Write hev-socks5-tunnel (lwIP) config pointing TUN -> 127.0.0.1:<boundPort>.
        val tproxyConfig = writeTProxyConfig(boundPort, hasIpv6)
        val stratLabel = when (cfg.defaultStrategy) {
            "sni_split" -> "SNI Split"
            "tls_record_split" -> "TLS Record Split"
            "multi_split" -> "Multi Split"
            "oob_split" -> "OOB Split"
            "disorder_ttl" -> "Disorder Low-TTL"
            else -> cfg.defaultStrategy
        }
        val s = stringsFor(AppLanguage.load(this))
        startForegroundCompat(
            buildNotification(
                title = s.notifActiveTitle,
                text = "$stratLabel • DoH • ${if (hasIpv6) "IPv4+IPv6" else "IPv4"}",
                stopLabel = s.notifStop,
            )
        )

        val started = try {
            TProxyService.TProxyStartService(tproxyConfig.absolutePath, pfd.fd)
        } catch (e: Throwable) {
            Log.e(TAG, "TProxyStartService threw exception", e)
            false
        }

        if (!started) {
            Log.e(TAG, "hev-socks5-tunnel TProxyStartService failed")
            stopTunnel()
            return
        }

        registerNetworkCallback()
        _proxyOnly.value = false
        _ipv6Active.value = hasIpv6
        _socksPort.value = boundPort
        _isRunning.value = true
        requestTileUpdate()
        Log.i(
            TAG,
            "Slipstream VPN started (hev-socks5-tunnel -> 127.0.0.1:$boundPort, ipv6=$hasIpv6, excluded=${cfg.excludedApps.size})",
        )
    }

    private fun writeTProxyConfig(socksPort: Int, enableIpv6: Boolean): File {
        val file = File(filesDir, "tproxy.yml")
        val sb = StringBuilder()
        sb.appendLine("tunnel:")
        sb.appendLine("  mtu: $TUN_MTU")
        sb.appendLine("  ipv4: $TUN_IPV4")
        if (enableIpv6) {
            sb.appendLine("  ipv6: '$TUN_IPV6'")
        }
        sb.appendLine("socks5:")
        sb.appendLine("  port: $socksPort")
        sb.appendLine("  address: 127.0.0.1")
        sb.appendLine("  udp: 'udp'")
        sb.appendLine("misc:")
        sb.appendLine("  task-stack-size: 131072")
        sb.appendLine("  tcp-buffer-size: 65536")
        sb.appendLine("  connect-timeout: 10000")
        sb.appendLine("  tcp-read-write-timeout: 300000")
        sb.appendLine("  udp-read-write-timeout: 60000")
        sb.appendLine("  log-level: warn")
        file.writeText(sb.toString())
        return file
    }

    private fun detectUnderlyingIpv6(): Boolean {
        return try {
            val cm = getSystemService(ConnectivityManager::class.java) ?: return false
            val active = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(active)
            // If active network is already our VPN, don't inspect it.
            if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                return currentIpv6Enabled
            }
            val lp = cm.getLinkProperties(active) ?: return false
            lp.linkAddresses.any { la ->
                val addr = la.address
                addr is Inet6Address &&
                    !addr.isLinkLocalAddress &&
                    !addr.isLoopbackAddress &&
                    !addr.isSiteLocalAddress &&
                    !addr.isMulticastAddress
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun stopTunnel(stopService: Boolean = true) {
        unregisterNetworkCallback()
        try {
            if (TProxyService.TProxyIsRunning()) {
                TProxyService.TProxyStopService()
            }
        } catch (_: Exception) {}
        NativeEngine.nativeStopProxy()
        try { tunInterface?.close() } catch (_: Exception) {}
        tunInterface = null
        _isRunning.value = false
        _proxyOnly.value = false
        _socksPort.value = 0
        requestTileUpdate()

        if (stopService) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
        Log.i(TAG, "Slipstream service stopped cleanly")
    }

    override fun onRevoke() {
        stopTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel(stopService = false)
        super.onDestroy()
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun buildNotification(title: String, text: String, stopLabel: String): Notification {
        ensureNotificationChannel()

        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, SlipstreamVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_slipstream_tile)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setSilent(true)
            .setContentIntent(openIntent)
            .addAction(0, stopLabel, stopIntent)
            .build()
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val mgr = getSystemService(NotificationManager::class.java)
            if (mgr.getNotificationChannel(CHANNEL_ID) == null) {
                val ch = NotificationChannel(
                    CHANNEL_ID,
                    "Slipstream VPN Durumu",
                    NotificationManager.IMPORTANCE_LOW,
                ).apply {
                    description = "Yerel DPI bypass servisinin çalışma durumunu gösterir"
                    setShowBadge(false)
                }
                mgr.createNotificationChannel(ch)
            }
        }
    }

    private fun registerNetworkCallback() {
        unregisterNetworkCallback()
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val handle = network.networkHandle
                if (lastNetworkHandle != null && lastNetworkHandle != handle) {
                    Log.i(TAG, "Underlying network changed ($lastNetworkHandle -> $handle)")
                    NativeEngine.nativeOnNetworkChanged()
                    if (!currentProxyOnly) {
                        val lp = cm.getLinkProperties(network)
                        val nextIpv6 = lp?.linkAddresses?.any { la ->
                            val a = la.address
                            a is Inet6Address &&
                                !a.isLinkLocalAddress &&
                                !a.isLoopbackAddress &&
                                !a.isSiteLocalAddress &&
                                !a.isMulticastAddress
                        } ?: false
                        if (nextIpv6 != currentIpv6Enabled) {
                            Log.i(TAG, "IPv6 capability changed ($currentIpv6Enabled -> $nextIpv6), rebuilding TUN")
                            restartIfRunning(applicationContext)
                        }
                    }
                }
                lastNetworkHandle = handle
            }
        }
        try {
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        } catch (_: Exception) {}
    }

    private fun unregisterNetworkCallback() {
        val cb = networkCallback ?: return
        networkCallback = null
        lastNetworkHandle = null
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        try { cm.unregisterNetworkCallback(cb) } catch (_: Exception) {}
    }

    private fun requestTileUpdate() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            try {
                TileService.requestListeningState(
                    this,
                    ComponentName(this, SlipstreamTileService::class.java),
                )
            } catch (_: Exception) {}
        }
    }

    companion object {
        private const val TAG = "SlipstreamVpnService"
        private const val CHANNEL_ID = "slipstream_vpn_channel"
        private const val NOTIFICATION_ID = 1777
        private const val TUN_MTU = 1400
        private const val TUN_IPV4 = "198.18.0.1"
        private const val TUN_IPV6 = "fc00::1"
        const val DEFAULT_SOCKS_PORT = 10808

        const val ACTION_START = "com.slipstream.android.action.START"
        const val ACTION_START_PROXY_ONLY = "com.slipstream.android.action.START_PROXY_ONLY"
        const val ACTION_STOP = "com.slipstream.android.action.STOP"
        const val ACTION_RESTART = "com.slipstream.android.action.RESTART"

        private val _isRunning = MutableStateFlow(false)
        val isRunningFlow: StateFlow<Boolean> = _isRunning.asStateFlow()

        private val _proxyOnly = MutableStateFlow(false)
        val proxyOnlyFlow: StateFlow<Boolean> = _proxyOnly.asStateFlow()

        private val _ipv6Active = MutableStateFlow(false)
        val ipv6ActiveFlow: StateFlow<Boolean> = _ipv6Active.asStateFlow()

        private val _socksPort = MutableStateFlow(0)
        val socksPortFlow: StateFlow<Int> = _socksPort.asStateFlow()

        fun start(context: Context) {
            val intent = Intent(context, SlipstreamVpnService::class.java).setAction(ACTION_START)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun startProxyOnly(context: Context) {
            val intent = Intent(context, SlipstreamVpnService::class.java)
                .setAction(ACTION_START_PROXY_ONLY)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, SlipstreamVpnService::class.java).setAction(ACTION_STOP)
            context.startService(intent)
        }

        fun restartIfRunning(context: Context) {
            if (_isRunning.value) {
                val intent = Intent(context, SlipstreamVpnService::class.java).setAction(ACTION_RESTART)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(intent)
                } else {
                    context.startService(intent)
                }
            }
        }
    }
}
