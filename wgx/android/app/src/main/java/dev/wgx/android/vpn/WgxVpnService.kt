package dev.wgx.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import com.wireguard.android.backend.GoBackend
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import dev.wgx.android.R
import dev.wgx.android.core.AppSplitMode
import dev.wgx.android.core.Base64Codec
import dev.wgx.android.core.CidrRouter
import dev.wgx.android.core.PairingPayload
import dev.wgx.android.core.PinnedHttpsClient
import dev.wgx.android.core.RendezvousAuth
import dev.wgx.android.core.RouteMode
import dev.wgx.android.ui.MainActivity
import java.net.Inet4Address
import java.net.InetAddress
import java.net.Socket

class WgxVpnService : VpnService() {
    companion object {
        const val ACTION_START = "dev.wgx.android.ACTION_START"
        const val ACTION_STOP = "dev.wgx.android.ACTION_STOP"
        const val ACTION_RELOAD = "dev.wgx.android.ACTION_RELOAD"

        private const val CHANNEL_ID = "wgx_vpn_channel"
        private const val NOTIF_ID = 1001
        private const val IFACE_NAME = "wgx0"

        private const val TICK_MS = 10_000L
        private const val STARTUP_GRACE_MS = 20_000L
        private const val UNHEALTHY_MS = 60_000L
        private const val REFRESH_GAP_MS = 300_000L
        private const val MIN_REPORT_GAP_MS = 30_000L
        private const val BASE_BACKOFF_MS = 30_000L
        private const val MAX_BACKOFF_MS = 300_000L

        fun start(context: Context) {
            val intent = Intent(context, WgxVpnService::class.java).setAction(ACTION_START)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, WgxVpnService::class.java).setAction(ACTION_STOP)
            context.startService(intent)
        }

        fun reloadIfActive(context: Context) {
            val state = WgxState.snapshot.value.connState
            if (state == TunnelConnState.CONNECTED || state == TunnelConnState.CONNECTING) {
                val intent = Intent(context, WgxVpnService::class.java).setAction(ACTION_RELOAD)
                context.startService(intent)
            }
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var controlJob: Job? = null

    @Volatile
    private var tunnelHandle: Int = -1

    @Volatile
    private var currentPort: Int = 0

    @Volatile
    private var activeServerPubHex: String = ""

    @Volatile
    private var activeEndpointIp: String = ""

    override fun onCreate() {
        super.onCreate()
        WgxState.initLogFile(this)
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnelAndSelf()
                return START_NOT_STICKY
            }
            ACTION_RELOAD -> {
                startForegroundCompat("正在重载分流规则...")
                restartSession()
                return START_STICKY
            }
            else -> {
                startForegroundCompat("正在启动 WGX 隧道...")
                restartSession()
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        WgxState.log("W", "系统撤销了 VPN 授权，停止隧道")
        stopTunnelAndSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        teardownTunnel()
        scope.cancel()
        super.onDestroy()
    }

    private fun restartSession() {
        val prev = controlJob
        controlJob = scope.launch {
            prev?.cancelAndJoin()
            teardownTunnel()
            runTunnelSession()
        }
    }

    private fun stopTunnelAndSelf() {
        controlJob?.cancel()
        teardownTunnel()
        WgxState.update {
            it.copy(
                connState = TunnelConnState.DISCONNECTED,
                errorMessage = "",
                lastHandshakeEpochSec = 0L,
                rxBytes = 0L,
                txBytes = 0L,
            )
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private suspend fun runTunnelSession() {
        val settings = WgxPrefs.load(this)
        val profile = settings.profile
        if (profile == null) {
            WgxState.log("E", "尚未导入配对码，无法连接")
            WgxState.update { it.copy(connState = TunnelConnState.ERROR, errorMessage = "请先扫码或粘贴配对码") }
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        WgxState.update {
            it.copy(
                connState = TunnelConnState.CONNECTING,
                errorMessage = "",
                lastHandshakeEpochSec = 0L,
                rxBytes = 0L,
                txBytes = 0L,
            )
        }

        // Step 1: Resolve server endpoint IP and perform fast pre-flight 443 lookup before builder.establish().
        val resolvedEpIp = try {
            resolveEndpointIpv4(profile.endpoint)
        } catch (e: Exception) {
            val msg = "解析服务端地址失败: ${e.message}"
            WgxState.log("E", msg)
            WgxState.update { it.copy(connState = TunnelConnState.ERROR, errorMessage = msg) }
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        var activePort = if (settings.lastPort in 1..65535) settings.lastPort else profile.port
        var activeEpoch = settings.lastEpoch
        var prefetched = false

        try {
            val outcome = performRendezvousPost(profile, resolvedEpIp, state = "", timeoutMs = 4_000, useProtect = false)
            val parsed = RendezvousAuth.parsePage(outcome.body)
            if (parsed.port > 0) {
                activePort = parsed.port
                activeEpoch = parsed.epoch
                prefetched = true
                WgxPrefs.saveLastEndpoint(this, activePort, activeEpoch)
                WgxState.update {
                    it.copy(
                        lastLookupLatencyMs = outcome.latencyMs,
                        lastLookupStatus = "ok (preflight)",
                    )
                }
                WgxState.log("I", "启动前对齐端口 -> $activePort (epoch=$activeEpoch, ${outcome.latencyMs} ms)")
            } else {
                WgxState.update {
                    it.copy(
                        lastLookupLatencyMs = outcome.latencyMs,
                        lastLookupStatus = "empty_node",
                    )
                }
                WgxState.log("W", "启动前取号返回空节点，沿用端口 $activePort")
            }
        } catch (e: Exception) {
            WgxState.update {
                it.copy(
                    lastLookupLatencyMs = -1L,
                    lastLookupStatus = e.message ?: "preflight failed",
                )
            }
            WgxState.log("W", "启动前取号失败 (${e.message})，沿用缓存端口 $activePort")
        }

        // Step 2: Compute CIDR split routes and configure Android VpnService.Builder.
        val allowedPrefixes = try {
            val vpnSubnet = CidrRouter.deriveVpnSubnet(profile.clientIp)
            val customCidrs = CidrRouter.parseCidrList(
                settings.customCidrsText.lines().filter { it.isNotBlank() }
            )
            CidrRouter.computeAllowedIps(
                mode = settings.routeMode,
                vpnSubnet = vpnSubnet,
                customMode = settings.customMode,
                customExcludeLan = settings.customExcludeLan,
                customCidrs = customCidrs,
            )
        } catch (e: Exception) {
            val msg = "计算分流路由失败: ${e.message}"
            WgxState.log("E", msg)
            WgxState.update { it.copy(connState = TunnelConnState.ERROR, errorMessage = msg) }
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        val tunFd: ParcelFileDescriptor?
        try {
            val builder = Builder()
            builder.setSession("wgx:${profile.name}")
            builder.setMtu(1280)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            val clientPrefix = CidrRouter.parsePrefix(profile.clientIp)
            builder.addAddress(clientPrefix.hostString(), clientPrefix.bits)

            val dnsServers = profile.dns.ifEmpty { listOf("1.1.1.1", "8.8.8.8") }
            for (dns in dnsServers) {
                builder.addDnsServer(dns)
            }

            var sawDefault = false
            for (p in allowedPrefixes) {
                if (p.bits == 0) sawDefault = true
                builder.addRoute(p.hostString(), p.bits)
            }
            if (!sawDefault) {
                builder.allowFamily(OsConstants.AF_INET)
                builder.allowFamily(OsConstants.AF_INET6)
            }

            applyPerAppRouting(builder, settings)

            builder.setBlocking(true)
            setUnderlyingNetworks(null)
            tunFd = builder.establish()
        } catch (e: Exception) {
            val msg = "建立系统 VPN 网卡失败: ${e.message}"
            WgxState.log("E", msg)
            WgxState.update { it.copy(connState = TunnelConnState.ERROR, errorMessage = msg) }
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        if (tunFd == null) {
            val msg = "系统拒绝创建 VPN 隧道（可能尚未授权）"
            WgxState.log("E", msg)
            WgxState.update { it.copy(connState = TunnelConnState.ERROR, errorMessage = msg) }
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        // Step 3: Start wireguard-go via JNI wgTurnOn and protect UDP sockets.
        val privHex = RendezvousAuth.bytesToHex(Base64Codec.decodeStd(profile.clientPrivateKey))
        val pubHex = RendezvousAuth.bytesToHex(Base64Codec.decodeStd(profile.serverPublicKey))
        val pskHex = if (profile.presharedKey.isNotBlank()) {
            RendezvousAuth.bytesToHex(Base64Codec.decodeStd(profile.presharedKey))
        } else {
            ""
        }
        val uapiConfig = buildFullUapiConfig(privHex, pubHex, pskHex, resolvedEpIp, activePort)

        val handle = try {
            tunFd.use { pfd ->
                GoBackend.wgTurnOn(IFACE_NAME, pfd.detachFd(), uapiConfig)
            }
        } catch (e: Throwable) {
            -1
        }
        if (handle < 0) {
            val msg = "libwg-go 启动失败 (code=$handle)"
            WgxState.log("E", msg)
            WgxState.update { it.copy(connState = TunnelConnState.ERROR, errorMessage = msg) }
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        tunnelHandle = handle
        currentPort = activePort
        activeServerPubHex = pubHex
        activeEndpointIp = resolvedEpIp

        val sock4 = GoBackend.wgGetSocketV4(handle)
        val sock6 = GoBackend.wgGetSocketV6(handle)
        if (sock4 >= 0) protect(sock4)
        if (sock6 >= 0) protect(sock6)

        pulseHandshake(handle, pubHex)

        WgxState.update {
            it.copy(
                connState = TunnelConnState.CONNECTED,
                activePort = activePort,
                activeEpoch = activeEpoch,
                routeCount = allowedPrefixes.size,
                errorMessage = "",
            )
        }
        startForegroundCompat("已连接 $resolvedEpIp:$activePort (${settings.routeMode.label})")
        WgxState.log("I", "隧道已上线 -> $resolvedEpIp:$activePort, 路由 ${allowedPrefixes.size} 条 (${settings.routeMode.wireValue})")

        // Step 4: Self-healing monitor loop (10s ticks, read-first -> report-down -> wgSetConfig hot-swap).
        monitorLoop(profile, resolvedEpIp, handle, prefetched)
    }

    private suspend fun monitorLoop(
        profile: PairingPayload,
        resolvedEpIp: String,
        handle: Int,
        initialPrefetched: Boolean,
    ) {
        val startedAt = System.currentTimeMillis()
        var lastRefresh = if (initialPrefetched) startedAt else 0L
        var lastReport = 0L
        var nextAttempt = 0L
        var backoff = 0L

        while (scope.isActive && tunnelHandle == handle) {
            try {
                delay(TICK_MS)
                if (tunnelHandle != handle) break

                val stats = readPeerStats(handle)
                WgxState.update {
                    it.copy(
                        lastHandshakeEpochSec = stats.lastHandshakeSec,
                        rxBytes = stats.rxBytes,
                        txBytes = stats.txBytes,
                    )
                }

                val now = System.currentTimeMillis()
                val hsMs = stats.lastHandshakeSec * 1000L
                val healthy = if (hsMs > 0L) {
                    (now - hsMs) < UNHEALTHY_MS
                } else {
                    (now - startedAt) < STARTUP_GRACE_MS
                }

                if (healthy) {
                    backoff = 0L
                    nextAttempt = 0L
                    if (lastRefresh == 0L || (now - lastRefresh) >= REFRESH_GAP_MS) {
                        lastRefresh = now
                        runCatching {
                            performRendezvousPost(profile, resolvedEpIp, state = "", timeoutMs = 5_000, useProtect = true)
                        }.onSuccess { outcome ->
                            val parsed = RendezvousAuth.parsePage(outcome.body)
                            WgxState.update {
                                it.copy(
                                    lastLookupLatencyMs = outcome.latencyMs,
                                    lastLookupStatus = if (parsed.port > 0) "ok (refresh)" else "empty",
                                )
                            }
                            if (parsed.port > 0 && parsed.port != currentPort) {
                                applyHotPortUpdate(handle, parsed.port, parsed.epoch, "periodic-refresh")
                            }
                        }
                    }
                    continue
                }

                if (nextAttempt > 0L && now < nextAttempt) {
                    continue
                }

                // Read-first before reporting down.
                var rotatedByRead = false
                runCatching {
                    performRendezvousPost(profile, resolvedEpIp, state = "", timeoutMs = 5_000, useProtect = true)
                }.onSuccess { outcome ->
                    val parsed = RendezvousAuth.parsePage(outcome.body)
                    WgxState.update {
                        it.copy(
                            lastLookupLatencyMs = outcome.latencyMs,
                            lastLookupStatus = if (parsed.port > 0) "ok (read-check)" else "empty",
                        )
                    }
                    if (parsed.port > 0 && parsed.port != currentPort) {
                        applyHotPortUpdate(handle, parsed.port, parsed.epoch, "read-check")
                        backoff = 0L
                        nextAttempt = 0L
                        rotatedByRead = true
                    }
                }
                if (rotatedByRead) continue

                if (lastReport > 0L && (now - lastReport) < MIN_REPORT_GAP_MS) {
                    continue
                }
                lastReport = now

                try {
                    val downOutcome = performRendezvousPost(profile, resolvedEpIp, state = "down", timeoutMs = 8_000, useProtect = true)
                    val parsed = RendezvousAuth.parsePage(downOutcome.body)
                    WgxState.update {
                        it.copy(
                            lastLookupLatencyMs = downOutcome.latencyMs,
                            lastLookupStatus = if (parsed.port > 0) "ok (down)" else "empty",
                        )
                    }
                    if (parsed.port > 0 && parsed.port != currentPort) {
                        applyHotPortUpdate(handle, parsed.port, parsed.epoch, "report-down")
                        backoff = 0L
                        nextAttempt = 0L
                    } else {
                        backoff = if (backoff == 0L) BASE_BACKOFF_MS else minOf(backoff * 2L, MAX_BACKOFF_MS)
                        val delayMs = maxOf(backoff, parsed.retrySeconds * 1000L).coerceAtMost(MAX_BACKOFF_MS)
                        nextAttempt = now + delayMs
                        WgxState.log("W", "服务端未换口，退避 ${delayMs / 1000}s 后重试")
                    }
                } catch (e: Exception) {
                    backoff = if (backoff == 0L) BASE_BACKOFF_MS else minOf(backoff * 2L, MAX_BACKOFF_MS)
                    nextAttempt = now + backoff
                    WgxState.update { it.copy(lastLookupStatus = "err: ${e.message}") }
                    WgxState.log("W", "上报 state=down 失败 (${e.message})，退避 ${backoff / 1000}s")
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                WgxState.log("W", "监控循环异常: ${e.message}")
            }
        }
    }

    private fun applyHotPortUpdate(handle: Int, newPort: Int, epoch: Long, source: String) {
        if (handle < 0 || newPort !in 1..65535) return
        val oldPort = currentPort
        val uapi = "public_key=$activeServerPubHex\nupdate_only=true\nendpoint=$activeEndpointIp:$newPort\n"
        val rc = GoBackend.wgSetConfig(handle, uapi)
        if (rc != 0) {
            WgxState.log("E", "wgSetConfig 热切换端口失败 (rc=$rc)")
            return
        }
        pulseHandshake(handle, activeServerPubHex)
        currentPort = newPort
        WgxPrefs.saveLastEndpoint(this, newPort, epoch)
        WgxState.update { it.copy(activePort = newPort, activeEpoch = epoch) }
        startForegroundCompat("已连接 $activeEndpointIp:$newPort")
        WgxState.log("I", "热切换 Endpoint UDP $oldPort -> $newPort (epoch=$epoch, $source)")
    }

    private fun performRendezvousPost(
        profile: PairingPayload,
        resolvedEpIp: String,
        state: String,
        timeoutMs: Int,
        useProtect: Boolean,
    ) = PinnedHttpsClient.postForm(
        urlStr = profile.rendezvousUrl,
        formBody = RendezvousAuth.buildFormBody(
            clientPrivateKeyBase64 = profile.clientPrivateKey,
            serverPublicKeyBase64 = profile.serverPublicKey,
            presharedKeyBase64 = profile.presharedKey,
            state = state,
        ),
        sniOverride = profile.sni,
        connectHostOverride = resolvedEpIp,
        pins = profile.pins,
        timeoutMs = timeoutMs,
        socketProtector = if (useProtect) ({ sock: Socket -> protect(sock) }) else null,
    )

    private fun teardownTunnel() {
        val h = tunnelHandle
        tunnelHandle = -1
        currentPort = 0
        if (h >= 0) {
            runCatching { GoBackend.wgTurnOff(h) }
        }
    }

    private fun applyPerAppRouting(builder: Builder, settings: WgxSettings) {
        when (settings.appSplitMode) {
            AppSplitMode.NONE -> {
                runCatching { builder.addDisallowedApplication(packageName) }
            }
            AppSplitMode.EXCLUDE -> {
                val excluded = settings.selectedPackages + packageName
                for (pkg in excluded) {
                    runCatching { builder.addDisallowedApplication(pkg) }
                }
            }
            AppSplitMode.INCLUDE -> {
                val included = settings.selectedPackages.filter { it != packageName }
                if (included.isEmpty()) {
                    runCatching { builder.addDisallowedApplication(packageName) }
                } else {
                    for (pkg in included) {
                        runCatching { builder.addAllowedApplication(pkg) }
                    }
                }
            }
        }
    }

    private fun buildFullUapiConfig(
        privHex: String,
        pubHex: String,
        pskHex: String,
        epIp: String,
        epPort: Int,
    ): String {
        val sb = StringBuilder()
        sb.append("private_key=").append(privHex).append('\n')
        sb.append("replace_peers=true\n")
        sb.append("public_key=").append(pubHex).append('\n')
        if (pskHex.isNotEmpty()) {
            sb.append("preshared_key=").append(pskHex).append('\n')
        }
        sb.append("endpoint=").append(epIp).append(':').append(epPort).append('\n')
        sb.append("persistent_keepalive_interval=25\n")
        sb.append("allowed_ip=0.0.0.0/0\n")
        sb.append("allowed_ip=::/0\n")
        return sb.toString()
    }

    private fun pulseHandshake(handle: Int, pubHex: String) {
        GoBackend.wgSetConfig(handle, "public_key=$pubHex\nupdate_only=true\npersistent_keepalive_interval=0\n")
        GoBackend.wgSetConfig(handle, "public_key=$pubHex\nupdate_only=true\npersistent_keepalive_interval=1\n")
        GoBackend.wgSetConfig(handle, "public_key=$pubHex\nupdate_only=true\npersistent_keepalive_interval=25\n")
    }

    private data class PeerStats(
        val lastHandshakeSec: Long = 0L,
        val rxBytes: Long = 0L,
        val txBytes: Long = 0L,
    )

    private fun readPeerStats(handle: Int): PeerStats {
        val raw = GoBackend.wgGetConfig(handle) ?: return PeerStats()
        var hs = 0L
        var rx = 0L
        var tx = 0L
        for (line in raw.lineSequence()) {
            val eq = line.indexOf('=')
            if (eq <= 0) continue
            val k = line.substring(0, eq)
            val v = line.substring(eq + 1).trim()
            when (k) {
                "last_handshake_time_sec" -> hs = v.toLongOrNull() ?: hs
                "rx_bytes" -> rx = v.toLongOrNull() ?: rx
                "tx_bytes" -> tx = v.toLongOrNull() ?: tx
            }
        }
        return PeerStats(lastHandshakeSec = hs, rxBytes = rx, txBytes = tx)
    }

    private fun resolveEndpointIpv4(host: String): String {
        val addrs = InetAddress.getAllByName(host.trim())
        val v4 = addrs.firstOrNull { it is Inet4Address } ?: addrs.firstOrNull()
        return v4?.hostAddress ?: throw IllegalStateException("No address for $host")
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            if (nm.getNotificationChannel(CHANNEL_ID) == null) {
                val ch = NotificationChannel(CHANNEL_ID, "WGX VPN 运行状态", NotificationManager.IMPORTANCE_LOW)
                nm.createNotificationChannel(ch)
            }
        }
    }

    private fun startForegroundCompat(text: String) {
        val pi = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val notif = builder
            .setContentTitle("WGX VPN")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_vpn_key)
            .setContentIntent(pi)
            .setOngoing(true)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }
}
