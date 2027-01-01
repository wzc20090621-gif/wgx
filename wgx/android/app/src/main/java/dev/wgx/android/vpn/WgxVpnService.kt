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
import dev.wgx.android.core.ObfsCodec
import dev.wgx.android.core.PairingPayload
import dev.wgx.android.core.PinnedHttpsClient
import dev.wgx.android.core.RendezvousAuth
import dev.wgx.android.core.RouteMode
import dev.wgx.android.core.Tls443TunnelProxy
import dev.wgx.android.core.TransportMode
import dev.wgx.android.core.UdpObfsProxy
import dev.wgx.android.ui.MainActivity
import java.net.Inet4Address
import java.net.InetAddress
import java.net.Socket
import java.net.URI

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
        private const val UNHEALTHY_MS = 180_000L
        private const val DPI_BLACKHOLE_MS = 30_000L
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

    @Volatile
    private var activeRvIp: String = ""

    @Volatile
    private var activeTransport: String = ""

    @Volatile
    private var udpObfsProxy: UdpObfsProxy? = null

    @Volatile
    private var tls443Proxy: Tls443TunnelProxy? = null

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
                activeTransport = "",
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
        // Zero-DNS-hang rule: if RendezvousURL uses a domain (TLS SNI / ACME cert) while Endpoint is already
        // an IPv4 address (or resolved to resolvedEpIp), connect :443 directly to resolvedEpIp!
        // Only resolve rvHost when rvHost itself is a distinct IPv4 literal or endpoint wasn't an IPv4 literal.
        val epIsIpLiteral = isIpv4Literal(profile.endpoint.trim())
        val resolvedRvIp = runCatching {
            val rvHost = URI(profile.rendezvousUrl).host.orEmpty().trim()
            when {
                rvHost.isEmpty() -> resolvedEpIp
                isIpv4Literal(rvHost) -> rvHost
                epIsIpLiteral -> resolvedEpIp
                rvHost != profile.endpoint.trim() -> resolveEndpointIpv4(rvHost)
                else -> resolvedEpIp
            }
        }.getOrDefault(resolvedEpIp)

        // Hot-start instant connect: if we already have a cached lastPort, launch the WireGuard tunnel
        // IMMEDIATELY (0ms pre-flight wait!) and align via :443 in the background (hot-swapping if rotated).
        // Only run blocking pre-flight lookup when no cached port exists yet.
        var activePort = if (settings.lastPort in 1..65535) settings.lastPort else profile.port
        var activeEpoch = settings.lastEpoch
        var prefetched = false
        val hasCachedPort = settings.lastPort in 1..65535

        if (!hasCachedPort) {
            try {
                val outcome = performRendezvousPost(profile, resolvedRvIp, state = "", timeoutMs = 3_000, useProtect = false)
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

        // Step 3: Choose transport (obfs_udp / tls443 / raw_udp) and start local proxy if needed.
        var chosenTransport = when (settings.transportMode) {
            TransportMode.RAW_UDP -> "raw_udp"
            TransportMode.TLS443 -> "tls443"
            TransportMode.OBFS_UDP -> if (profile.obfsKey.isNotBlank()) "obfs_udp" else "raw_udp"
            TransportMode.AUTO -> if (profile.obfsKey.isNotBlank()) "obfs_udp" else "raw_udp"
        }

        var wgEpIp = resolvedEpIp
        var wgEpPort = activePort

        if (chosenTransport == "obfs_udp") {
            try {
                val junk = if (profile.obfsJunk > 0) profile.obfsJunk else ObfsCodec.DEFAULT_JUNK_COUNT
                val pad = if (profile.obfsPad > 0) profile.obfsPad else ObfsCodec.DEFAULT_MAX_PAD
                val codec = ObfsCodec.fromBase64(profile.obfsKey, junk, pad)
                val px = UdpObfsProxy(
                    codec = codec,
                    remoteIp = resolvedEpIp,
                    remotePort = activePort,
                    socketProtector = { sock -> protect(sock) },
                )
                udpObfsProxy = px
                wgEpIp = "127.0.0.1"
                wgEpPort = px.localPort
                WgxState.log("I", "UDP 混淆代理已就绪 127.0.0.1:${px.localPort} -> $resolvedEpIp:$activePort (Jc=$junk, pad=$pad)")
            } catch (e: Exception) {
                WgxState.log("W", "启动 UDP 混淆代理失败 (${e.message})，回退到原始 UDP")
                chosenTransport = "raw_udp"
            }
        } else if (chosenTransport == "tls443") {
            try {
                val br = Tls443TunnelProxy(
                    profile = profile,
                    connectIp = resolvedRvIp,
                    socketProtector = { sock -> protect(sock) },
                    onLog = { lvl, msg -> WgxState.log(lvl, msg) },
                )
                br.waitConnected(4_000)
                tls443Proxy = br
                wgEpIp = "127.0.0.1"
                wgEpPort = br.localPort
                WgxState.log("I", "TLS-443 隧道已就绪 127.0.0.1:${br.localPort} -> $resolvedRvIp (connected=${br.isConnected})")
            } catch (e: Exception) {
                val msg = "启动 TLS-443 隧道失败: ${e.message}"
                WgxState.log("E", msg)
                WgxState.update { it.copy(connState = TunnelConnState.ERROR, errorMessage = msg) }
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return
            }
        }

        // Start wireguard-go via JNI wgTurnOn and protect UDP sockets.
        val privHex = RendezvousAuth.bytesToHex(Base64Codec.decodeStd(profile.clientPrivateKey))
        val pubHex = RendezvousAuth.bytesToHex(Base64Codec.decodeStd(profile.serverPublicKey))
        val pskHex = if (profile.presharedKey.isNotBlank()) {
            RendezvousAuth.bytesToHex(Base64Codec.decodeStd(profile.presharedKey))
        } else {
            ""
        }
        val uapiConfig = buildFullUapiConfig(privHex, pubHex, pskHex, wgEpIp, wgEpPort)

        val handle = try {
            tunFd.use { pfd ->
                GoBackend.wgTurnOn(IFACE_NAME, pfd.detachFd(), uapiConfig)
            }
        } catch (e: Throwable) {
            -1
        }
        if (handle < 0) {
            teardownProxies()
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
        activeRvIp = resolvedRvIp
        activeTransport = chosenTransport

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
                activeTransport = chosenTransport,
                routeCount = allowedPrefixes.size,
                errorMessage = "",
            )
        }
        val trDisplay = when (chosenTransport) {
            "obfs_udp" -> "混淆 UDP $resolvedEpIp:$activePort"
            "tls443" -> "TLS-443 隧道 ($resolvedRvIp)"
            else -> "原始 UDP $resolvedEpIp:$activePort"
        }
        startForegroundCompat("已连接 $trDisplay (${settings.routeMode.label})")
        WgxState.log("I", "隧道已上线 -> $trDisplay, 路由 ${allowedPrefixes.size} 条 (${settings.routeMode.wireValue})")

        // Background non-blocking :443 port alignment when hot-started with cached port.
        if (!prefetched && chosenTransport != "tls443") {
            scope.launch {
                runCatching {
                    performRendezvousPost(profile, resolvedRvIp, state = "", timeoutMs = 4_000, useProtect = true)
                }.onSuccess { outcome ->
                    val parsed = RendezvousAuth.parsePage(outcome.body)
                    WgxState.update {
                        it.copy(
                            lastLookupLatencyMs = outcome.latencyMs,
                            lastLookupStatus = if (parsed.port > 0) "ok (async)" else "empty",
                        )
                    }
                    if (tunnelHandle == handle && parsed.port > 0 && parsed.port != currentPort) {
                        applyHotPortUpdate(handle, parsed.port, parsed.epoch, "async-preflight")
                    }
                }
            }
        }

        // Fast first-5s telemetry refresh (every 250ms) + 800ms quick handshake retry so UI shows
        // real handshake immediately instead of waiting 10s for the first monitorLoop tick.
        scope.launch {
            var repulsed = false
            val fastStart = System.currentTimeMillis()
            while (scope.isActive && tunnelHandle == handle && System.currentTimeMillis() - fastStart < 5_000L) {
                delay(250L)
                if (tunnelHandle != handle) break
                val st = readPeerStats(handle)
                WgxState.update {
                    it.copy(
                        lastHandshakeEpochSec = st.lastHandshakeSec,
                        rxBytes = st.rxBytes,
                        txBytes = st.txBytes,
                    )
                }
                if (st.lastHandshakeSec > 0L) break
                if (!repulsed && System.currentTimeMillis() - fastStart >= 800L) {
                    repulsed = true
                    pulseHandshake(handle, pubHex)
                }
            }
        }

        // Step 4: Self-healing monitor loop (10s ticks, 180s healthy window, DPI blackhole -> TLS-443 auto-fallback).
        monitorLoop(profile, settings.transportMode, resolvedRvIp, handle, initialPrefetched = true)
    }

    private suspend fun monitorLoop(
        profile: PairingPayload,
        transportMode: TransportMode,
        resolvedRvIp: String,
        handle: Int,
        initialPrefetched: Boolean,
    ) {
        val startedAt = System.currentTimeMillis()
        var lastRefresh = if (initialPrefetched) startedAt else 0L
        var lastReport = 0L
        var nextAttempt = 0L
        var backoff = 0L
        var prevRx = 0L
        var prevTx = 0L
        var lastRxGrowthAt = 0L
        var txOnlySince = 0L
        var trafficInit = false
        var unhealthyCount = 0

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

                var dpiBlackhole = false
                if (!trafficInit) {
                    prevRx = stats.rxBytes
                    prevTx = stats.txBytes
                    trafficInit = true
                    if (stats.rxBytes > 0L) lastRxGrowthAt = now
                } else {
                    if (stats.rxBytes > prevRx) {
                        lastRxGrowthAt = now
                        txOnlySince = 0L
                    } else if (stats.txBytes > prevTx) {
                        if (txOnlySince == 0L) {
                            txOnlySince = now
                        } else if (hsMs > 0L && (now - txOnlySince) >= DPI_BLACKHOLE_MS) {
                            dpiBlackhole = true
                        }
                    }
                    if (stats.rxBytes < prevRx || stats.txBytes < prevTx) {
                        txOnlySince = 0L
                    }
                    prevRx = stats.rxBytes
                    prevTx = stats.txBytes
                }

                val healthy = if (dpiBlackhole) {
                    false
                } else if (hsMs > 0L && (now - hsMs) < UNHEALTHY_MS) {
                    true
                } else if (lastRxGrowthAt > 0L && (now - lastRxGrowthAt) < UNHEALTHY_MS) {
                    true
                } else {
                    hsMs == 0L && (now - startedAt) < STARTUP_GRACE_MS
                }

                if (healthy) {
                    backoff = 0L
                    nextAttempt = 0L
                    unhealthyCount = 0
                    if (lastRefresh == 0L || (now - lastRefresh) >= REFRESH_GAP_MS) {
                        lastRefresh = now
                        runCatching {
                            performRendezvousPost(profile, resolvedRvIp, state = "", timeoutMs = 5_000, useProtect = true)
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

                unhealthyCount++
                if (dpiBlackhole && transportMode == TransportMode.AUTO && activeTransport != "tls443") {
                    WgxState.log("W", "检测到握手后 UDP 断流（疑似 DPI 黑洞），尝试自动切至 TLS-443 兜底隧道")
                    if (trySwitchToTls443(handle, profile, resolvedRvIp)) {
                        backoff = 0L
                        nextAttempt = 0L
                        txOnlySince = 0L
                        unhealthyCount = 0
                        continue
                    }
                }

                if (activeTransport == "tls443") {
                    // While running on :443 TLS tunnel, never send state=down to rotate the server's UDP port.
                    // Simply re-pulse WireGuard handshake over the active TLS bridge if idle/stale.
                    if (tls443Proxy?.isConnected == true) {
                        pulseHandshake(handle, activeServerPubHex)
                    }
                    continue
                }

                if (nextAttempt > 0L && now < nextAttempt) {
                    continue
                }

                // Read-first before reporting down.
                var rotatedByRead = false
                runCatching {
                    performRendezvousPost(profile, resolvedRvIp, state = "", timeoutMs = 5_000, useProtect = true)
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
                        txOnlySince = 0L
                        rotatedByRead = true
                    }
                }
                if (rotatedByRead) continue

                if (lastReport > 0L && (now - lastReport) < MIN_REPORT_GAP_MS) {
                    continue
                }
                lastReport = now

                try {
                    val downOutcome = performRendezvousPost(profile, resolvedRvIp, state = "down", timeoutMs = 8_000, useProtect = true)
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
                        txOnlySince = 0L
                    } else {
                        if (unhealthyCount >= 2 && transportMode == TransportMode.AUTO && activeTransport != "tls443") {
                            WgxState.log("W", "UDP 换口未恢复，尝试自动切至 TLS-443 兜底隧道")
                            if (trySwitchToTls443(handle, profile, resolvedRvIp)) {
                                backoff = 0L
                                nextAttempt = 0L
                                txOnlySince = 0L
                                unhealthyCount = 0
                                continue
                            }
                        }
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

    private fun trySwitchToTls443(handle: Int, profile: PairingPayload, resolvedRvIp: String): Boolean {
        if (handle < 0 || activeTransport == "tls443") return false
        return try {
            val br = Tls443TunnelProxy(
                profile = profile,
                connectIp = resolvedRvIp,
                socketProtector = { sock -> protect(sock) },
                onLog = { lvl, msg -> WgxState.log(lvl, msg) },
            )
            if (!br.waitConnected(5_000)) {
                br.close()
                WgxState.log("W", "自动切换 TLS-443 超时（服务端可能未开启 TLS-443）")
                return false
            }
            val uapi = "public_key=$activeServerPubHex\nupdate_only=true\nendpoint=127.0.0.1:${br.localPort}\n"
            val rc = GoBackend.wgSetConfig(handle, uapi)
            if (rc != 0) {
                br.close()
                WgxState.log("E", "切换 TLS-443 时 wgSetConfig 失败 (rc=$rc)")
                return false
            }
            val oldObfs = udpObfsProxy
            udpObfsProxy = null
            tls443Proxy?.close()
            tls443Proxy = br
            activeTransport = "tls443"
            oldObfs?.close()
            pulseHandshake(handle, activeServerPubHex)
            WgxState.update { it.copy(activeTransport = "tls443") }
            startForegroundCompat("已切换 TLS-443 兜底 ($resolvedRvIp)")
            WgxState.log("I", "已自动无缝切换至 TLS-443 兜底隧道")
            true
        } catch (e: Exception) {
            WgxState.log("W", "切换 TLS-443 失败: ${e.message}")
            false
        }
    }

    private fun applyHotPortUpdate(handle: Int, newPort: Int, epoch: Long, source: String) {
        if (handle < 0 || newPort !in 1..65535) return
        val oldPort = currentPort
        when (activeTransport) {
            "tls443" -> {
                // Active TLS-443 tunnel does not depend on UDP port; just update stored port/epoch.
            }
            "obfs_udp" -> {
                udpObfsProxy?.updateRemote(activeEndpointIp, newPort)
                pulseHandshake(handle, activeServerPubHex)
            }
            else -> {
                val uapi = "public_key=$activeServerPubHex\nupdate_only=true\nendpoint=$activeEndpointIp:$newPort\n"
                val rc = GoBackend.wgSetConfig(handle, uapi)
                if (rc != 0) {
                    WgxState.log("E", "wgSetConfig 热切换端口失败 (rc=$rc)")
                    return
                }
                pulseHandshake(handle, activeServerPubHex)
            }
        }
        currentPort = newPort
        WgxPrefs.saveLastEndpoint(this, newPort, epoch)
        WgxState.update { it.copy(activePort = newPort, activeEpoch = epoch) }
        if (activeTransport != "tls443") {
            startForegroundCompat("已连接 $activeEndpointIp:$newPort")
        }
        WgxState.log("I", "热切换 Endpoint UDP $oldPort -> $newPort (epoch=$epoch, $source, mode=$activeTransport)")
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
        activeTransport = ""
        if (h >= 0) {
            runCatching { GoBackend.wgTurnOff(h) }
        }
        teardownProxies()
    }

    private fun teardownProxies() {
        val obfs = udpObfsProxy
        val tls = tls443Proxy
        udpObfsProxy = null
        tls443Proxy = null
        runCatching { obfs?.close() }
        runCatching { tls?.close() }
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

    private fun isIpv4Literal(host: String): Boolean {
        val parts = host.split('.')
        if (parts.size != 4) return false
        return parts.all { p -> p.toIntOrNull()?.let { it in 0..255 } == true }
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
