package dev.wgx.android.ui

import android.Manifest
import android.app.Activity
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import dev.wgx.android.core.AppSplitMode
import dev.wgx.android.core.CidrRouter
import dev.wgx.android.core.CustomMode
import dev.wgx.android.core.RouteMode
import dev.wgx.android.core.TransportMode
import dev.wgx.android.vpn.TunnelConnState
import dev.wgx.android.vpn.WgxPrefs
import dev.wgx.android.vpn.WgxSettings
import dev.wgx.android.vpn.WgxState
import dev.wgx.android.vpn.WgxVpnService

data class InstalledAppItem(
    val packageName: String,
    val label: String,
    val isSystem: Boolean,
)

private val WgxColors = darkColorScheme(
    primary = Color(0xFF3B82F6),
    onPrimary = Color.White,
    secondary = Color(0xFF10B981),
    background = Color(0xFF0F141B),
    surface = Color(0xFF171E28),
    surfaceVariant = Color(0xFF1D2633),
    onBackground = Color(0xFFE6EDF5),
    onSurface = Color(0xFFE6EDF5),
    error = Color(0xFFEF4444),
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WgxState.initLogFile(this)
        setContent {
            MaterialTheme(colorScheme = WgxColors) {
                Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    WgxScreen()
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun WgxScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }

    val snapshot by WgxState.snapshot.collectAsState()
    var settings by remember { mutableStateOf(WgxPrefs.load(context)) }
    var customCidrsInput by remember(settings.customCidrsText) { mutableStateOf(settings.customCidrsText) }

    var showPasteDialog by remember { mutableStateOf(false) }
    var pasteInput by remember { mutableStateOf("") }
    var showAppPicker by remember { mutableStateOf(false) }

    fun showToast(msg: String) {
        scope.launch { snackbarHostState.showSnackbar(msg) }
    }

    val vpnPrepareLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            WgxVpnService.start(context)
        } else {
            showToast("未授予 VPN 创建权限")
        }
    }

    val notificationPermLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ ->
        val prep = VpnService.prepare(context)
        if (prep != null) vpnPrepareLauncher.launch(prep) else WgxVpnService.start(context)
    }

    fun triggerConnect() {
        if (settings.profile == null) {
            showToast("请先扫码或粘贴配对码")
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                return
            }
        }
        val prep = VpnService.prepare(context)
        if (prep != null) {
            vpnPrepareLauncher.launch(prep)
        } else {
            WgxVpnService.start(context)
        }
    }

    val qrScannerLauncher = rememberLauncherForActivityResult(ScanContract()) { result ->
        val contents = result.contents ?: return@rememberLauncherForActivityResult
        runCatching {
            WgxPrefs.savePairingUri(context, contents)
        }.onSuccess { payload ->
            settings = WgxPrefs.load(context)
            showToast("已导入设备: ${payload.name} (${payload.clientIp})")
            WgxVpnService.reloadIfActive(context)
        }.onFailure { err ->
            showToast("配对码无效: ${err.message}")
        }
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbarHostState) },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            // 1. Header & Pairing Card
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                shape = RoundedCornerShape(14.dp),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column {
                            Text("WGX VPN", fontSize = 20.sp, fontWeight = FontWeight.Bold)
                            Text("极简内核隧道 · 443 防失联", fontSize = 12.sp, color = Color(0xFF8FA1B8))
                        }
                        Surface(
                            color = when (snapshot.connState) {
                                TunnelConnState.CONNECTED -> Color(0x2E10B981)
                                TunnelConnState.CONNECTING -> Color(0x2EF59E0B)
                                TunnelConnState.ERROR -> Color(0x2EEF4444)
                                TunnelConnState.DISCONNECTED -> Color(0x288FA1B8)
                            },
                            shape = RoundedCornerShape(999.dp),
                        ) {
                            Text(
                                text = snapshot.connState.label,
                                color = when (snapshot.connState) {
                                    TunnelConnState.CONNECTED -> Color(0xFF6EE7B7)
                                    TunnelConnState.CONNECTING -> Color(0xFFFCD34D)
                                    TunnelConnState.ERROR -> Color(0xFFFCA5A5)
                                    TunnelConnState.DISCONNECTED -> Color(0xFF8FA1B8)
                                },
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                            )
                        }
                    }

                    val prof = settings.profile
                    if (prof != null) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(10.dp))
                                .padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Text("设备：${prof.name} · 隧道 IP：${prof.clientIp}", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                            Text("节点：${prof.endpoint} (初始端口 ${prof.port})", fontSize = 12.sp, color = Color(0xFF8FA1B8))
                            Text(
                                "会合点：${prof.rendezvousUrl} · " +
                                    if (prof.pins.isNotEmpty()) "SPKI 指纹校验 (${prof.pins.size})" else "系统受信任 CA",
                                fontSize = 12.sp,
                                color = Color(0xFF8FA1B8),
                            )
                        }
                    } else {
                        Text("尚未导入设备配置，请扫码或粘贴 wgx://v1/... 配对码", fontSize = 13.sp, color = Color(0xFFFCD34D))
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                        Button(
                            onClick = {
                                val opts = ScanOptions().apply {
                                    setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                                    setPrompt("对准服务端生成的 WGX 配对二维码")
                                    setBeepEnabled(false)
                                    setOrientationLocked(false)
                                }
                                qrScannerLauncher.launch(opts)
                            },
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("扫码导入")
                        }
                        OutlinedButton(
                            onClick = {
                                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                val clipText = cm?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.trim().orEmpty()
                                pasteInput = if (clipText.startsWith("wgx://")) clipText else ""
                                showPasteDialog = true
                            },
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("粘贴配对码")
                        }
                    }
                }
            }

            // 2. Main Connect Switch & Live Telemetry Card
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                shape = RoundedCornerShape(14.dp),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    val isBusyOrUp = snapshot.connState == TunnelConnState.CONNECTED || snapshot.connState == TunnelConnState.CONNECTING
                    Button(
                        onClick = {
                            if (isBusyOrUp) {
                                WgxVpnService.stop(context)
                            } else {
                                triggerConnect()
                            }
                        },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (isBusyOrUp) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
                        ),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(52.dp),
                    ) {
                        Text(
                            text = if (isBusyOrUp) "断开 VPN 连接" else "一键连接 VPN",
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold,
                        )
                    }

                    if (snapshot.errorMessage.isNotBlank()) {
                        Text(snapshot.errorMessage, color = Color(0xFFFCA5A5), fontSize = 13.sp)
                    }

                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        val portLabel = when (snapshot.activeTransport) {
                            "tls443" -> "443 / TLS"
                            "obfs_udp" -> if (snapshot.activePort > 0) "${snapshot.activePort} (混淆)" else "--"
                            "raw_udp" -> if (snapshot.activePort > 0) "${snapshot.activePort} (原始)" else "--"
                            else -> if (snapshot.activePort > 0) "${snapshot.activePort} (#${snapshot.activeEpoch})" else "--"
                        }
                        TelemetryTile(
                            label = "当前传输 / 端口",
                            value = portLabel,
                            modifier = Modifier.weight(1f),
                        )
                        TelemetryTile(
                            label = "最近握手",
                            value = formatHandshakeAge(snapshot.lastHandshakeEpochSec),
                            modifier = Modifier.weight(1f),
                        )
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        TelemetryTile(
                            label = "443 取号耗时",
                            value = if (snapshot.lastLookupLatencyMs >= 0) "${snapshot.lastLookupLatencyMs} ms" else snapshot.lastLookupStatus.ifBlank { "--" },
                            modifier = Modifier.weight(1f),
                        )
                        TelemetryTile(
                            label = "流量 ↓ / ↑",
                            value = "${formatBytes(snapshot.rxBytes)} / ${formatBytes(snapshot.txBytes)}",
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }

            // 3. Transport & Split-Tunneling Card
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                shape = RoundedCornerShape(14.dp),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("抗 DPI 传输模式", fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TransportMode.entries.forEach { tr ->
                            FilterChip(
                                selected = settings.transportMode == tr,
                                onClick = {
                                    WgxPrefs.saveTransportMode(context, tr)
                                    settings = WgxPrefs.load(context)
                                    showToast("传输模式已切换为：${tr.label}")
                                    WgxVpnService.reloadIfActive(context)
                                },
                                label = { Text(tr.label) },
                            )
                        }
                    }

                    Text("分流模式", fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        RouteMode.entries.forEach { mode ->
                            FilterChip(
                                selected = settings.routeMode == mode,
                                onClick = {
                                    WgxPrefs.saveRouting(
                                        context,
                                        mode,
                                        settings.customMode,
                                        settings.customExcludeLan,
                                        customCidrsInput,
                                    )
                                    settings = WgxPrefs.load(context)
                                    showToast("已切换到：${mode.label}")
                                    WgxVpnService.reloadIfActive(context)
                                },
                                label = {
                                    Text(
                                        when (mode) {
                                            RouteMode.EXCLUDE_LAN -> "排除局域网"
                                            RouteMode.GLOBAL -> "全代理"
                                            RouteMode.CUSTOM -> "自定义"
                                        }
                                    )
                                },
                            )
                        }
                    }

                    if (settings.routeMode == RouteMode.CUSTOM) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(10.dp))
                                .padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                FilterChip(
                                    selected = settings.customMode == CustomMode.BYPASS,
                                    onClick = {
                                        WgxPrefs.saveRouting(context, RouteMode.CUSTOM, CustomMode.BYPASS, settings.customExcludeLan, customCidrsInput)
                                        settings = WgxPrefs.load(context)
                                    },
                                    label = { Text("仅以下 CIDR 直连") },
                                )
                                FilterChip(
                                    selected = settings.customMode == CustomMode.ONLY,
                                    onClick = {
                                        WgxPrefs.saveRouting(context, RouteMode.CUSTOM, CustomMode.ONLY, settings.customExcludeLan, customCidrsInput)
                                        settings = WgxPrefs.load(context)
                                    },
                                    label = { Text("仅以下 CIDR 走代理") },
                                )
                            }
                            if (settings.customMode == CustomMode.BYPASS) {
                                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.clickable {
                                    val nextExcl = !settings.customExcludeLan
                                    WgxPrefs.saveRouting(context, RouteMode.CUSTOM, settings.customMode, nextExcl, customCidrsInput)
                                    settings = WgxPrefs.load(context)
                                }) {
                                    Checkbox(checked = settings.customExcludeLan, onCheckedChange = null)
                                    Text("同时自动排除私有局域网段", fontSize = 13.sp)
                                }
                            }
                            OutlinedTextField(
                                value = customCidrsInput,
                                onValueChange = { customCidrsInput = it },
                                label = { Text("自定义 IP / CIDR（每行一个）") },
                                placeholder = { Text("198.51.100.0/24\n8.8.8.8/32") },
                                minLines = 3,
                                maxLines = 5,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Button(
                                onClick = {
                                    runCatching {
                                        CidrRouter.parseCidrList(customCidrsInput.lines().filter { it.isNotBlank() })
                                    }.onSuccess {
                                        WgxPrefs.saveRouting(context, RouteMode.CUSTOM, settings.customMode, settings.customExcludeLan, customCidrsInput)
                                        settings = WgxPrefs.load(context)
                                        showToast("自定义 CIDR 规则已保存")
                                        WgxVpnService.reloadIfActive(context)
                                    }.onFailure { err ->
                                        showToast("CIDR 格式有误: ${err.message}")
                                    }
                                },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text("保存并应用自定义 CIDR")
                            }
                        }
                    }

                    OutlinedButton(
                        onClick = { showAppPicker = true },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        val appDesc = when (settings.appSplitMode) {
                            AppSplitMode.NONE -> "分应用分流：未启用"
                            AppSplitMode.EXCLUDE -> "分应用分流：已排除 ${settings.selectedPackages.size} 个 App（直连）"
                            AppSplitMode.INCLUDE -> "分应用分流：仅 ${settings.selectedPackages.size} 个 App 走代理"
                        }
                        Text(appDesc)
                    }
                }
            }

            // 4. Recent Logs Card
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                shape = RoundedCornerShape(14.dp),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("运行日志", fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                    if (snapshot.logs.isEmpty()) {
                        Text("暂无日志，点击“一键连接 VPN”即可开始。", fontSize = 12.sp, color = Color(0xFF8FA1B8))
                    } else {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(Color(0xFF0B0F14), RoundedCornerShape(8.dp))
                                .padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(3.dp),
                        ) {
                            snapshot.logs.take(15).forEach { line ->
                                Text(
                                    text = line,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 11.sp,
                                    color = if (line.contains("[E]")) Color(0xFFFCA5A5)
                                    else if (line.contains("[W]")) Color(0xFFFCD34D)
                                    else Color(0xFFCBD5E1),
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    if (showPasteDialog) {
        AlertDialog(
            onDismissRequest = { showPasteDialog = false },
            title = { Text("粘贴配对码") },
            text = {
                OutlinedTextField(
                    value = pasteInput,
                    onValueChange = { pasteInput = it },
                    label = { Text("wgx://v1/...") },
                    minLines = 3,
                    maxLines = 6,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                Button(onClick = {
                    runCatching {
                        WgxPrefs.savePairingUri(context, pasteInput)
                    }.onSuccess { payload ->
                        settings = WgxPrefs.load(context)
                        showPasteDialog = false
                        showToast("已导入设备: ${payload.name}")
                        WgxVpnService.reloadIfActive(context)
                    }.onFailure { err ->
                        showToast("配对码无效: ${err.message}")
                    }
                }) {
                    Text("导入")
                }
            },
            dismissButton = {
                TextButton(onClick = { showPasteDialog = false }) { Text("取消") }
            },
        )
    }

    if (showAppPicker) {
        AppSplitPickerDialog(
            initialMode = settings.appSplitMode,
            initialSelected = settings.selectedPackages,
            onDismiss = { showAppPicker = false },
            onSave = { mode, selected ->
                WgxPrefs.saveAppSplit(context, mode, selected)
                settings = WgxPrefs.load(context)
                showAppPicker = false
                showToast("分应用分流规则已更新")
                WgxVpnService.reloadIfActive(context)
            },
        )
    }
}

@Composable
private fun TelemetryTile(label: String, value: String, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier
            .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(10.dp))
            .padding(10.dp),
    ) {
        Text(label, fontSize = 11.sp, color = Color(0xFF8FA1B8))
        Spacer(Modifier.height(3.dp))
        Text(value, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AppSplitPickerDialog(
    initialMode: AppSplitMode,
    initialSelected: Set<String>,
    onDismiss: () -> Unit,
    onSave: (AppSplitMode, Set<String>) -> Unit,
) {
    val context = LocalContext.current
    var mode by remember { mutableStateOf(initialMode) }
    var selected by remember { mutableStateOf(initialSelected) }
    var search by remember { mutableStateOf("") }
    var apps by remember { mutableStateOf<List<InstalledAppItem>>(emptyList()) }
    var showSystemApps by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        apps = withContext(Dispatchers.IO) {
            val pm = context.packageManager
            val raw = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledApplications(0)
            }
            raw.filter { it.packageName != context.packageName }
                .map { info ->
                    val label = runCatching { pm.getApplicationLabel(info).toString() }.getOrDefault(info.packageName)
                    val isSys = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                    InstalledAppItem(info.packageName, label, isSys)
                }
                .sortedWith(compareBy<InstalledAppItem> { !selected.contains(it.packageName) }.thenBy { it.label.lowercase() })
        }
    }

    val filtered = remember(apps, search, showSystemApps) {
        val q = search.trim().lowercase()
        apps.filter { item ->
            (showSystemApps || !item.isSystem || selected.contains(item.packageName)) &&
                (q.isEmpty() || item.label.lowercase().contains(q) || item.packageName.lowercase().contains(q))
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("分应用分流设置") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FilterChip(selected = mode == AppSplitMode.NONE, onClick = { mode = AppSplitMode.NONE }, label = { Text("关闭") })
                    FilterChip(selected = mode == AppSplitMode.EXCLUDE, onClick = { mode = AppSplitMode.EXCLUDE }, label = { Text("排除勾选 App") })
                    FilterChip(selected = mode == AppSplitMode.INCLUDE, onClick = { mode = AppSplitMode.INCLUDE }, label = { Text("仅勾选走代理") })
                }
                OutlinedTextField(
                    value = search,
                    onValueChange = { search = it },
                    label = { Text("搜索应用名称或包名") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.clickable { showSystemApps = !showSystemApps }) {
                    Checkbox(checked = showSystemApps, onCheckedChange = null)
                    Text("显示系统应用", fontSize = 12.sp)
                }
                LazyColumn(modifier = Modifier.heightIn(min = 180.dp, max = 300.dp)) {
                    items(filtered, key = { it.packageName }) { app ->
                        val checked = selected.contains(app.packageName)
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    selected = if (checked) selected - app.packageName else selected + app.packageName
                                }
                                .padding(vertical = 4.dp),
                        ) {
                            Checkbox(checked = checked, onCheckedChange = null)
                            Column(modifier = Modifier.weight(1f)) {
                                Text(app.label, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                                Text(app.packageName, fontSize = 11.sp, color = Color(0xFF8FA1B8))
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            Button(onClick = { onSave(mode, selected) }) {
                Text("保存")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        },
    )
}

private fun formatHandshakeAge(epochSec: Long): String {
    if (epochSec <= 0L) return "尚未握手"
    val diffSec = (System.currentTimeMillis() / 1000L - epochSec).coerceAtLeast(0L)
    return when {
        diffSec < 60L -> "${diffSec} 秒前"
        diffSec < 3600L -> "${diffSec / 60L} 分钟前"
        else -> "${diffSec / 3600L} 小时前"
    }
}

private fun formatBytes(bytes: Long): String {
    if (bytes < 1024L) return "$bytes B"
    if (bytes < 1024L * 1024L) return "${bytes / 1024L} KB"
    return String.format(java.util.Locale.US, "%.1f MB", bytes / (1024.0 * 1024.0))
}
