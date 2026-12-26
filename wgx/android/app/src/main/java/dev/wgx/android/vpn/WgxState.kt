package dev.wgx.android.vpn

import android.content.Context
import android.util.Log
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class TunnelConnState(val label: String) {
    DISCONNECTED("未连接"),
    CONNECTING("正在对齐端口并建连..."),
    CONNECTED("已连接（WireGuard 保护中）"),
    ERROR("连接异常"),
}

data class VpnSnapshot(
    val connState: TunnelConnState = TunnelConnState.DISCONNECTED,
    val activePort: Int = 0,
    val activeEpoch: Long = 0L,
    val activeTransport: String = "",
    val lastHandshakeEpochSec: Long = 0L,
    val rxBytes: Long = 0L,
    val txBytes: Long = 0L,
    val lastLookupLatencyMs: Long = -1L,
    val lastLookupStatus: String = "",
    val routeCount: Int = 0,
    val errorMessage: String = "",
    val logs: List<String> = emptyList(),
)

object WgxState {
    private const val TAG = "WGX/VPN"
    private const val MAX_UI_LOGS = 60
    private val TIME_FMT = object : ThreadLocal<SimpleDateFormat>() {
        override fun initialValue(): SimpleDateFormat =
            SimpleDateFormat("HH:mm:ss", Locale.US)
    }

    private val _snapshot = MutableStateFlow(VpnSnapshot())
    val snapshot: StateFlow<VpnSnapshot> = _snapshot.asStateFlow()

    @Volatile
    private var logFile: File? = null

    fun initLogFile(context: Context) {
        if (logFile == null) {
            logFile = File(context.applicationContext.filesDir, "wgx.log")
        }
    }

    fun update(transform: (VpnSnapshot) -> VpnSnapshot) {
        _snapshot.update(transform)
    }

    fun log(level: String, message: String) {
        if (level == "E") Log.e(TAG, message)
        else if (level == "W") Log.w(TAG, message)
        else Log.i(TAG, message)

        val stamp = TIME_FMT.get()?.format(Date()) ?: "--:--:--"
        val line = "[$stamp][$level] $message"

        _snapshot.update { cur ->
            val next = (listOf(line) + cur.logs).take(MAX_UI_LOGS)
            cur.copy(logs = next)
        }

        val f = logFile ?: return
        runCatching {
            if (f.exists() && f.length() > 256 * 1024) {
                f.delete()
            }
            FileOutputStream(f, true).use { out ->
                out.write((line + "\n").toByteArray(Charsets.UTF_8))
            }
        }
    }
}
