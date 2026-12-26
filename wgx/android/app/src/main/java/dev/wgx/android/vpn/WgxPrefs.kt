package dev.wgx.android.vpn

import android.content.Context
import dev.wgx.android.core.AppSplitMode
import dev.wgx.android.core.CustomMode
import dev.wgx.android.core.PairingPayload
import dev.wgx.android.core.PairingProtocol
import dev.wgx.android.core.RouteMode
import dev.wgx.android.core.TransportMode

data class WgxSettings(
    val pairingUri: String = "",
    val profile: PairingPayload? = null,
    val lastPort: Int = 0,
    val lastEpoch: Long = 0L,
    val transportMode: TransportMode = TransportMode.AUTO,
    val routeMode: RouteMode = RouteMode.EXCLUDE_LAN,
    val customMode: CustomMode = CustomMode.BYPASS,
    val customExcludeLan: Boolean = true,
    val customCidrsText: String = "",
    val appSplitMode: AppSplitMode = AppSplitMode.NONE,
    val selectedPackages: Set<String> = emptySet(),
)

object WgxPrefs {
    private const val PREFS = "wgx_config"
    private const val KEY_URI = "pairing_uri"
    private const val KEY_LAST_PORT = "last_port"
    private const val KEY_LAST_EPOCH = "last_epoch"
    private const val KEY_TRANSPORT_MODE = "transport_mode"
    private const val KEY_ROUTE_MODE = "route_mode"
    private const val KEY_CUSTOM_MODE = "custom_mode"
    private const val KEY_CUSTOM_EXCL_LAN = "custom_exclude_lan"
    private const val KEY_CUSTOM_CIDRS = "custom_cidrs_text"
    private const val KEY_APP_SPLIT_MODE = "app_split_mode"
    private const val KEY_APP_PACKAGES = "app_packages"

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun load(context: Context): WgxSettings {
        val p = prefs(context)
        val rawUri = p.getString(KEY_URI, "").orEmpty()
        val parsed = if (rawUri.isNotBlank()) runCatching { PairingProtocol.decode(rawUri) }.getOrNull() else null
        val defaultRt = parsed?.routeMode ?: RouteMode.EXCLUDE_LAN
        val routeMode = runCatching {
            val saved = p.getString(KEY_ROUTE_MODE, "").orEmpty()
            if (saved.isBlank()) defaultRt else RouteMode.fromWire(saved)
        }.getOrDefault(defaultRt)

        val defaultTr = parsed?.transportMode ?: TransportMode.AUTO
        val savedTr = p.getString(KEY_TRANSPORT_MODE, "").orEmpty()
        val transportMode = if (savedTr.isBlank()) defaultTr else TransportMode.fromWire(savedTr)

        return WgxSettings(
            pairingUri = rawUri,
            profile = parsed,
            lastPort = p.getInt(KEY_LAST_PORT, parsed?.port ?: 0),
            lastEpoch = p.getLong(KEY_LAST_EPOCH, 0L),
            transportMode = transportMode,
            routeMode = routeMode,
            customMode = CustomMode.fromWire(p.getString(KEY_CUSTOM_MODE, "bypass")),
            customExcludeLan = p.getBoolean(KEY_CUSTOM_EXCL_LAN, true),
            customCidrsText = p.getString(KEY_CUSTOM_CIDRS, "").orEmpty(),
            appSplitMode = AppSplitMode.fromWire(p.getString(KEY_APP_SPLIT_MODE, "none")),
            selectedPackages = p.getStringSet(KEY_APP_PACKAGES, emptySet())?.toSet() ?: emptySet(),
        )
    }

    fun savePairingUri(context: Context, uri: String): PairingPayload {
        val payload = PairingProtocol.decode(uri)
        val canonical = PairingProtocol.encode(payload)
        prefs(context).edit()
            .putString(KEY_URI, canonical)
            .putInt(KEY_LAST_PORT, payload.port)
            .putLong(KEY_LAST_EPOCH, 0L)
            .putString(KEY_TRANSPORT_MODE, payload.transportMode.wireValue)
            .putString(KEY_ROUTE_MODE, payload.routeMode.wireValue)
            .apply()
        return payload
    }

    fun saveTransportMode(context: Context, mode: TransportMode) {
        prefs(context).edit()
            .putString(KEY_TRANSPORT_MODE, mode.wireValue)
            .apply()
    }

    fun saveLastEndpoint(context: Context, port: Int, epoch: Long) {
        if (port !in 1..65535) return
        prefs(context).edit()
            .putInt(KEY_LAST_PORT, port)
            .putLong(KEY_LAST_EPOCH, epoch)
            .apply()
    }

    fun saveRouting(
        context: Context,
        routeMode: RouteMode,
        customMode: CustomMode,
        customExcludeLan: Boolean,
        customCidrsText: String,
    ) {
        prefs(context).edit()
            .putString(KEY_ROUTE_MODE, routeMode.wireValue)
            .putString(KEY_CUSTOM_MODE, customMode.wireValue)
            .putBoolean(KEY_CUSTOM_EXCL_LAN, customExcludeLan)
            .putString(KEY_CUSTOM_CIDRS, customCidrsText)
            .apply()
    }

    fun saveAppSplit(context: Context, mode: AppSplitMode, packages: Set<String>) {
        prefs(context).edit()
            .putString(KEY_APP_SPLIT_MODE, mode.wireValue)
            .putStringSet(KEY_APP_PACKAGES, packages.toSet())
            .apply()
    }
}
