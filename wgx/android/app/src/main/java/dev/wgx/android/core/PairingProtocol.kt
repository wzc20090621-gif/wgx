package dev.wgx.android.core

import org.json.JSONArray
import org.json.JSONObject
import java.net.URI

enum class RouteMode(val wireValue: String, val label: String) {
    GLOBAL("global", "全代理（含局域网）"),
    EXCLUDE_LAN("exclude_lan", "排除局域网（推荐）"),
    CUSTOM("custom", "自定义分流");

    companion object {
        fun fromWire(raw: String?): RouteMode {
            val s = raw?.trim()?.lowercase().orEmpty()
            return entries.firstOrNull { it.wireValue == s }
                ?: throw IllegalArgumentException("不支持的分流模式: $raw")
        }
    }
}

enum class CustomMode(val wireValue: String) {
    BYPASS("bypass"),
    ONLY("only");

    companion object {
        fun fromWire(raw: String?): CustomMode {
            return if (raw?.trim()?.lowercase() == "only") ONLY else BYPASS
        }
    }
}

enum class AppSplitMode(val wireValue: String) {
    NONE("none"),
    EXCLUDE("exclude"),
    INCLUDE("include");

    companion object {
        fun fromWire(raw: String?): AppSplitMode {
            return when (raw?.trim()?.lowercase()) {
                "exclude" -> EXCLUDE
                "include" -> INCLUDE
                else -> NONE
            }
        }
    }
}

enum class TransportMode(val wireValue: String, val label: String) {
    AUTO("auto", "自动 (抗DPI)"),
    OBFS_UDP("obfs_udp", "混淆 UDP"),
    TLS443("tls443", "TLS 443 兜底"),
    RAW_UDP("raw_udp", "原始 UDP");

    companion object {
        fun fromWire(raw: String?): TransportMode {
            val s = raw?.trim()?.lowercase().orEmpty()
            return entries.firstOrNull { it.wireValue == s } ?: AUTO
        }
    }
}

data class PairingPayload(
    val version: Int = 1,
    val name: String,
    val endpoint: String,
    val port: Int,
    val serverPublicKey: String,
    val clientPrivateKey: String,
    val presharedKey: String = "",
    val clientIp: String,
    val dns: List<String> = listOf("1.1.1.1", "8.8.8.8"),
    val rendezvousUrl: String,
    val sni: String = "",
    val pins: List<String> = emptyList(),
    val routeMode: RouteMode = RouteMode.EXCLUDE_LAN,
    val obfsKey: String = "",
    val obfsJunk: Int = 0,
    val obfsPad: Int = 0,
    val transportMode: TransportMode = TransportMode.AUTO,
) {
    fun validated(): PairingPayload {
        require(version == 1) { "不支持的配对版本 v=$version" }
        val cleanName = name.trim()
        require(cleanName.isNotEmpty()) { "设备名称不能为空" }
        val cleanEp = endpoint.trim()
        require(cleanEp.isNotEmpty()) { "服务端地址不能为空" }
        require(port in 1..65535) { "端口必须处于 1..65535 之间" }

        val spubBytes = Base64Codec.decodeStd(serverPublicKey.trim())
        require(spubBytes.size == 32 && !spubBytes.all { it.toInt() == 0 }) { "服务端公钥无效" }
        val cprivBytes = Base64Codec.decodeStd(clientPrivateKey.trim())
        require(cprivBytes.size == 32 && !cprivBytes.all { it.toInt() == 0 }) { "客户端私钥无效" }

        val normalizedPsk = if (presharedKey.trim().isNotEmpty()) {
            val pskBytes = Base64Codec.decodeStd(presharedKey.trim())
            require(pskBytes.size == 32 && !pskBytes.all { it.toInt() == 0 }) { "PSK 密钥无效" }
            Base64Codec.encodeStd(pskBytes)
        } else {
            ""
        }

        val normalizedIp = CidrRouter.parsePrefix(clientIp.trim()).formatCanonical(mask = false)

        val cleanDns = dns.mapNotNull { raw ->
            val t = raw.trim()
            if (t.isEmpty()) null else {
                CidrRouter.parseIpv4Address(t)
                t
            }
        }

        val cleanRv = rendezvousUrl.trim()
        val uri = URI(cleanRv)
        val scheme = uri.scheme?.lowercase()
        require((scheme == "https" || scheme == "http") && !uri.host.isNullOrBlank()) {
            "会合点 URL 必须是绝对 http(s) 地址"
        }

        val cleanPins = pins.map { rawPin ->
            val p = rawPin.trim()
            require(p.startsWith("sha256/")) { "SPKI 指纹必须以 sha256/ 开头" }
            val digest = Base64Codec.decodeStd(p.removePrefix("sha256/"))
            require(digest.size == 32) { "SPKI 指纹 Base64 解码长度必须为 32 字节" }
            "sha256/" + Base64Codec.encodeStd(digest)
        }

        val normalizedObfsKey = if (obfsKey.trim().isNotEmpty()) {
            val okBytes = Base64Codec.decodeStd(obfsKey.trim())
            require(okBytes.size == 32) { "混淆密钥长度必须为 32 字节" }
            Base64Codec.encodeStd(okBytes)
        } else {
            ""
        }
        require(obfsJunk in 0..16) { "垃圾包数量必须处于 0..16 之间" }
        require(obfsPad in 0..256) { "填充字节数必须处于 0..256 之间" }

        return copy(
            name = cleanName,
            endpoint = cleanEp,
            serverPublicKey = Base64Codec.encodeStd(spubBytes),
            clientPrivateKey = Base64Codec.encodeStd(cprivBytes),
            presharedKey = normalizedPsk,
            clientIp = normalizedIp,
            dns = cleanDns,
            rendezvousUrl = cleanRv,
            sni = sni.trim(),
            pins = cleanPins,
            obfsKey = normalizedObfsKey,
        )
    }

    fun toJson(): JSONObject {
        val obj = JSONObject()
        obj.put("v", version)
        obj.put("n", name)
        obj.put("ep", endpoint)
        obj.put("p", port)
        obj.put("spub", serverPublicKey)
        obj.put("cpriv", clientPrivateKey)
        if (presharedKey.isNotEmpty()) obj.put("psk", presharedKey)
        obj.put("ip", clientIp)
        if (dns.isNotEmpty()) obj.put("dns", JSONArray(dns))
        obj.put("rv", rendezvousUrl)
        if (sni.isNotEmpty()) obj.put("sni", sni)
        if (pins.isNotEmpty()) obj.put("pins", JSONArray(pins))
        obj.put("rt", routeMode.wireValue)
        if (obfsKey.isNotEmpty()) obj.put("ok", obfsKey)
        if (obfsJunk > 0) obj.put("oj", obfsJunk)
        if (obfsPad > 0) obj.put("op", obfsPad)
        if (transportMode != TransportMode.AUTO) obj.put("tr", transportMode.wireValue)
        return obj
    }

    companion object {
        fun fromJson(obj: JSONObject): PairingPayload {
            val dnsList = buildList {
                val arr = obj.optJSONArray("dns") ?: return@buildList
                for (i in 0 until arr.length()) {
                    add(arr.optString(i))
                }
            }
            val pinList = buildList {
                val arr = obj.optJSONArray("pins") ?: return@buildList
                for (i in 0 until arr.length()) {
                    add(arr.optString(i))
                }
            }
            val rawRt = obj.optString("rt", "").trim()
            val rt = if (rawRt.isEmpty()) RouteMode.EXCLUDE_LAN else RouteMode.fromWire(rawRt)
            val rawTr = obj.optString("tr", "").trim()
            val tr = if (rawTr.isEmpty()) TransportMode.AUTO else TransportMode.fromWire(rawTr)

            return PairingPayload(
                version = obj.optInt("v", 0),
                name = obj.optString("n", ""),
                endpoint = obj.optString("ep", ""),
                port = obj.optInt("p", 0),
                serverPublicKey = obj.optString("spub", ""),
                clientPrivateKey = obj.optString("cpriv", ""),
                presharedKey = obj.optString("psk", ""),
                clientIp = obj.optString("ip", ""),
                dns = dnsList,
                rendezvousUrl = obj.optString("rv", ""),
                sni = obj.optString("sni", ""),
                pins = pinList,
                routeMode = rt,
                obfsKey = obj.optString("ok", ""),
                obfsJunk = obj.optInt("oj", 0),
                obfsPad = obj.optInt("op", 0),
                transportMode = tr,
            ).validated()
        }
    }
}

object PairingProtocol {
    const val PAIRING_PREFIX = "wgx://v1/"

    fun encode(payload: PairingPayload): String {
        val clean = payload.validated()
        val raw = clean.toJson().toString().toByteArray(Charsets.UTF_8)
        return PAIRING_PREFIX + Base64Codec.encodeUrlNoPad(raw)
    }

    fun decode(uri: String): PairingPayload {
        val trimmed = uri.trim()
        require(trimmed.startsWith(PAIRING_PREFIX)) { "配对码必须以 $PAIRING_PREFIX 开头" }
        val encoded = trimmed.removePrefix(PAIRING_PREFIX)
        val raw = Base64Codec.decodeUrlNoPad(encoded)
        val obj = JSONObject(String(raw, Charsets.UTF_8))
        return PairingPayload.fromJson(obj)
    }
}
