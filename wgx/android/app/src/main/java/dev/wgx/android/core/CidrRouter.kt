package dev.wgx.android.core

data class Ipv4Prefix(
    val addr: Long,
    val bits: Int,
) {
    init {
        require(bits in 0..32) { "CIDR prefix length out of range: $bits" }
        require(addr in 0L..0xFFFFFFFFL) { "IPv4 address out of range" }
    }

    fun masked(): Ipv4Prefix {
        val mask = maskForBits(bits)
        return Ipv4Prefix(addr and mask, bits)
    }

    fun hostString(): String {
        val a = (addr ushr 24) and 0xFF
        val b = (addr ushr 16) and 0xFF
        val c = (addr ushr 8) and 0xFF
        val d = addr and 0xFF
        return "$a.$b.$c.$d"
    }

    fun formatCanonical(mask: Boolean = true): String {
        val p = if (mask) masked() else this
        return "${p.hostString()}/${p.bits}"
    }

    override fun toString(): String = formatCanonical(mask = true)

    fun contains(ip: Long): Boolean {
        val mask = maskForBits(bits)
        return (addr and mask) == (ip and mask)
    }

    fun overlaps(other: Ipv4Prefix): Boolean {
        val minBits = minOf(bits, other.bits)
        val mask = maskForBits(minBits)
        return (addr and mask) == (other.addr and mask)
    }

    companion object {
        fun maskForBits(bits: Int): Long {
            return if (bits == 0) 0L else (0xFFFFFFFFL shl (32 - bits)) and 0xFFFFFFFFL
        }
    }
}

object CidrRouter {
    private val ALL_IPV4 = parsePrefix("0.0.0.0/0")

    val DEFAULT_EXCLUDED_LAN_V4: List<Ipv4Prefix> = listOf(
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "255.255.255.255/32",
    ).map { parsePrefix(it) }

    fun parseIpv4Address(raw: String): Long {
        val parts = raw.trim().split('.')
        require(parts.size == 4) { "无效 IPv4 地址: $raw" }
        var out = 0L
        for (p in parts) {
            val octet = p.toIntOrNull() ?: throw IllegalArgumentException("无效 IPv4 地址: $raw")
            require(octet in 0..255) { "无效 IPv4 地址: $raw" }
            out = (out shl 8) or octet.toLong()
        }
        return out
    }

    fun parsePrefix(raw: String): Ipv4Prefix {
        val s = raw.trim()
        val slash = s.indexOf('/')
        require(slash > 0) { "无效 CIDR 前缀: $raw" }
        val ipStr = s.substring(0, slash)
        val bitsStr = s.substring(slash + 1)
        val addr = parseIpv4Address(ipStr)
        val bits = bitsStr.toIntOrNull() ?: throw IllegalArgumentException("无效 CIDR 前缀长度: $raw")
        return Ipv4Prefix(addr, bits)
    }

    fun deriveVpnSubnet(clientIp: String): Ipv4Prefix {
        val parsed = parsePrefix(clientIp)
        return if (parsed.bits == 32) {
            Ipv4Prefix(parsed.addr, 24).masked()
        } else {
            parsed.masked()
        }
    }

    fun parseCidrList(lines: List<String>): List<Ipv4Prefix> {
        val parsed = mutableListOf<Ipv4Prefix>()
        for (rawLine in lines) {
            val noComment = rawLine.substringBefore('#')
            val tokens = noComment.split(',', ' ', '\t', '\r', '\n')
            for (tok in tokens) {
                val t = tok.trim()
                if (t.isEmpty()) continue
                if (t.contains('/')) {
                    parsed.add(parsePrefix(t).masked())
                } else {
                    val ip = parseIpv4Address(t)
                    parsed.add(Ipv4Prefix(ip, 32))
                }
            }
        }
        return mergePrefixes(parsed)
    }

    fun computeAllowedIps(
        mode: RouteMode,
        vpnSubnet: Ipv4Prefix,
        customMode: CustomMode = CustomMode.BYPASS,
        customExcludeLan: Boolean = true,
        customCidrs: List<Ipv4Prefix> = emptyList(),
    ): List<Ipv4Prefix> {
        val cleanVpn = vpnSubnet.masked()
        return when (mode) {
            RouteMode.GLOBAL -> mergePrefixes(listOf(ALL_IPV4, cleanVpn))
            RouteMode.EXCLUDE_LAN -> {
                val routed = subtractPrefixes(listOf(ALL_IPV4), DEFAULT_EXCLUDED_LAN_V4) + cleanVpn
                mergePrefixes(routed)
            }
            RouteMode.CUSTOM -> when (customMode) {
                CustomMode.BYPASS -> {
                    val excludes = buildList {
                        if (customExcludeLan) addAll(DEFAULT_EXCLUDED_LAN_V4)
                        addAll(customCidrs)
                    }
                    val routed = subtractPrefixes(listOf(ALL_IPV4), excludes) + cleanVpn
                    mergePrefixes(routed)
                }
                CustomMode.ONLY -> mergePrefixes(listOf(cleanVpn) + customCidrs)
            }
        }
    }

    fun subtractPrefixes(base: List<Ipv4Prefix>, exclude: List<Ipv4Prefix>): List<Ipv4Prefix> {
        var current = mergePrefixes(base)
        val cleanEx = mergePrefixes(exclude)
        for (ex in cleanEx) {
            val next = mutableListOf<Ipv4Prefix>()
            for (p in current) {
                next.addAll(subtractOne(p, ex))
            }
            current = next
            if (current.isEmpty()) break
        }
        return mergePrefixes(current)
    }

    private fun subtractOne(pRaw: Ipv4Prefix, exRaw: Ipv4Prefix): List<Ipv4Prefix> {
        val p = pRaw.masked()
        val ex = exRaw.masked()
        if (!p.overlaps(ex)) return listOf(p)
        if (ex.bits <= p.bits) return emptyList()
        val (left, right) = splitPrefix(p)
        val out = mutableListOf<Ipv4Prefix>()
        if (left.overlaps(ex)) out.addAll(subtractOne(left, ex)) else out.add(left)
        if (right.overlaps(ex)) out.addAll(subtractOne(right, ex)) else out.add(right)
        return out
    }

    private fun splitPrefix(p: Ipv4Prefix): Pair<Ipv4Prefix, Ipv4Prefix> {
        val halfBit = 1L shl (31 - p.bits)
        val left = Ipv4Prefix(p.addr, p.bits + 1)
        val right = Ipv4Prefix(p.addr or halfBit, p.bits + 1)
        return left to right
    }

    fun mergePrefixes(prefixes: List<Ipv4Prefix>): List<Ipv4Prefix> {
        if (prefixes.isEmpty()) return emptyList()
        val sorted = prefixes.map { it.masked() }.sortedWith(compareBy<Ipv4Prefix> { it.addr }.thenBy { it.bits })
        val deduped = mutableListOf<Ipv4Prefix>()
        for (p in sorted) {
            val last = deduped.lastOrNull()
            if (last != null && last.overlaps(p) && last.bits <= p.bits) {
                continue
            }
            deduped.add(p)
        }

        var working: List<Ipv4Prefix> = deduped
        while (true) {
            var merged = false
            val next = mutableListOf<Ipv4Prefix>()
            var i = 0
            while (i < working.size) {
                if (i + 1 < working.size) {
                    val parent = tryMergeSiblings(working[i], working[i + 1])
                    if (parent != null) {
                        next.add(parent)
                        i += 2
                        merged = true
                        continue
                    }
                }
                next.add(working[i])
                i++
            }
            working = next
            if (!merged) break
        }
        return working
    }

    private fun tryMergeSiblings(a: Ipv4Prefix, b: Ipv4Prefix): Ipv4Prefix? {
        if (a.bits != b.bits || a.bits == 0) return null
        val parent = Ipv4Prefix(a.addr, a.bits - 1).masked()
        val (left, right) = splitPrefix(parent)
        return if (a == left && b == right) parent else null
    }
}
