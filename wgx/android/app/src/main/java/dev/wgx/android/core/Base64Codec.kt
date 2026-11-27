package dev.wgx.android.core

/**
 * Pure-Kotlin RFC 4648 Base64 and Base64URL codecs usable identically on Android API 24+ and JVM tests.
 */
object Base64Codec {
    private const val STD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    private const val URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    private val STD_DECODE = IntArray(128) { -1 }.apply {
        for (i in STD_ALPHABET.indices) this[STD_ALPHABET[i].code] = i
    }
    private val URL_DECODE = IntArray(128) { -1 }.apply {
        for (i in URL_ALPHABET.indices) this[URL_ALPHABET[i].code] = i
    }

    fun encodeStd(data: ByteArray): String = encode(data, STD_ALPHABET, pad = true)

    fun decodeStd(text: String): ByteArray = decode(text, STD_DECODE, requirePadMultiple = false)

    fun encodeUrlNoPad(data: ByteArray): String = encode(data, URL_ALPHABET, pad = false)

    fun decodeUrlNoPad(text: String): ByteArray = decode(text, URL_DECODE, requirePadMultiple = false)

    private fun encode(data: ByteArray, alphabet: String, pad: Boolean): String {
        if (data.isEmpty()) return ""
        val sb = StringBuilder(((data.size + 2) / 3) * 4)
        var i = 0
        while (i < data.size) {
            val b0 = data[i].toInt() and 0xFF
            val hasB1 = i + 1 < data.size
            val hasB2 = i + 2 < data.size
            val b1 = if (hasB1) data[i + 1].toInt() and 0xFF else 0
            val b2 = if (hasB2) data[i + 2].toInt() and 0xFF else 0
            val triple = (b0 shl 16) or (b1 shl 8) or b2

            sb.append(alphabet[(triple ushr 18) and 0x3F])
            sb.append(alphabet[(triple ushr 12) and 0x3F])
            if (hasB1) {
                sb.append(alphabet[(triple ushr 6) and 0x3F])
            } else if (pad) {
                sb.append('=')
            }
            if (hasB2) {
                sb.append(alphabet[triple and 0x3F])
            } else if (pad) {
                sb.append('=')
            }
            i += 3
        }
        return sb.toString()
    }

    private fun decode(text: String, table: IntArray, requirePadMultiple: Boolean): ByteArray {
        val clean = text.trim()
        if (clean.isEmpty()) return ByteArray(0)
        val noPad = clean.trimEnd('=')
        if (requirePadMultiple && clean.length % 4 != 0) {
            throw IllegalArgumentException("Invalid base64 length")
        }
        if (noPad.length % 4 == 1) {
            throw IllegalArgumentException("Invalid base64 remainder length")
        }

        val outLen = (noPad.length * 3) / 4
        val out = ByteArray(outLen)
        var outIdx = 0
        var acc = 0
        var bits = 0

        for (ch in noPad) {
            if (ch == '\r' || ch == '\n' || ch == ' ') continue
            val code = ch.code
            if (code >= table.size || table[code] < 0) {
                throw IllegalArgumentException("Invalid base64 character '$ch'")
            }
            acc = (acc shl 6) or table[code]
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out[outIdx++] = ((acc ushr bits) and 0xFF).toByte()
            }
        }
        return if (outIdx == out.size) out else out.copyOf(outIdx)
    }
}
