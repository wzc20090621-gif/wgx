package dev.wgx.android.core

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * WGX-OBFS-v1 stateless per-packet UDP obfuscation codec (AES-256-CTR + random padding + 4B HMAC-SHA256).
 * Wire-compatible byte-for-byte with Go wgx/pkg/obfs.
 */
class ObfsCodec(
    masterKey: ByteArray,
    val junkCount: Int = DEFAULT_JUNK_COUNT,
    val maxPad: Int = DEFAULT_MAX_PAD,
) {
    companion object {
        const val NONCE_SIZE = 8
        const val LENGTH_FIELD_SIZE = 2
        const val TAG_SIZE = 4
        const val OVERHEAD = NONCE_SIZE + LENGTH_FIELD_SIZE + TAG_SIZE
        const val MIN_WG_PAYLOAD_SIZE = 32
        const val MAX_WIRE_PACKET_SIZE = 1452
        const val DEFAULT_JUNK_COUNT = 3
        const val DEFAULT_MAX_PAD = 64

        private val ENC_LABEL = "wgx-obfs-v1-enc".toByteArray(Charsets.UTF_8)
        private val MAC_LABEL = "wgx-obfs-v1-mac".toByteArray(Charsets.UTF_8)

        fun fromBase64(keyB64: String, junkCount: Int = DEFAULT_JUNK_COUNT, maxPad: Int = DEFAULT_MAX_PAD): ObfsCodec {
            val raw = Base64Codec.decodeStd(keyB64.trim())
            return ObfsCodec(raw, junkCount, maxPad)
        }

        fun isRawWireGuardPacket(pkt: ByteArray, length: Int = pkt.size): Boolean {
            if (length < MIN_WG_PAYLOAD_SIZE) return false
            if (pkt[1].toInt() != 0 || pkt[2].toInt() != 0 || pkt[3].toInt() != 0) return false
            return when (pkt[0].toInt() and 0xFF) {
                1 -> length == 148
                2 -> length == 92
                3 -> length == 64
                4 -> length >= 32
                else -> false
            }
        }
    }

    private val encKeySpec: SecretKeySpec
    private val macKeySpec: SecretKeySpec
    private val rng = SecureRandom()

    init {
        require(masterKey.size == 32) { "obfs key must be 32 bytes (got ${masterKey.size})" }
        require(junkCount in 0..16) { "junkCount must be 0..16" }
        require(maxPad in 0..256) { "maxPad must be 0..256" }

        val encKey = hmacSha256(masterKey, ENC_LABEL)
        val macKey = hmacSha256(masterKey, MAC_LABEL)
        encKeySpec = SecretKeySpec(encKey, "AES")
        macKeySpec = SecretKeySpec(macKey, "HmacSHA256")
    }

    fun wrap(plain: ByteArray, offset: Int = 0, length: Int = plain.size): ByteArray {
        val slice = if (offset == 0 && length == plain.size) plain else plain.copyOfRange(offset, offset + length)
        val nonce = ByteArray(NONCE_SIZE)
        rng.nextBytes(nonce)
        val padLen = choosePadLen(slice.size)
        val pad = if (padLen > 0) ByteArray(padLen).also { rng.nextBytes(it) } else ByteArray(0)
        return wrapWithNonce(slice, nonce, pad)
    }

    fun wrapWithNonce(plain: ByteArray, nonce: ByteArray, pad: ByteArray): ByteArray {
        require(plain.size in MIN_WG_PAYLOAD_SIZE..65535) { "invalid WireGuard payload length ${plain.size}" }
        require(nonce.size == NONCE_SIZE) { "nonce must be $NONCE_SIZE bytes" }

        val bodyLen = LENGTH_FIELD_SIZE + plain.size + pad.size
        val pt = ByteArray(bodyLen)
        pt[0] = ((plain.size ushr 8) and 0xFF).toByte()
        pt[1] = (plain.size and 0xFF).toByte()
        System.arraycopy(plain, 0, pt, LENGTH_FIELD_SIZE, plain.size)
        if (pad.isNotEmpty()) {
            System.arraycopy(pad, 0, pt, LENGTH_FIELD_SIZE + plain.size, pad.size)
        }

        val iv = ByteArray(16)
        System.arraycopy(nonce, 0, iv, 0, NONCE_SIZE)
        val cipher = Cipher.getInstance("AES/CTR/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, encKeySpec, IvParameterSpec(iv))
        val ct = cipher.doFinal(pt)

        val out = ByteArray(NONCE_SIZE + ct.size + TAG_SIZE)
        System.arraycopy(nonce, 0, out, 0, NONCE_SIZE)
        System.arraycopy(ct, 0, out, NONCE_SIZE, ct.size)

        val tag = computeTag(out, 0, NONCE_SIZE + ct.size)
        System.arraycopy(tag, 0, out, NONCE_SIZE + ct.size, TAG_SIZE)
        return out
    }

    fun unwrap(pkt: ByteArray, length: Int = pkt.size): ByteArray? {
        if (length < OVERHEAD + MIN_WG_PAYLOAD_SIZE) return null
        val signedEnd = length - TAG_SIZE
        val expectedTag = computeTag(pkt, 0, signedEnd)
        val actualTag = pkt.copyOfRange(signedEnd, length)
        if (!MessageDigest.isEqual(expectedTag, actualTag)) return null

        val iv = ByteArray(16)
        System.arraycopy(pkt, 0, iv, 0, NONCE_SIZE)
        val cipher = Cipher.getInstance("AES/CTR/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, encKeySpec, IvParameterSpec(iv))
        val pt = cipher.doFinal(pkt, NONCE_SIZE, signedEnd - NONCE_SIZE)

        if (pt.size < LENGTH_FIELD_SIZE + MIN_WG_PAYLOAD_SIZE) return null
        val origLen = ((pt[0].toInt() and 0xFF) shl 8) or (pt[1].toInt() and 0xFF)
        if (origLen < MIN_WG_PAYLOAD_SIZE || LENGTH_FIELD_SIZE + origLen > pt.size) return null
        return pt.copyOfRange(LENGTH_FIELD_SIZE, LENGTH_FIELD_SIZE + origLen)
    }

    fun makeJunkPacket(): ByteArray {
        val len = 48 + rng.nextInt(173) // [48, 220]
        val pkt = ByteArray(len)
        rng.nextBytes(pkt)
        if (isRawWireGuardPacket(pkt)) {
            pkt[1] = (pkt[1].toInt() xor 0xA5).toByte()
        }
        if (pkt.size >= OVERHEAD + MIN_WG_PAYLOAD_SIZE && unwrap(pkt) != null) {
            pkt[pkt.size - 1] = (pkt[pkt.size - 1].toInt() xor 0xFF).toByte()
        }
        return pkt
    }

    private fun choosePadLen(plainLen: Int): Int {
        if (maxPad <= 0) return 0
        val headroom = MAX_WIRE_PACKET_SIZE - (OVERHEAD + plainLen)
        if (headroom <= 0) return 0
        var maxP = minOf(maxPad, headroom)
        var minP = 0
        if (plainLen <= 200) {
            minP = minOf(8, maxP)
        } else if (maxP > 24) {
            maxP = 24
        }
        if (maxP <= minP) return minP
        return minP + rng.nextInt(maxP - minP + 1)
    }

    private fun computeTag(data: ByteArray, offset: Int, len: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(macKeySpec)
        mac.update(data, offset, len)
        return mac.doFinal().copyOfRange(0, TAG_SIZE)
    }

    private fun hmacSha256(key: ByteArray, msg: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(msg)
    }
}
