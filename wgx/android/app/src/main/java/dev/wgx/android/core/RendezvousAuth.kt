package dev.wgx.android.core

import java.net.URLEncoder
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

data class RendezvousPageResult(
    val port: Int,
    val epoch: Long,
    val retrySeconds: Int,
)

object RendezvousAuth {
    private val PORT_PATTERN = Regex("""data-node="([0-9]*)"""")
    private val EPOCH_PATTERN = Regex("""data-epoch="([0-9]*)"""")
    private val RETRY_PATTERN = Regex("""data-retry="([0-9]*)"""")
    private val NONCE_RANDOM = SecureRandom()

    fun derivePublicKey(privateKey: ByteArray): ByteArray {
        require(privateKey.size == 32) { "privateKey must be 32 bytes" }
        val pub = ByteArray(32)
        Curve25519.eval(pub, 0, privateKey, null)
        return pub
    }

    fun deriveSharedSecret(privateKey: ByteArray, peerPublicKey: ByteArray, presharedKey: ByteArray? = null): ByteArray {
        require(privateKey.size == 32) { "privateKey must be 32 bytes" }
        require(peerPublicKey.size == 32) { "peerPublicKey must be 32 bytes" }
        val secret = ByteArray(32)
        Curve25519.eval(secret, 0, privateKey, peerPublicKey)
        if (presharedKey != null && presharedKey.isNotEmpty() && !presharedKey.all { it.toInt() == 0 }) {
            require(presharedKey.size == 32) { "presharedKey must be 32 bytes" }
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(presharedKey, "HmacSHA256"))
            return mac.doFinal(secret)
        }
        return secret
    }

    fun computeToken(sharedSecret: ByteArray, publicKeyBase64: String, timestampSec: Long, nonce: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(sharedSecret, "HmacSHA256"))
        val digest = mac.doFinal("$publicKeyBase64|$timestampSec|$nonce".toByteArray(Charsets.UTF_8))
        return Base64Codec.encodeUrlNoPad(digest.copyOf(16))
    }

    fun newNonce(): String {
        val bytes = ByteArray(16)
        NONCE_RANDOM.nextBytes(bytes)
        return bytesToHex(bytes)
    }

    fun buildFormBody(
        clientPrivateKeyBase64: String,
        serverPublicKeyBase64: String,
        presharedKeyBase64: String = "",
        state: String = "",
        timestampSec: Long = System.currentTimeMillis() / 1000L,
        nonce: String = newNonce(),
    ): String {
        val cPriv = Base64Codec.decodeStd(clientPrivateKeyBase64)
        val sPub = Base64Codec.decodeStd(serverPublicKeyBase64)
        val psk = if (presharedKeyBase64.isNotBlank()) Base64Codec.decodeStd(presharedKeyBase64) else null

        val cPubBase64 = Base64Codec.encodeStd(derivePublicKey(cPriv))
        val secret = deriveSharedSecret(cPriv, sPub, psk)
        val tok = computeToken(secret, cPubBase64, timestampSec, nonce)

        val sb = StringBuilder()
        sb.append("pubkey=").append(urlEnc(cPubBase64))
        sb.append("&ts=").append(timestampSec)
        sb.append("&nonce=").append(urlEnc(nonce))
        sb.append("&token=").append(urlEnc(tok))
        if (state.isNotEmpty()) {
            sb.append("&state=").append(urlEnc(state))
        }
        return sb.toString()
    }

    fun parsePage(html: String): RendezvousPageResult {
        val port = PORT_PATTERN.find(html)?.groupValues?.getOrNull(1)?.toIntOrNull()?.takeIf { it in 1..65535 } ?: 0
        val epoch = EPOCH_PATTERN.find(html)?.groupValues?.getOrNull(1)?.toLongOrNull()?.takeIf { it >= 0L } ?: 0L
        val retry = RETRY_PATTERN.find(html)?.groupValues?.getOrNull(1)?.toIntOrNull()?.takeIf { it >= 0 } ?: 0
        return RendezvousPageResult(port = port, epoch = epoch, retrySeconds = retry)
    }

    fun bytesToHex(bytes: ByteArray): String {
        val hex = "0123456789abcdef"
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = hex[v ushr 4]
            out[i * 2 + 1] = hex[v and 0x0F]
        }
        return String(out)
    }

    private fun urlEnc(v: String): String = URLEncoder.encode(v, "UTF-8")
}
