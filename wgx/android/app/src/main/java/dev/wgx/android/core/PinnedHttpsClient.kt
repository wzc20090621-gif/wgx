package dev.wgx.android.core

import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

data class HttpPostOutcome(
    val body: String,
    val latencyMs: Long,
)

object PinnedHttpsClient {
    private val IPV4_LITERAL = Regex("""^\d{1,3}(?:\.\d{1,3}){3}$""")
    private val CONTENT_LENGTH_PATTERN = Regex("""(?im)^Content-Length:\s*(\d+)\r?$""")
    private val STATUS_CODE_PATTERN = Regex("""^HTTP/\S+\s+(\d{3})""")

    fun spkiPinSha256(cert: X509Certificate): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)
        return "sha256/" + Base64Codec.encodeStd(digest)
    }

    fun createPinnedTrustManager(pins: List<String>): X509TrustManager {
        val expectedDigests = pins.map { raw ->
            require(raw.startsWith("sha256/")) { "SPKI pin must start with sha256/" }
            val bytes = Base64Codec.decodeStd(raw.removePrefix("sha256/"))
            require(bytes.size == 32) { "SPKI pin must decode to 32 bytes" }
            bytes
        }
        require(expectedDigests.isNotEmpty()) { "At least one SPKI pin is required" }

        return object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {
                throw CertificateException("Client auth not supported")
            }

            override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {
                if (chain.isNullOrEmpty()) {
                    throw CertificateException("Empty server certificate chain")
                }
                val leaf = chain[0]
                leaf.checkValidity()
                val actualDigest = MessageDigest.getInstance("SHA-256").digest(leaf.publicKey.encoded)
                var matched = false
                for (expected in expectedDigests) {
                    if (MessageDigest.isEqual(expected, actualDigest)) {
                        matched = true
                    }
                }
                if (!matched) {
                    throw CertificateException("Server SPKI pin mismatch: got sha256/${Base64Codec.encodeStd(actualDigest)}")
                }
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
    }

    fun postForm(
        urlStr: String,
        formBody: String,
        sniOverride: String = "",
        connectHostOverride: String = "",
        pins: List<String> = emptyList(),
        timeoutMs: Int = 4_000,
        socketProtector: ((Socket) -> Boolean)? = null,
    ): HttpPostOutcome {
        val startNanos = System.nanoTime()
        val uri = URI(urlStr)
        val scheme = uri.scheme?.lowercase() ?: throw IllegalArgumentException("Missing URL scheme")
        val tls = when (scheme) {
            "https" -> true
            "http" -> false
            else -> throw IllegalArgumentException("Unsupported scheme: $scheme")
        }

        val urlHost = uri.host ?: throw IllegalArgumentException("Missing URL host")
        val port = if (uri.port > 0) uri.port else if (tls) 443 else 80
        val rawPath = uri.rawPath.orEmpty().ifEmpty { "/" }
        val pathWithQuery = if (!uri.rawQuery.isNullOrEmpty()) "$rawPath?${uri.rawQuery}" else rawPath
        val sniHost = sniOverride.trim().ifEmpty { urlHost }
        val connectHost = if (isIpLiteral(connectHostOverride.trim())) connectHostOverride.trim() else urlHost
        val hostHeader = if ((tls && port == 443) || (!tls && port == 80)) sniHost else "$sniHost:$port"

        val rawSocket = Socket()
        try {
            if (socketProtector != null) {
                // Android Socket allocates its native fd lazily; bind(0) before VpnService.protect(socket).
                rawSocket.bind(InetSocketAddress(0))
                if (!socketProtector.invoke(rawSocket)) {
                    throw java.io.IOException("VpnService.protect(socket) returned false")
                }
            }
            rawSocket.tcpNoDelay = true
            rawSocket.soTimeout = timeoutMs
            rawSocket.connect(InetSocketAddress(connectHost, port), timeoutMs)
            val channel: Socket = if (tls) {
                val factory = if (pins.isNotEmpty()) {
                    val ctx = SSLContext.getInstance("TLS")
                    ctx.init(null, arrayOf<TrustManager>(createPinnedTrustManager(pins)), SecureRandom())
                    ctx.socketFactory
                } else {
                    SSLSocketFactory.getDefault() as SSLSocketFactory
                }

                val ssl = factory.createSocket(rawSocket, sniHost, port, true) as SSLSocket
                val params = ssl.sslParameters
                if (!isIpLiteral(sniHost)) {
                    params.serverNames = listOf(SNIHostName(sniHost))
                }
                if (pins.isEmpty()) {
                    params.endpointIdentificationAlgorithm = "HTTPS"
                }
                ssl.sslParameters = params
                ssl.soTimeout = timeoutMs
                ssl.startHandshake()
                ssl
            } else {
                rawSocket
            }

            val bodyBytes = formBody.toByteArray(Charsets.UTF_8)
            val reqHeaders = (
                "POST $pathWithQuery HTTP/1.1\r\n" +
                    "Host: $hostHeader\r\n" +
                    "Content-Type: application/x-www-form-urlencoded\r\n" +
                    "Content-Length: ${bodyBytes.size}\r\n" +
                    "Connection: close\r\n" +
                    "User-Agent: Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/126.0 Mobile Safari/537.36\r\n" +
                    "\r\n"
                ).toByteArray(Charsets.UTF_8)

            val out = channel.getOutputStream()
            out.write(reqHeaders)
            out.write(bodyBytes)
            out.flush()

            val inp = channel.getInputStream()
            val buf = ByteArrayOutputStream()
            val chunk = ByteArray(4096)
            var headerEnd = -1
            var contentLength = -1

            while (true) {
                val n = inp.read(chunk)
                if (n <= 0) break
                buf.write(chunk, 0, n)
                if (headerEnd < 0) {
                    val bytes = buf.toByteArray()
                    headerEnd = indexOfHeaderEnd(bytes)
                    if (headerEnd >= 0) {
                        contentLength = parseContentLength(String(bytes, 0, headerEnd, Charsets.US_ASCII))
                    }
                }
                if (headerEnd >= 0 && contentLength >= 0 && buf.size() >= headerEnd + 4 + contentLength) {
                    break
                }
                if (buf.size() > (1 shl 20)) break
            }

            val rawResp = buf.toByteArray()
            val splitAt = if (headerEnd >= 0) headerEnd else rawResp.size
            val statusLine = String(rawResp, 0, splitAt, Charsets.US_ASCII).lineSequence().firstOrNull().orEmpty()
            val code = STATUS_CODE_PATTERN.find(statusLine)?.groupValues?.getOrNull(1)?.toIntOrNull() ?: 0
            if (code != 200) {
                throw IllegalStateException("Unexpected HTTP status $code ($statusLine)")
            }

            val bodyOffset = if (headerEnd >= 0) headerEnd + 4 else 0
            val bodyLen = if (contentLength >= 0) {
                minOf(contentLength, rawResp.size - bodyOffset)
            } else {
                rawResp.size - bodyOffset
            }
            val respBody = if (bodyLen > 0) String(rawResp, bodyOffset, bodyLen, Charsets.UTF_8) else ""
            val elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L
            return HttpPostOutcome(body = respBody, latencyMs = elapsedMs)
        } finally {
            try {
                rawSocket.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun indexOfHeaderEnd(bytes: ByteArray): Int {
        for (i in 0 until bytes.size - 3) {
            if (bytes[i] == '\r'.code.toByte() &&
                bytes[i + 1] == '\n'.code.toByte() &&
                bytes[i + 2] == '\r'.code.toByte() &&
                bytes[i + 3] == '\n'.code.toByte()
            ) {
                return i
            }
        }
        return -1
    }

    private fun parseContentLength(headers: String): Int {
        val m = CONTENT_LENGTH_PATTERN.find(headers) ?: return -1
        return m.groupValues[1].toIntOrNull() ?: -1
    }

    private fun isIpLiteral(value: String): Boolean {
        if (value.isEmpty()) return false
        return IPV4_LITERAL.matches(value) || value.contains(':')
    }
}
