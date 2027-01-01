package dev.wgx.android.core

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.IOException
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import kotlin.concurrent.thread

/**
 * Local loopback UDP proxy (127.0.0.1:ephemeral) for Android libwg-go that carries WireGuard
 * packets inside an authenticated RFC 6455 Binary WebSocket over TLS (:443), bypassing UDP DPI
 * while dialing the pre-resolved IPv4 address directly via VpnService.protect().
 */
class Tls443TunnelProxy(
    private val profile: PairingPayload,
    private val connectIp: String,
    private val socketProtector: ((Socket) -> Boolean)? = null,
    private val onLog: ((String, String) -> Unit)? = null,
) : AutoCloseable {

    companion object {
        private const val WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        private const val MAX_FRAME_LEN = 65536
        private const val PING_INTERVAL_MS = 25_000L
        private const val READ_TIMEOUT_MS = 75_000
        private val IPV4_LITERAL = Regex("""^\d{1,3}(?:\.\d{1,3}){3}$""")
    }

    private val localSock: DatagramSocket = DatagramSocket(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
    private val closed = AtomicBoolean(false)
    private val connected = AtomicBoolean(false)
    private val writeLock = Any()
    private val rng = SecureRandom()

    @Volatile
    private var wgPeerAddr: InetSocketAddress? = null

    @Volatile
    private var activeSocket: Socket? = null

    @Volatile
    private var activeOut: OutputStream? = null

    private val localThread: Thread
    private val sessionThread: Thread

    val localPort: Int
        get() = localSock.localPort

    val isConnected: Boolean
        get() = connected.get()

    init {
        runCatching {
            localSock.receiveBufferSize = 2 shl 20
            localSock.sendBufferSize = 2 shl 20
        }
        localThread = thread(start = true, isDaemon = true, name = "wgx-tls443-udp") { localUdpLoop() }
        sessionThread = thread(start = true, isDaemon = true, name = "wgx-tls443-ws") { sessionLoop() }
    }

    fun waitConnected(timeoutMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (!closed.get() && System.currentTimeMillis() < deadline) {
            if (connected.get()) return true
            runCatching { Thread.sleep(30) }
        }
        return connected.get()
    }

    private fun localUdpLoop() {
        val buf = ByteArray(65536)
        val pkt = DatagramPacket(buf, buf.size)
        while (!closed.get()) {
            try {
                pkt.length = buf.size
                localSock.receive(pkt)
                if (pkt.length < 32) continue
                wgPeerAddr = InetSocketAddress(pkt.address, pkt.port)
                val out = activeOut ?: continue
                try {
                    writeWsFrame(out, opcode = 0x2, payload = buf, offset = 0, len = pkt.length)
                } catch (_: Exception) {
                    runCatching { activeSocket?.close() }
                }
            } catch (_: Exception) {
                if (closed.get()) break
            }
        }
    }

    private fun sessionLoop() {
        var backoffMs = 1_000L
        while (!closed.get()) {
            var sock: Socket? = null
            var pingThread: Thread? = null
            val pingStop = AtomicBoolean(false)
            try {
                val (s, dis, out) = dialAndUpgrade()
                sock = s
                activeSocket = s
                activeOut = out
                connected.set(true)
                backoffMs = 1_000L
                onLog?.invoke("I", "TLS-443 兜底隧道已连通 ($connectIp)")

                pingThread = thread(start = true, isDaemon = true, name = "wgx-tls443-ping") {
                    while (!closed.get() && !pingStop.get()) {
                        try {
                            Thread.sleep(PING_INTERVAL_MS)
                            if (closed.get() || pingStop.get()) break
                            writeWsFrame(out, opcode = 0x9, payload = ByteArray(0), offset = 0, len = 0)
                        } catch (_: Exception) {
                            runCatching { s.close() }
                            break
                        }
                    }
                }

                s.soTimeout = READ_TIMEOUT_MS
                while (!closed.get()) {
                    val payload = readNextBinaryFrame(s, dis, out) ?: break
                    if (payload.size < 32) continue
                    val dst = wgPeerAddr ?: continue
                    localSock.send(DatagramPacket(payload, payload.size, dst))
                }
            } catch (e: Exception) {
                if (!closed.get()) {
                    onLog?.invoke("W", "TLS-443 隧道断开/建连失败 (${e.message})，${backoffMs / 1000}s 后重连")
                }
            } finally {
                pingStop.set(true)
                connected.set(false)
                activeOut = null
                activeSocket = null
                runCatching { sock?.close() }
                runCatching { pingThread?.interrupt() }
            }

            if (closed.get()) break
            runCatching { Thread.sleep(backoffMs) }
            backoffMs = minOf(backoffMs * 2L, 15_000L)
        }
    }

    private fun dialAndUpgrade(): Triple<Socket, DataInputStream, OutputStream> {
        val uri = URI(profile.rendezvousUrl)
        val urlHost = uri.host ?: throw IOException("Missing rendezvous host")
        val port = if (uri.port > 0) uri.port else 443
        val sniHost = profile.sni.trim().ifEmpty { urlHost }
        val hostHeader = if (port == 443) sniHost else "$sniHost:$port"
        val rawPath = uri.rawPath.orEmpty().ifEmpty { "/" }
        val reqPath = if (!uri.rawQuery.isNullOrEmpty()) "$rawPath?${uri.rawQuery}" else rawPath

        val rawSocket = Socket()
        try {
            if (socketProtector != null) {
                rawSocket.bind(InetSocketAddress(0))
                if (!socketProtector.invoke(rawSocket)) {
                    throw IOException("VpnService.protect(tls443Socket) returned false")
                }
            }
            rawSocket.tcpNoDelay = true
            rawSocket.soTimeout = 8_000
            rawSocket.connect(InetSocketAddress(connectIp, port), 6_000)

            val factory = if (profile.pins.isNotEmpty()) {
                val ctx = SSLContext.getInstance("TLS")
                ctx.init(null, arrayOf<TrustManager>(PinnedHttpsClient.createPinnedTrustManager(profile.pins)), SecureRandom())
                ctx.socketFactory
            } else {
                SSLSocketFactory.getDefault() as SSLSocketFactory
            }

            val ssl = factory.createSocket(rawSocket, sniHost, port, true) as SSLSocket
            val params = ssl.sslParameters
            if (!isIpLiteral(sniHost)) {
                params.serverNames = listOf(SNIHostName(sniHost))
            }
            if (profile.pins.isEmpty()) {
                params.endpointIdentificationAlgorithm = "HTTPS"
            }
            // Force HTTP/1.1 ALPN so Go's net/http server accepts RFC 6455 hijack cleanly.
            runCatching {
                params.applicationProtocols = arrayOf("http/1.1")
            }
            ssl.sslParameters = params
            ssl.tcpNoDelay = true
            ssl.soTimeout = 8_000
            ssl.startHandshake()

            val authFields = parseFormFields(
                RendezvousAuth.buildFormBody(
                    clientPrivateKeyBase64 = profile.clientPrivateKey,
                    serverPublicKeyBase64 = profile.serverPublicKey,
                    presharedKeyBase64 = profile.presharedKey,
                    state = "",
                )
            )
            val wsKeyBytes = ByteArray(16).also { rng.nextBytes(it) }
            val wsKey = Base64Codec.encodeStd(wsKeyBytes)

            val req = buildString {
                append("GET ").append(reqPath).append(" HTTP/1.1\r\n")
                append("Host: ").append(hostHeader).append("\r\n")
                append("Upgrade: websocket\r\n")
                append("Connection: Upgrade\r\n")
                append("Sec-WebSocket-Key: ").append(wsKey).append("\r\n")
                append("Sec-WebSocket-Version: 13\r\n")
                append("X-Wgx-Pub: ").append(authFields["pubkey"].orEmpty()).append("\r\n")
                append("X-Wgx-Ts: ").append(authFields["ts"].orEmpty()).append("\r\n")
                append("X-Wgx-Nonce: ").append(authFields["nonce"].orEmpty()).append("\r\n")
                append("X-Wgx-Token: ").append(authFields["token"].orEmpty()).append("\r\n")
                append("\r\n")
            }
            val out = ssl.getOutputStream()
            out.write(req.toByteArray(Charsets.UTF_8))
            out.flush()

            val bis = BufferedInputStream(ssl.getInputStream(), 32 * 1024)
            val headerBlock = readHttpHeaders(bis)
            val lines = headerBlock.split("\r\n")
            val statusLine = lines.firstOrNull().orEmpty()
            if (!statusLine.contains(" 101 ")) {
                throw IOException("Server rejected TLS-443 upgrade: $statusLine")
            }
            val accept = lines.drop(1)
                .firstOrNull { it.startsWith("Sec-WebSocket-Accept:", ignoreCase = true) }
                ?.substringAfter(':')?.trim().orEmpty()
            val expectedAccept = computeWsAccept(wsKey)
            if (accept != expectedAccept) {
                throw IOException("Invalid Sec-WebSocket-Accept")
            }

            return Triple(ssl, DataInputStream(bis), out)
        } catch (e: Exception) {
            runCatching { rawSocket.close() }
            throw e
        }
    }

    private fun readHttpHeaders(inp: BufferedInputStream): String {
        val baos = ByteArrayOutputStream()
        var matched = 0
        while (baos.size() < 16384) {
            val b = inp.read()
            if (b < 0) throw EOFException("EOF reading HTTP upgrade response")
            baos.write(b)
            matched = when {
                (matched == 0 || matched == 2) && b == '\r'.code -> matched + 1
                (matched == 1 || matched == 3) && b == '\n'.code -> matched + 1
                b == '\r'.code -> 1
                else -> 0
            }
            if (matched == 4) break
        }
        return String(baos.toByteArray(), Charsets.US_ASCII)
    }

    private fun writeWsFrame(out: OutputStream, opcode: Int, payload: ByteArray, offset: Int, len: Int) {
        val mask = ByteArray(4)
        rng.nextBytes(mask)
        val header = ByteArrayOutputStream(14)
        header.write(0x80 or (opcode and 0x0F))
        when {
            len <= 125 -> header.write(0x80 or len)
            len <= 65535 -> {
                header.write(0x80 or 126)
                header.write((len ushr 8) and 0xFF)
                header.write(len and 0xFF)
            }
            else -> throw IOException("WS frame too large: $len")
        }
        header.write(mask)
        val hdrBytes = header.toByteArray()
        val frame = ByteArray(hdrBytes.size + len)
        System.arraycopy(hdrBytes, 0, frame, 0, hdrBytes.size)
        for (i in 0 until len) {
            frame[hdrBytes.size + i] = (payload[offset + i].toInt() xor mask[i and 3].toInt()).toByte()
        }
        synchronized(writeLock) {
            out.write(frame)
            out.flush()
        }
    }

    private fun readNextBinaryFrame(sock: Socket, dis: DataInputStream, out: OutputStream): ByteArray? {
        var fragBuf: ByteArrayOutputStream? = null
        while (true) {
            // Refresh socket read timeout before each frame (including Ping/Pong) so idle keepalives never drop.
            runCatching { sock.soTimeout = READ_TIMEOUT_MS }
            val b0 = dis.readUnsignedByte()
            val b1 = dis.readUnsignedByte()
            val fin = (b0 and 0x80) != 0
            val opcode = b0 and 0x0F
            val masked = (b1 and 0x80) != 0
            var length = (b1 and 0x7F).toLong()
            if (length == 126L) {
                length = dis.readUnsignedShort().toLong()
            } else if (length == 127L) {
                length = dis.readLong()
            }
            if (length < 0 || length > MAX_FRAME_LEN) {
                throw IOException("WS frame length out of bounds: $length")
            }
            val maskKey = if (masked) ByteArray(4).also { dis.readFully(it) } else null
            val payload = ByteArray(length.toInt())
            if (payload.isNotEmpty()) {
                dis.readFully(payload)
                if (maskKey != null) {
                    for (i in payload.indices) {
                        payload[i] = (payload[i].toInt() xor maskKey[i and 3].toInt()).toByte()
                    }
                }
            }

            when (opcode) {
                0x9 -> { // Ping -> Pong
                    runCatching { writeWsFrame(out, 0xA, payload, 0, payload.size) }
                }
                0xA -> { /* Pong */ }
                0x8 -> { // Close
                    runCatching { writeWsFrame(out, 0x8, ByteArray(0), 0, 0) }
                    return null
                }
                0x2 -> { // Binary
                    if (fin) return payload
                    fragBuf = ByteArrayOutputStream().apply { write(payload) }
                }
                0x0 -> { // Continuation
                    val fb = fragBuf ?: throw IOException("Unexpected continuation frame")
                    fb.write(payload)
                    if (fb.size() > MAX_FRAME_LEN) throw IOException("Fragmented WS message too large")
                    if (fin) return fb.toByteArray()
                }
                0x1 -> { /* Ignore text */ }
                else -> throw IOException("Unsupported WS opcode: $opcode")
            }
        }
    }

    private fun computeWsAccept(secKey: String): String {
        val sha1 = MessageDigest.getInstance("SHA-1").digest((secKey + WS_GUID).toByteArray(Charsets.US_ASCII))
        return Base64Codec.encodeStd(sha1)
    }

    private fun parseFormFields(formBody: String): Map<String, String> {
        val out = HashMap<String, String>()
        for (pair in formBody.split('&')) {
            val eq = pair.indexOf('=')
            if (eq > 0) {
                val k = java.net.URLDecoder.decode(pair.substring(0, eq), "UTF-8")
                val v = java.net.URLDecoder.decode(pair.substring(eq + 1), "UTF-8")
                out[k] = v
            }
        }
        return out
    }

    private fun isIpLiteral(value: String): Boolean {
        if (value.isEmpty()) return false
        return IPV4_LITERAL.matches(value) || value.contains(':')
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        connected.set(false)
        runCatching { localSock.close() }
        runCatching { activeSocket?.close() }
        runCatching { localThread.join(500) }
        runCatching { sessionThread.join(500) }
    }
}
