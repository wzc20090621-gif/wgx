package dev.wgx.android.core

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

/**
 * Local loopback UDP proxy (127.0.0.1:ephemeral) for Android libwg-go that wraps outbound
 * WireGuard packets with WGX-OBFS-v1 (plus junk bursts) over a VpnService.protect()-ed socket.
 */
class UdpObfsProxy(
    private val codec: ObfsCodec,
    remoteIp: String,
    remotePort: Int,
    socketProtector: ((DatagramSocket) -> Boolean)? = null,
) : AutoCloseable {

    private val localSock: DatagramSocket
    private val remoteSock: DatagramSocket
    private val closed = AtomicBoolean(false)

    @Volatile
    private var remoteAddr: InetSocketAddress = InetSocketAddress(InetAddress.getByName(remoteIp), remotePort)

    @Volatile
    private var wgPeerAddr: InetSocketAddress? = null

    private val t1: Thread
    private val t2: Thread

    val localPort: Int
        get() = localSock.localPort

    init {
        localSock = DatagramSocket(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
        remoteSock = DatagramSocket(0)
        if (socketProtector != null && !socketProtector.invoke(remoteSock)) {
            localSock.close()
            remoteSock.close()
            throw java.io.IOException("VpnService.protect(obfsDatagramSocket) returned false")
        }
        runCatching {
            localSock.receiveBufferSize = 2 shl 20
            localSock.sendBufferSize = 2 shl 20
            remoteSock.receiveBufferSize = 2 shl 20
            remoteSock.sendBufferSize = 2 shl 20
        }

        t1 = thread(start = true, isDaemon = true, name = "wgx-obfs-tx") { localToRemoteLoop() }
        t2 = thread(start = true, isDaemon = true, name = "wgx-obfs-rx") { remoteToLocalLoop() }
        sendJunkBurst()
    }

    fun updateRemote(ip: String, port: Int) {
        if (closed.get() || port !in 1..65535) return
        remoteAddr = InetSocketAddress(InetAddress.getByName(ip), port)
        sendJunkBurst()
    }

    fun sendJunkBurst() {
        if (closed.get() || codec.junkCount <= 0) return
        val dst = remoteAddr
        repeat(codec.junkCount) {
            runCatching {
                val junk = codec.makeJunkPacket()
                remoteSock.send(DatagramPacket(junk, junk.size, dst))
            }
        }
    }

    private fun localToRemoteLoop() {
        val buf = ByteArray(65536)
        val pkt = DatagramPacket(buf, buf.size)
        while (!closed.get()) {
            try {
                pkt.length = buf.size
                localSock.receive(pkt)
                val n = pkt.length
                if (n < ObfsCodec.MIN_WG_PAYLOAD_SIZE) continue
                wgPeerAddr = InetSocketAddress(pkt.address, pkt.port)

                // Emit pre-handshake junk burst before WireGuard Handshake Initiation (148B type 1).
                if (n == 148 && buf[0].toInt() == 1 && buf[1].toInt() == 0 && buf[2].toInt() == 0 && buf[3].toInt() == 0) {
                    sendJunkBurst()
                }

                val wrapped = codec.wrap(buf, 0, n)
                val dst = remoteAddr
                remoteSock.send(DatagramPacket(wrapped, wrapped.size, dst))
            } catch (_: Exception) {
                if (closed.get()) break
            }
        }
    }

    private fun remoteToLocalLoop() {
        val buf = ByteArray(65536)
        val pkt = DatagramPacket(buf, buf.size)
        while (!closed.get()) {
            try {
                pkt.length = buf.size
                remoteSock.receive(pkt)
                val raw = codec.unwrap(buf, pkt.length) ?: continue
                val dst = wgPeerAddr ?: continue
                localSock.send(DatagramPacket(raw, raw.size, dst))
            } catch (_: Exception) {
                if (closed.get()) break
            }
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        runCatching { localSock.close() }
        runCatching { remoteSock.close() }
        runCatching { t1.join(500) }
        runCatching { t2.join(500) }
    }
}
