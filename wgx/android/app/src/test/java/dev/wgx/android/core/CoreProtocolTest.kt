package dev.wgx.android.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import kotlin.concurrent.thread

class CoreProtocolTest {

    @Test
    fun rfc7748SharedSecretAndTokenParity() {
        // RFC 7748 Section 6.1 test vector matching Go wgx/pkg/proto/proto_test.go
        val alicePriv = hexToBytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        val bobPub = hexToBytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")

        val secret = RendezvousAuth.deriveSharedSecret(alicePriv, bobPub, null)
        assertEquals(
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
            RendezvousAuth.bytesToHex(secret),
        )

        val tok = RendezvousAuth.computeToken(secret, "test-pub-b64", 1700000000L, "deadbeef")
        assertEquals(22, tok.length)

        // PSK mixes secret cleanly with HMAC-SHA256
        val psk = ByteArray(32) { 0x42 }
        val secretWithPsk = RendezvousAuth.deriveSharedSecret(alicePriv, bobPub, psk)
        assertFalse(secret.contentEquals(secretWithPsk))
    }

    @Test
    fun pairingEncodeDecodeAndValidation() {
        val priv = ByteArray(32) { (it + 1).toByte() }
        val spub = ByteArray(32) { (it + 33).toByte() }
        val psk = ByteArray(32) { (it + 65).toByte() }

        val original = PairingPayload(
            version = 1,
            name = "pixel-9",
            endpoint = "203.0.113.10",
            port = 22180,
            serverPublicKey = Base64Codec.encodeStd(spub),
            clientPrivateKey = Base64Codec.encodeStd(priv),
            presharedKey = Base64Codec.encodeStd(psk),
            clientIp = "10.254.0.2/32",
            dns = listOf("1.1.1.1", "8.8.8.8"),
            rendezvousUrl = "https://203.0.113.10:8443/",
            sni = "vpn.example.com",
            pins = listOf("sha256/" + Base64Codec.encodeStd(ByteArray(32) { 0x11 })),
            routeMode = RouteMode.EXCLUDE_LAN,
        )

        val uri = PairingProtocol.encode(original)
        assertTrue(uri.startsWith(PairingProtocol.PAIRING_PREFIX))
        val decoded = PairingProtocol.decode(uri)
        assertEquals(original.validated(), decoded)

        // v1.3.0 obfs & transport fields round-trip cleanly alongside legacy v1 URIs.
        val obfsPayload = original.copy(
            obfsKey = Base64Codec.encodeStd(ByteArray(32) { (it + 9).toByte() }),
            obfsJunk = 3,
            obfsPad = 64,
            transportMode = TransportMode.OBFS_UDP,
        )
        val obfsUri = PairingProtocol.encode(obfsPayload)
        val obfsDecoded = PairingProtocol.decode(obfsUri)
        assertEquals(obfsPayload.validated(), obfsDecoded)

        assertThrows(IllegalArgumentException::class.java) {
            PairingProtocol.decode("wgx://v2/abc")
        }
        assertThrows(IllegalArgumentException::class.java) {
            original.copy(port = 0).validated()
        }
        assertThrows(IllegalArgumentException::class.java) {
            original.copy(pins = listOf("bad-pin")).validated()
        }
        assertThrows(IllegalArgumentException::class.java) {
            original.copy(rendezvousUrl = "ftp://example.com").validated()
        }
    }

    @Test
    fun obfsCodecMatchesGoCrossLanguageVectorAndAntiTamper() {
        // Exact deterministic test vector verified against Go wgx/pkg/obfs/obfs_test.go!
        val key = ByteArray(32) { it.toByte() }
        val codec = ObfsCodec(key, junkCount = 3, maxPad = 64)

        val plain = ByteArray(32)
        plain[0] = 4
        for (i in 4 until 32) {
            plain[i] = ((i * 31 + 4 * 7) and 0xFF).toByte()
        }
        val nonce = byteArrayOf(0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80.toByte())
        val pad = byteArrayOf(0xAA.toByte(), 0xBB.toByte(), 0xCC.toByte(), 0xDD.toByte())

        val wrapped = codec.wrapWithNonce(plain, nonce, pad)
        assertEquals(
            "1020304050607080b7ee9ef7562f62e07ad3e16ffe99728898f54346ebaaed5d5180e4910eff4b18ab91db65fb8da5da419c",
            RendezvousAuth.bytesToHex(wrapped),
        )
        val unwrapped = codec.unwrap(wrapped)
        assertTrue(unwrapped != null && unwrapped.contentEquals(plain))

        // Bit flip must be rejected.
        val tampered = wrapped.copyOf()
        tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 0x01).toByte()
        assertEquals(null, codec.unwrap(tampered))

        // Random wrap/unwrap for 148B WG Handshake Initiation + junk packet safety.
        val initPkt = ByteArray(148).also { it[0] = 1 }
        val obfsInit = codec.wrap(initPkt)
        assertFalse(ObfsCodec.isRawWireGuardPacket(obfsInit))
        assertTrue(codec.unwrap(obfsInit)?.contentEquals(initPkt) == true)

        val junk = codec.makeJunkPacket()
        assertFalse(ObfsCodec.isRawWireGuardPacket(junk))
        assertEquals(null, codec.unwrap(junk))
    }

    @Test
    fun cidrRouterAllModes() {
        val vpnSubnet = CidrRouter.deriveVpnSubnet("10.254.0.2/32")
        assertEquals("10.254.0.0/24", vpnSubnet.toString())

        val globalRoutes = CidrRouter.computeAllowedIps(RouteMode.GLOBAL, vpnSubnet)
        assertEquals(listOf("0.0.0.0/0"), globalRoutes.map { it.toString() })

        val exclRoutes = CidrRouter.computeAllowedIps(RouteMode.EXCLUDE_LAN, vpnSubnet)
        val lanIp = CidrRouter.parseIpv4Address("192.168.1.1")
        val corp10Ip = CidrRouter.parseIpv4Address("10.0.0.1")
        val vpnGwIp = CidrRouter.parseIpv4Address("10.254.0.1")
        val publicIp = CidrRouter.parseIpv4Address("8.8.8.8")
        assertFalse(exclRoutes.any { it.contains(lanIp) })
        assertFalse(exclRoutes.any { it.contains(corp10Ip) })
        assertTrue(exclRoutes.any { it.contains(vpnGwIp) })
        assertTrue(exclRoutes.any { it.contains(publicIp) })

        val onlyRoutes = CidrRouter.computeAllowedIps(
            mode = RouteMode.CUSTOM,
            vpnSubnet = vpnSubnet,
            customMode = CustomMode.ONLY,
            customCidrs = CidrRouter.parseCidrList(listOf("198.51.100.0/24 # test range")),
        )
        assertTrue(onlyRoutes.any { it.contains(CidrRouter.parseIpv4Address("198.51.100.42")) })
        assertTrue(onlyRoutes.any { it.contains(vpnGwIp) })
        assertFalse(onlyRoutes.any { it.contains(publicIp) })
    }

    @Test
    fun parsePageExtractsPortEpochRetry() {
        val decoy = """<div id="node" data-node="" data-epoch="0" data-retry="0"></div>"""
        val decoyParsed = RendezvousAuth.parsePage(decoy)
        assertEquals(0, decoyParsed.port)
        assertEquals(0L, decoyParsed.epoch)

        val live = """<div id="node" data-node="22345" data-epoch="7" data-retry="30"></div>"""
        val liveParsed = RendezvousAuth.parsePage(live)
        assertEquals(22345, liveParsed.port)
        assertEquals(7L, liveParsed.epoch)
        assertEquals(30, liveParsed.retrySeconds)
    }

    @Test
    fun pinnedHttpsClientAcceptsMatchingPinAndRejectsMismatch() {
        val ksFile = File.createTempFile("wgx-test", ".p12").apply { deleteOnExit(); delete() }
        val pass = "testpass"
        val keytool = File(System.getProperty("java.home"), "bin/keytool").absolutePath
        val proc = ProcessBuilder(
            keytool,
            "-genkeypair",
            "-alias", "wgx",
            "-keyalg", "EC",
            "-groupname", "secp256r1",
            "-dname", "CN=127.0.0.1",
            "-ext", "SAN=ip:127.0.0.1,dns:localhost",
            "-validity", "365",
            "-storetype", "PKCS12",
            "-keystore", ksFile.absolutePath,
            "-storepass", pass,
            "-keypass", pass,
        ).redirectErrorStream(true).start()
        val ktOut = proc.inputStream.bufferedReader().readText()
        assertEquals("keytool failed: $ktOut", 0, proc.waitFor())

        val ks = KeyStore.getInstance("PKCS12")
        ksFile.inputStream().use { ks.load(it, pass.toCharArray()) }
        val cert = ks.getCertificate("wgx") as X509Certificate
        val pin = PinnedHttpsClient.spkiPinSha256(cert)
        assertTrue(pin.startsWith("sha256/"))

        // Verify TrustManager directly.
        val tm = PinnedHttpsClient.createPinnedTrustManager(listOf(pin))
        tm.checkServerTrusted(arrayOf(cert), "ECDHE_ECDSA")

        val badPin = "sha256/" + Base64Codec.encodeStd(ByteArray(32) { 0x55 })
        val badTm = PinnedHttpsClient.createPinnedTrustManager(listOf(badPin))
        assertThrows(CertificateException::class.java) {
            badTm.checkServerTrusted(arrayOf(cert), "ECDHE_ECDSA")
        }

        // Verify live loopback HTTPS POST with matching pin and rejected bad pin.
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, pass.toCharArray())
        val srvCtx = SSLContext.getInstance("TLS")
        srvCtx.init(kmf.keyManagers, null, null)

        val srvSock = srvCtx.serverSocketFactory.createServerSocket(0, 5, java.net.InetAddress.getByName("127.0.0.1")) as SSLServerSocket
        val srvThread = thread(isDaemon = true) {
            while (!srvSock.isClosed) {
                try {
                    val client = srvSock.accept() as SSLSocket
                    thread(isDaemon = true) {
                        client.use { c ->
                            c.startHandshake()
                            val inp = c.getInputStream()
                            val buf = ByteArray(2048)
                            inp.read(buf)
                            val body = """<div data-node="22456" data-epoch="3" data-retry="0"></div>"""
                            val bodyBytes = body.toByteArray(Charsets.UTF_8)
                            val resp = (
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n" +
                                    "Content-Length: ${bodyBytes.size}\r\nConnection: close\r\n\r\n"
                                ).toByteArray(Charsets.UTF_8)
                            c.getOutputStream().write(resp)
                            c.getOutputStream().write(bodyBytes)
                            c.getOutputStream().flush()
                        }
                    }
                } catch (_: Exception) {
                    break
                }
            }
        }

        try {
            val url = "https://127.0.0.1:${srvSock.localPort}/"
            val okRes = PinnedHttpsClient.postForm(
                urlStr = url,
                formBody = "pubkey=abc&ts=1&nonce=12345678&token=xyz",
                pins = listOf(pin),
                timeoutMs = 3_000,
            )
            val page = RendezvousAuth.parsePage(okRes.body)
            assertEquals(22456, page.port)
            assertEquals(3L, page.epoch)

            assertThrows(Exception::class.java) {
                PinnedHttpsClient.postForm(
                    urlStr = url,
                    formBody = "pubkey=abc&ts=1&nonce=12345678&token=xyz",
                    pins = listOf(badPin),
                    timeoutMs = 3_000,
                )
            }
        } finally {
            srvSock.close()
            srvThread.join(1000)
        }
    }

    private fun hexToBytes(hex: String): ByteArray {
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            out[i] = hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return out
    }
}
