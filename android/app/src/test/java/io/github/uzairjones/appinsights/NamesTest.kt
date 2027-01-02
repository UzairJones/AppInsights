package io.github.uzairjones.appinsights

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.Random
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext

class NamesTest {
    /** What a real TLS library sends first. */
    private fun hello(name: String): ByteArray {
        val engine = SSLContext.getInstance("TLS").apply { init(null, null, SecureRandom()) }.createSSLEngine()
        engine.useClientMode = true
        engine.sslParameters = engine.sslParameters.apply { serverNames = listOf(SNIHostName(name)) }
        val out = ByteBuffer.allocate(engine.session.packetBufferSize)
        engine.beginHandshake()
        engine.wrap(ByteBuffer.allocate(0), out)
        return out.array().copyOf(out.position())
    }

    @Test fun `the name in the first message of TLS is found`() {
        val sent = hello("login.example.com")
        val opening = Opening()
        assertEquals(Opening.Kind.TLS, opening.add(sent, 0, sent.size))
        assertEquals("login.example.com", opening.name)
    }

    @Test fun `also when it comes in small pieces, or split over records`() {
        val sent = hello("a-rather-long-name.for-a-website.example")
        val opening = Opening()
        for (i in 0 until sent.size - 1) assertNull(opening.add(sent, i, 1))
        assertEquals(Opening.Kind.TLS, opening.add(sent, sent.size - 1, 1))
        assertEquals("a-rather-long-name.for-a-website.example", opening.name)

        val body = sent.copyOfRange(5, sent.size)
        val split = ByteArrayOutputStream()
        for (from in body.indices step 50) {
            val piece = body.copyOfRange(from, minOf(from + 50, body.size))
            split.write(byteArrayOf(22, 3, 1, 0, piece.size.toByte()) + piece)
        }
        val other = Opening()
        assertEquals(Opening.Kind.TLS, other.add(split.toByteArray(), 0, split.size()))
        assertEquals("a-rather-long-name.for-a-website.example", other.name)
    }

    @Test fun `requests and everything else are told apart`() {
        fun kind(text: String) = text.toByteArray().let { Opening().add(it, 0, it.size) }
        assertEquals(Opening.Kind.HTTP, kind("GET / HTTP/1.1\r\n"))
        assertEquals(Opening.Kind.HTTP, kind("POST /x"))
        assertNull(kind("GE"))
        assertNull(kind("OPTION"))
        assertEquals(Opening.Kind.OTHER, kind("GETTING"))
        assertEquals(Opening.Kind.OTHER, kind("SSH-2.0-x"))
        assertEquals(Opening.Kind.OTHER, kind("\u0016\u0005\u0001"))
    }

    @Test fun `the example packet in the standard for QUIC is opened`() {
        val packet = bytes(EXAMPLE)
        assertTrue(QuicOpening.fits(packet, 0, packet.size))
        val before = packet.copyOf()
        assertEquals("example.com", QuicOpening().add(packet, 0, packet.size))
        assertTrue("the packet itself stays as it was", before.contentEquals(packet))
    }

    @Test fun `what only looks like QUIC does no harm`() {
        val packet = bytes(EXAMPLE)
        packet[500] = (packet[500] + 1).toByte()
        assertEquals("", QuicOpening().add(packet, 0, packet.size))
        assertFalse(QuicOpening.fits(ByteArray(1200), 0, 1200))
        val random = Random(7)
        repeat(3000) {
            val noise = ByteArray(1000 + random.nextInt(300)).also(random::nextBytes)
            noise[0] = (0xC0 or (noise[0].toInt() and 0x0F)).toByte()
            byteArrayOf(0, 0, 0, 1).copyInto(noise, 1)
            val opening = QuicOpening()
            repeat(3) { opening.add(noise, 0, noise.size) }
        }
    }

    private fun lookup(name: String, vararg answers: Pair<Int, ByteArray>): ByteArray {
        val all = ByteArrayOutputStream()
        val out = DataOutputStream(all)
        for (number in listOf(0x1234, 0x8180, 1, answers.size, 0, 0)) out.writeShort(number)
        for (part in name.split('.')) { out.writeByte(part.length); out.writeBytes(part) }
        out.writeByte(0)
        out.writeShort(1)
        out.writeShort(1)
        for ((type, data) in answers) {
            out.writeShort(0xC00C)
            out.writeShort(type)
            out.writeShort(1)
            out.writeInt(60)
            out.writeShort(data.size)
            out.write(data)
        }
        return all.toByteArray()
    }

    @Test fun `a lookup gives the name that was asked for, with all its addresses`() {
        val six = ByteArray(16).also { it[0] = 0x20; it[1] = 1; it[15] = 9 }
        val alias = byteArrayOf(3, 99, 100, 110, 0)
        val message = lookup("Shop.Example.com", 5 to alias, 1 to byteArrayOf(93, 184.toByte(), 1, 2), 28 to six)
        val (name, addresses) = Names.ofLookup(byteArrayOf(9, 9) + message, 2, message.size)!!
        assertEquals("shop.example.com", name)
        assertEquals(listOf("93.184.1.2", "2001:0:0:0:0:0:0:9"), addresses.map { it.hostAddress })
    }

    @Test fun `questions, errors and broken lookups give nothing`() {
        val right = lookup("a.example", 1 to byteArrayOf(1, 2, 3, 4))
        assertNull(Names.ofLookup(right.copyOf().also { it[2] = 1 }, 0, right.size))
        assertNull(Names.ofLookup(right.copyOf().also { it[3] = 0x83.toByte() }, 0, right.size))
        for (size in 0 until right.size) assertNull(Names.ofLookup(right, 0, size))
        assertNull(Names.ofLookup(lookup("bad name<script>.example", 1 to byteArrayOf(1, 2, 3, 4)), 0, 60))
        val random = Random(3)
        repeat(20_000) {
            val noise = right.copyOf()
            repeat(4) { noise[random.nextInt(noise.size)] = random.nextInt().toByte() }
            Names.ofLookup(noise, 0, noise.size)
            Names.ofHello(noise, noise.size)
        }
    }

    private fun bytes(hex: String) = ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    /** RFC 9001, appendix A.2 */
    private val EXAMPLE =
        "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f6330" +
        "0099f3991c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6" +
        "005f80fcb7df621230c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5457afd84d05dfffdb20392844ae812154682e9cf" +
        "012f9021a6f0be17ddd0c2084dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec4e15daf8500a6ef69ec4e3feb6b1d98e" +
        "610ac8b7ec3faf6ad760b7bad1db4ba3485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db059ae0648db2f64264ed5e39" +
        "be2e20d82df566da8dd5998ccabdae053060ae6c7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f89937f5a67258bf63" +
        "ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c7468449a13" +
        "d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663ac69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00" +
        "f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699d" +
        "bfe5896425c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c" +
        "1f28ff18f58891ffef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198e3fc433f9f2541010ae17c1bf202580f6047472f" +
        "b36857fe843b19f5984009ddc324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73203a4a13e96f5432ec0fd4a1ee65accd" +
        "d5e3904df54c1da510b0ff20dcc0c77fcb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450efc60ac47683d7b8d0f811365" +
        "565fd98c4c8eb936bcab8d069fc33bd801b03adea2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e72404790a2181014f3b94a" +
        "4e97d117b438130368cc39dbb2d198065ae3986547926cd2162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f440591f35" +
        "5e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca06948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e" +
        "8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263f" +
        "f8f0940054da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab760d58a606654f9f4400e8b38591356fbf6425aca26dc852" +
        "44259ff2b19c41b9f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4056df31bd267b6b90a079831aaf579be0a390131" +
        "37aac6d404f518cfd46840647e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241e221af44860018ab0856972e194cd934"
}
