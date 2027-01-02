package io.github.uzairjones.appinsights

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.Random
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import kotlin.concurrent.thread

/** What a hostile app or a hostile server could hand to the part that passes everything on. The others must not notice any of it. */
class HostileTest {
    private val chance = Random(21)
    private val open = ArrayList<AutoCloseable>()

    @After fun end() = open.forEach { it.close() }

    private fun phone(most: Int = 600, owners: (Flow) -> Int = { 10_123 }) = FakePhone(most = most, owners = owners).also { open.add(AutoCloseable(it::close)) }

    private fun bytes(size: Int) = ByteArray(size).also(Random(size.toLong())::nextBytes)

    /** Gives back everything it's told. */
    private fun echo(): Int {
        val server = ServerSocket(0, 500, InetAddress.getByName("127.0.0.1")).also(open::add)
        thread(isDaemon = true) {
            while (true) {
                val socket = try { server.accept() } catch (_: Exception) { return@thread }
                thread(isDaemon = true) { socket.use { try { it.inputStream.copyTo(it.outputStream) } catch (_: Exception) { /* the app is gone */ } } }
            }
        }
        return server.localPort
    }

    private fun echoUdp(): Int {
        val socket = DatagramSocket(InetSocketAddress("127.0.0.1", 0)).also(open::add)
        thread(isDaemon = true) {
            try {
                while (true) { val p = DatagramPacket(ByteArray(3000), 3000); socket.receive(p); socket.send(DatagramPacket(p.data, p.length, p.socketAddress)) }
            } catch (_: Exception) { /* the test is over */ }
        }
        return socket.localPort
    }

    /** With a few bytes changed, taken out or put in, or without its end. */
    private fun damaged(right: ByteArray): ByteArray {
        var all = right.copyOf()
        repeat(1 + chance.nextInt(5)) {
            val near = if (chance.nextBoolean()) minOf(all.size, 64) else all.size      // that's where it decides what happens
            if (near == 0) return all
            val at = chance.nextInt(near)
            when (chance.nextInt(8)) {
                0 -> all = all.copyOf(at)
                1 -> all = all.copyOf(at) + all.copyOfRange(minOf(all.size, at + 1 + chance.nextInt(8)), all.size)
                2 -> all = all.copyOf(at) + ByteArray(1 + chance.nextInt(8)).also(chance::nextBytes) + all.copyOfRange(at, all.size)
                3 -> all[at] = listOf(0, 1, 127, 128, 255)[chance.nextInt(5)].toByte()
                else -> all[at] = chance.nextInt().toByte()
            }
        }
        return all
    }

    private fun packets(port: Int, from: Int): List<ByteArray> {
        val all = ArrayList<ByteArray>()
        val maker = Answers()
        for (six in listOf(false, true)) {
            val there = InetAddress.getByName(if (six) "::1" else "127.0.0.1").address.copyOf(16)
            val own = ByteArray(16).also { it[0] = if (six) 0xfd.toByte() else 10 }
            val flow = Flow(local = port, remote = from).also { it.setAddress(own, 0, if (six) 16 else 4) }
            for (flags in listOf(Packet.SYN, Packet.ACK, Packet.ACK or Packet.PSH, Packet.FIN or Packet.ACK, Packet.RST, Packet.SYN or Packet.FIN)) {
                bytes(200).copyInto(maker.bytes, maker.room(six, TCP))
                all.add(maker.bytes.copyOf(maker.tcp(flow, there, 77, chance.nextInt(), flags, 500, if (flags == Packet.ACK) 200 else 0, if (flags and Packet.SYN != 0) 1400 else 0)))
            }
            bytes(200).copyInto(maker.bytes, maker.room(six, UDP))
            all.add(maker.bytes.copyOf(maker.udp(flow, there, 200)))
        }
        return all
    }

    @Test fun `damaged packets are never read past their end`() {
        val right = packets(443, 40_000)
        var fine = 0
        repeat(400_000) {
            val one = damaged(right[it % right.size])
            val packet = Packet(one.size)
            one.copyInto(packet.bytes)
            packet.length = one.size
            if (!packet.read()) return@repeat
            fine++
            assertTrue(packet.size >= 0 && packet.start >= 20 && packet.start + packet.size <= one.size && packet.segment in 0..65_535)
        }
        assertTrue("some can be read all the same, $fine", fine > 50_000)
    }

    @Test fun `damaged messages don't give strange names`() {
        fun check(name: String?) = assertTrue("$name", name == null || Regex("[a-z0-9_.-]{0,253}").matches(name))
        val engine = SSLContext.getInstance("TLS").apply { init(null, null, SecureRandom()) }.createSSLEngine()
        engine.useClientMode = true
        engine.sslParameters = engine.sslParameters.apply { serverNames = listOf(SNIHostName("login.example.com")) }
        val out = ByteBuffer.allocate(engine.session.packetBufferSize)
        engine.wrap(ByteBuffer.allocate(0), out)
        val hello = out.array().copyOf(out.position())
        repeat(150_000) {
            val one = damaged(hello)
            check(Names.ofHello(one, one.size))
            val opening = Opening()
            val cut = if (one.isEmpty()) 0 else chance.nextInt(one.size)
            if (cut > 0) opening.add(one, 0, cut)
            if (one.size > cut) opening.add(one, cut, one.size - cut)
            check(opening.name)
        }
        val lookup = ByteArrayOutputStream().apply {
            write(byteArrayOf(1, 2, 0x81.toByte(), 0x80.toByte(), 0, 1, 0, 2, 0, 0, 0, 0, 4, 115, 104, 111, 112, 7, 101, 120, 97, 109, 112, 108, 101, 0, 0, 1, 0, 1))
            repeat(2) { write(byteArrayOf(0xC0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 1, 2, 3)) }
        }.toByteArray()
        assertEquals("shop.example", Names.ofLookup(lookup, 0, lookup.size)!!.first)
        repeat(300_000) {
            val one = damaged(lookup)
            check(Names.ofLookup(one, 0, one.size)?.also { found -> assertTrue(found.second.size in 1..64) }?.first)
        }
    }

    @Test fun `a message that never ends is given up`() {
        val opening = Opening()
        val piece = byteArrayOf(22, 3, 1, 0x40, 0) + ByteArray(1000)
        var pieces = 0
        while (opening.add(piece, 0, piece.size) == null) pieces++
        assertTrue("after $pieces pieces", pieces < 40 && opening.taken().size <= 32 * 1024)
        assertEquals("", opening.name)
    }

    @Test fun `damaged packets among those of others`() {
        val port = echo()
        val closed = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
        val phone = phone()
        val before = phone.app(port).also { assertTrue(it.connect()) }
        val right = (0 until 40).flatMap { packets(if (it % 5 == 0) closed else port, 50_000 + it) }
        var sent = 0
        repeat(60_000) {
            val one = if (it % 3 == 0) right[chance.nextInt(right.size)] else damaged(right[chance.nextInt(right.size)])
            val packet = Packet(maxOf(one.size, 1)).apply { one.copyInto(bytes); length = one.size }
            // Nothing of this may reach anything but the test's own server
            if (packet.read() && !(packet.flow.address().isLoopbackAddress && packet.flow.remote in setOf(port, closed))) return@repeat
            phone.toRelay(one)
            sent++
            if (it % 10_000 == 0) phone.app(port).let { app -> assertTrue(app.connect()); assertArrayEquals(bytes(3000), app.talk(bytes(3000))) }
        }
        assertTrue("$sent", sent > 50_000)
        assertArrayEquals("the one from before all this", bytes(30_000), before.talk(bytes(30_000)))
    }

    @Test fun `an app with too many connections loses its own, and not those of others`() {
        val port = echo()
        val phone = phone(most = 60) { if (it.local == 40_000) 10_123 else 10_666 }
        val other = phone.app(port).also { assertTrue(it.connect()) }
        repeat(400) { assertTrue(phone.app(port).connect()) }
        val now = phone.seen.values.filter { it.open }
        assertEquals(60, now.size)
        assertEquals(1, now.count { it.owner == 10_123 })
        assertArrayEquals(bytes(50_000), other.talk(bytes(50_000)))
    }

    @Test fun `the same with conversations over UDP`() {
        val port = echoUdp()
        val phone = phone(most = 60) { if (it.local == 40_000) 10_123 else 10_666 }
        val other = phone.app(port)
        fun works() { other.sendUdp(bytes(100)); assertArrayEquals(bytes(100), other.nextUdp(3000)) }
        works()
        repeat(400) { phone.app(port).let { app -> app.sendUdp(bytes(10)); assertArrayEquals(bytes(10), app.nextUdp(3000)) } }
        val now = phone.seen.values.filter { it.open }
        assertEquals(30, now.size)
        works()
        assertEquals("still the same conversation", 1, phone.seen.values.count { it.owner == 10_123 })
    }

    @Test fun `a server that fills the phone is held up`() {
        val server = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1")).also(open::add)
        val written = java.util.concurrent.atomic.AtomicLong()
        thread(isDaemon = true) {
            while (true) {
                val socket = try { server.accept() } catch (_: Exception) { return@thread }
                thread(isDaemon = true) { try { while (true) { socket.outputStream.write(ByteArray(10_000)); written.addAndGet(10_000) } } catch (_: Exception) { /* the app is gone */ } }
            }
        }
        val phone = phone()
        repeat(20) { assertTrue(phone.app(server.localPort).connect()) }         // and then these apps never confirm anything
        Thread.sleep(1500)
        val first = written.get()
        Thread.sleep(700)
        assertEquals("it can't send any more", first, written.get())
        val port = echo()
        phone.app(port).let { app -> assertTrue(app.connect()); assertArrayEquals(bytes(3000), app.talk(bytes(3000))) }
    }
}
