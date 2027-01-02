package io.github.uzairjones.appinsights

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.Collections
import java.util.Random
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** The relay between a made-up phone, which can lose packets in both directions, and real servers on this computer. */
class RelayTest {
    private val phone = FakePhone()
    private val servers = ArrayList<AutoCloseable>()

    @After fun end() {
        servers.forEach { it.close() }
        phone.close()
    }

    private fun server(six: Boolean = false, serve: (Socket) -> Unit): Int {
        val server = ServerSocket(0, 200, InetAddress.getByName(if (six) "::1" else "127.0.0.1"))
        servers.add(server)
        thread(isDaemon = true) {
            while (true) {
                val socket = try { server.accept() } catch (_: Exception) { return@thread }
                thread(isDaemon = true) { socket.use { try { serve(it) } catch (_: Exception) { /* the test sees it */ } } }
            }
        }
        return server.localPort
    }

    private fun bytes(size: Int, seed: Long = size.toLong()) = ByteArray(size).also(Random(seed)::nextBytes)

    @Test fun `what is sent comes back, in both versions of IP`() {
        for (six in listOf(false, true)) {
            val port = server(six) { it.inputStream.copyTo(it.outputStream) }
            val app = phone.app(port, six)
            assertTrue(app.connect())
            assertArrayEquals(bytes(300), app.talk(bytes(300)))
        }
    }

    @Test fun `the other side can answer after the app has said everything`() {
        val port = server { val all = it.inputStream.readBytes(); Thread.sleep(300); it.outputStream.write(all.reversedArray()) }
        val app = phone.app(port)
        assertTrue(app.connect())
        assertArrayEquals(bytes(70_000).reversedArray(), app.talk(bytes(70_000)))
    }

    @Test fun `a large download arrives whole, although packets get lost`() {
        val file = bytes(3_000_000)
        val port = server { it.outputStream.write(file) }
        phone.loss = 0.01
        val app = phone.app(port)
        assertTrue(app.connect())
        assertArrayEquals(file, app.talk(ByteArray(0)))
    }

    @Test fun `a large upload arrives whole, although packets get lost`() {
        val file = bytes(3_000_000)
        val port = server { it.outputStream.write(MessageDigest.getInstance("SHA-256").digest(it.inputStream.readBytes())) }
        phone.loss = 0.01
        val app = phone.app(port)
        assertTrue(app.connect())
        assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(file), app.talk(file))
    }

    @Test fun `an upload waits for a slow server, without filling the memory`() {
        val file = bytes(1_500_000)
        val port = server {
            it.receiveBufferSize = 8192
            val got = java.io.ByteArrayOutputStream()
            val buffer = ByteArray(50_000)
            while (true) { val n = it.inputStream.read(buffer); if (n < 0) break; got.write(buffer, 0, n); Thread.sleep(3) }
            it.outputStream.write(MessageDigest.getInstance("SHA-256").digest(got.toByteArray()))
        }
        val app = phone.app(port)
        assertTrue(app.connect())
        assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(file), app.talk(file))
    }

    @Test fun `a download waits for an app that is busy`() {
        val file = bytes(400_000)
        val port = server { it.outputStream.write(file) }
        val app = phone.app(port)
        app.pause = { got -> if (got in 60_000..90_000) 1500L else 0L }     // says for a while that it has no room at all
        assertTrue(app.connect())
        assertArrayEquals(file, app.talk(ByteArray(0)))
    }

    @Test fun `a closed port is refused, and a server that hangs up is noticed`() {
        val free = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
        val refused = phone.app(free)
        assertEquals(false, refused.connect())
        val port = server { it.inputStream.read(); it.setSoLinger(true, 0) }
        val app = phone.app(port)
        assertTrue(app.connect())
        app.talk(bytes(10), finish = false)
        assertTrue(app.reset)
    }

    @Test fun `an app that hangs up frees the connection`() {
        val ended = LinkedBlockingQueue<String>()
        val port = server { ended.add(try { it.outputStream.write(1); it.inputStream.read().toString() } catch (_: Exception) { "reset" }) }
        val app = phone.app(port)
        assertTrue(app.connect())
        app.hangUp()
        assertEquals("reset", ended.poll(5, TimeUnit.SECONDS))
    }

    @Test fun `a silent connection stays as long as the app is there, and no longer`() {
        val ended = LinkedBlockingQueue<Int>()
        val port = server { val number = it.inputStream.read(); try { it.inputStream.read() } catch (_: Exception) { ended.add(number) } }
        val quick = FakePhone(rest = 50)        // three seconds instead of ten minutes
        try {
            val there = quick.app(port).also { assertTrue(it.connect()); it.say(byteArrayOf(1)) }
            quick.app(port).also { assertTrue(it.connect()); it.say(byteArrayOf(2)) }.gone = true
            val until = System.currentTimeMillis() + 5000
            while (System.currentTimeMillis() < until) there.next(50)?.let { if (it.size == 0) there.confirm() }
            assertEquals(listOf(2), ended.toList())
        } finally {
            quick.close()
        }
    }

    @Test fun `many connections at once stay apart`() {
        val port = server { it.inputStream.copyTo(it.outputStream) }
        phone.loss = 0.005
        val pool = Executors.newFixedThreadPool(40)
        val all = (1..120).map { n -> pool.submit<Boolean> { val app = phone.app(port); app.connect() && app.talk(bytes(20_000, n.toLong())).contentEquals(bytes(20_000, n.toLong())) } }
        assertTrue(all.all { it.get(60, TimeUnit.SECONDS) })
        pool.shutdown()
        val deadline = System.currentTimeMillis() + 5000
        while (phone.seen.values.any { it.open } && System.currentTimeMillis() < deadline) Thread.sleep(50)
        assertTrue("all of them are over", phone.seen.values.none { it.open })
        assertEquals(120, phone.seen.size)
    }

    @Test fun `what is seen is what was sent`() {
        val request = "POST /report?user=thandi HTTP/1.1\r\nHost: t.example\r\nContent-Length: 2000\r\n\r\n".toByteArray() + bytes(2000)
        val port = server { it.inputStream.readNBytes(request.size); it.outputStream.write(bytes(5000)) }
        val app = phone.app(port)
        assertTrue(app.connect())
        app.talk(request)
        val seen = phone.seen.values.single()
        assertEquals("http", seen.kind)
        assertEquals(10_123, seen.owner)
        assertEquals(request.size.toLong() to 5000L, seen.sent to seen.received)
        assertArrayEquals(request, phone.plain.reduce { a, b -> a + b })
    }

    @Test fun `packets without a connection and broken packets are survived`() {
        val app = phone.app(9)
        app.send(Packet.ACK, bytes(40))
        assertEquals(Packet.RST, app.next(3000)?.let { if (it.has(Packet.RST)) Packet.RST else 0 })
        val random = Random(11)
        repeat(20_000) {
            val noise = ByteArray(random.nextInt(120)).also(random::nextBytes)
            if (noise.isNotEmpty() && random.nextBoolean()) noise[0] = if (random.nextBoolean()) 0x45 else 0x60
            if (noise.size > 9 && random.nextBoolean()) noise[9] = 6
            if (noise.size > 16 && noise[0].toInt() == 0x45) noise[16] = 127      // nothing of this goes further than this computer
            if (noise.isEmpty() || noise[0].toInt() == 0x45) phone.toRelay(noise)
        }
        val port = server { it.inputStream.copyTo(it.outputStream) }
        val other = phone.app(port)
        assertTrue(other.connect())
        assertArrayEquals(bytes(100), other.talk(bytes(100)))
    }

    @Test fun `a lookup that can't be made is answered at once`() {
        val app = phone.app(53, address = "255.255.255.255")       // systems refuse to send there
        val question = byteArrayOf(0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 97, 7, 101, 120, 97, 109, 112, 108, 101, 0, 0, 1, 0, 1)
        app.sendUdp(question)
        val answer = app.nextUdp(3000)!!
        assertArrayEquals(question.also { it[2] = 0x81.toByte(); it[3] = 0x82.toByte() }, answer)
        app.sendUdp(byteArrayOf(1, 2, 3))
        assertEquals(null, app.nextUdp(300))
    }

    @Test fun `UDP goes there and back, and lookups are heard`() {
        for (six in listOf(false, true)) {
            val socket = DatagramSocket(InetSocketAddress(if (six) "::1" else "127.0.0.1", 0))
            servers.add(socket)
            thread(isDaemon = true) {
                try {
                    while (true) { val p = DatagramPacket(ByteArray(3000), 3000); socket.receive(p); socket.send(DatagramPacket(p.data, p.length, p.socketAddress)) }
                } catch (_: Exception) { /* the test is over */ }
            }
            val app = phone.app(socket.localPort, six)
            for (size in listOf(0, 1, 1200, 2500)) {
                app.sendUdp(bytes(size))
                assertArrayEquals(bytes(size), app.nextUdp(3000))
            }
        }
        assertEquals(2, phone.seen.size)
        assertTrue(phone.seen.values.all { it.sent == 3701L && it.received == 3701L })
    }
}

/** Hands packets to the relay and takes them back, like Android does. */
internal class FakePhone(rest: Long = 10_000, most: Int = 600, private val owners: (Flow) -> Int = { 10_123 }) : Outside, Watcher {
    @Volatile var loss = 0.0
    val seen = ConcurrentHashMap<Long, Seen>()
    val plain: MutableList<ByteArray> = Collections.synchronizedList(ArrayList())
    private val apps = ConcurrentHashMap<Int, FakeApp>()
    private val luck = Random(5)
    private var ports = 40_000
    private val relay = Relay(::fromRelay, this, this, 10_000, most, rest)
    private val running = thread { relay.run() }
    private val later = Executors.newSingleThreadExecutor()

    fun app(target: Int, six: Boolean = false, address: String = if (six) "::1" else "127.0.0.1") = synchronized(this) { FakeApp(this, ports++, target, six, address).also { apps[it.port] = it } }

    private fun lost() = loss > 0 && synchronized(luck) { luck.nextDouble() < loss }

    fun toRelay(bytes: ByteArray) {
        if (lost()) return
        val packet = relay.blank()
        bytes.copyInto(packet.bytes)
        packet.length = bytes.size
        relay.take(packet)
        relay.wake()
    }

    private fun fromRelay(bytes: ByteArray, length: Int) {
        val packet = Packet(length)
        bytes.copyInto(packet.bytes, 0, 0, length)
        packet.length = length
        check(packet.read()) { "the relay sent something that isn't a packet" }
        check(sumsAreRight(packet.bytes, length)) { "a checksum is wrong" }
        val app = apps[packet.flow.remote] ?: return
        if (app.gone || lost()) return
        // Systems go on confirming the end of a connection for a while, in case that got lost
        if (app.done) { if (packet.has(Packet.FIN)) later.execute { app.confirm() } } else app.arrived.add(packet)
    }

    /** Worked out in another way than the relay does. */
    private fun sumsAreRight(b: ByteArray, length: Int): Boolean {
        fun sum(list: List<Int>): Int = list.chunked(2).sumOf { (it[0] shl 8) + (it.getOrNull(1) ?: 0) }.let { var s = it; while (s > 0xFFFF) s = (s and 0xFFFF) + (s shr 16); s }
        val all = b.take(length).map { it.toInt() and 0xFF }
        if (all[0] shr 4 == 6) return sum(all.subList(8, 40) + listOf(0, 0, (length - 40) shr 8, (length - 40) and 0xFF, 0, 0, 0, all[6]) + all.subList(40, length)) == 0xFFFF
        return sum(all.subList(0, 20)) == 0xFFFF && sum(all.subList(12, 20) + listOf(0, all[9], (length - 20) shr 8, (length - 20) and 0xFF) + all.subList(20, length)) == 0xFFFF
    }

    override fun protect(socket: Socket) = true
    override fun protect(socket: DatagramSocket) = true
    override fun owner(protocol: Int, flow: Flow, own: ByteArray) = owners(flow)
    override fun changed(seen: Seen) { this.seen[seen.number] = seen }
    override fun plain(seen: Seen, bytes: ByteArray, cut: Boolean) { plain.add(bytes) }
    override fun lookedUp(owner: Int, name: String, addresses: List<InetAddress>) = Unit

    fun close() {
        later.shutdown()
        relay.stop()
        running.join(5000)
        check(!running.isAlive) { "the relay didn't stop" }
    }
}

/** The app's end of one connection: simple, but it notices everything that isn't right. */
internal class FakeApp(private val phone: FakePhone, val port: Int, target: Int, six: Boolean, address: String) {
    val arrived = LinkedBlockingQueue<Packet>()
    var reset = false
    @Volatile var done = false
    @Volatile var gone = false          // without a word
    var pause: (Int) -> Long = { 0L }
    private val maker = Answers()
    private val own = ByteArray(16).also { if (six) { it[0] = 0xfd.toByte(); it[15] = 7 } else byteArrayOf(10, 9, 8, 7).copyInto(it) }
    // The same as an answer, seen from the other end
    private val flow = Flow(local = target, remote = port).also { it.setAddress(own, 0, if (six) 16 else 4) }
    private val there = ByteArray(16).also { InetAddress.getByName(address).address.copyInto(it) }
    private val first = port * 77_777
    private var next = first
    private var confirmed = first
    private var expected = 0
    private var window = 60_000
    private var room = 0

    fun send(flags: Int, data: ByteArray = ByteArray(0), sequence: Int = next, offer: Int = 0) {
        data.copyInto(maker.bytes, maker.room(flow.six, TCP))
        phone.toRelay(maker.bytes.copyOf(maker.tcp(flow, there, sequence, expected, flags, window, data.size, offer)))
    }

    fun next(wait: Long): Packet? = arrived.poll(wait, TimeUnit.MILLISECONDS)

    fun connect(): Boolean {
        repeat(30) {
            send(Packet.SYN, sequence = first, offer = 1400)
            val packet = next(1000) ?: return@repeat
            if (packet.has(Packet.RST)) { check(packet.confirmed == first + 1); return false }
            check(packet.has(Packet.SYN) && packet.has(Packet.ACK) && packet.confirmed == first + 1)
            expected = packet.sequence + 1
            next = first + 1
            confirmed = next
            room = packet.window
            send(Packet.ACK)
            return true
        }
        error("no answer at all")
    }

    fun hangUp() = send(Packet.RST or Packet.ACK)
    fun confirm() = send(Packet.ACK)
    fun say(data: ByteArray) { send(Packet.ACK, data); next += data.size }

    /** Sends all of it, and then that this was all, and gives what came back until the other side has said everything, too. */
    fun talk(data: ByteArray, finish: Boolean = true): ByteArray {
        val got = java.io.ByteArrayOutputStream()
        val begin = next
        val end = begin + data.size
        val last = if (finish) end + 1 else end
        var over = false
        var progress = System.currentTimeMillis()
        val deadline = progress + 50_000
        while (!(over && confirmed == last) && !reset) {
            check(System.currentTimeMillis() < deadline) { "stuck: sent ${confirmed - begin} of ${data.size}, ${next - confirmed} on the way, room for $room, got ${got.size()}" }
            while (next - end < 0 && next - confirmed < room) {
                val size = minOf(1400, end - next, room - (next - confirmed))
                send(Packet.ACK, data.copyOfRange(next - begin, next - begin + size))
                next += size
            }
            if (finish && next == end) { send(Packet.FIN or Packet.ACK); next++ }
            val packet = next(40)
            if (packet == null) {
                if (System.currentTimeMillis() - progress > 250) {
                    if (next != confirmed) next = confirmed
                    else if (confirmed != last) send(Packet.ACK, sequence = next - 1)       // no room: is that still so? Systems ask exactly like this
                    progress = System.currentTimeMillis()
                }
                continue
            }
            if (packet.has(Packet.RST)) { reset = true; break }
            if (packet.has(Packet.SYN)) { send(Packet.ACK); continue }          // the answer to it got lost
            if (packet.confirmed - confirmed > 0) {
                check(packet.confirmed - last <= 0) { "confirmed more than was sent" }
                confirmed = packet.confirmed
                if (next - confirmed < 0) next = confirmed
                progress = System.currentTimeMillis()
            }
            room = packet.window
            if (packet.size > 0 || packet.has(Packet.FIN)) {
                if (packet.sequence == expected && packet.size <= window) {
                    got.write(packet.bytes, packet.start, packet.size)
                    expected += packet.size
                    if (packet.has(Packet.FIN)) { over = true; expected++ }
                    val busy = pause(got.size())
                    if (busy > 0) {
                        pause = { 0L }
                        window = 0
                        send(Packet.ACK)
                        val until = System.currentTimeMillis() + busy
                        while (System.currentTimeMillis() < until) next(100)?.let { send(Packet.ACK) }        // asked again and again, it still has no room
                        window = 60_000
                    }
                }
                send(Packet.ACK)
            }
        }
        done = over
        return got.toByteArray()
    }

    fun sendUdp(data: ByteArray) {
        data.copyInto(maker.bytes, maker.room(flow.six, UDP))
        phone.toRelay(maker.bytes.copyOf(maker.udp(flow, there, data.size)))
    }

    fun nextUdp(wait: Long): ByteArray? = next(wait)?.let { it.bytes.copyOfRange(it.start, it.start + it.size) }
}
