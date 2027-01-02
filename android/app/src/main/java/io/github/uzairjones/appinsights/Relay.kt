package io.github.uzairjones.appinsights

import java.io.IOException
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.nio.channels.Selector
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicLong

/** The way back to the apps. */
fun interface Tunnel {
    fun write(packet: ByteArray, length: Int)
}

/** What passing things on needs from Android. */
interface Outside {
    /** Keeps a connection out of the tunnel, where it would come straight back. */
    fun protect(socket: Socket): Boolean
    fun protect(socket: DatagramSocket): Boolean

    /** The number of the app at this end, or -1. */
    fun owner(protocol: Int, flow: Flow, own: ByteArray): Int
}

/** Hears what is seen. It may not keep the others waiting. */
interface Watcher {
    /** Something is new about it: it opened, closed, got a name, or more was sent or received. */
    fun changed(seen: Seen)

    /** What an app sent without encryption. [cut]: there was more than is kept. */
    fun plain(seen: Seen, bytes: ByteArray, cut: Boolean)

    fun lookedUp(owner: Int, name: String, addresses: List<InetAddress>)
}

/** One conversation of an app with something elsewhere. */
class Seen(val number: Long, val owner: Int, val protocol: Int, val address: InetAddress, val port: Int) {
    val since = System.currentTimeMillis()
    @Volatile var kind = ""         // tls, http or quic, as soon as that is clear
    @Volatile var name = ""         // the one the app asked for
    @Volatile var sent = 0L
    @Volatile var received = 0L
    @Volatile var open = true
    @Volatile var noted = false     // it is in the next report already
    var cut = false                 // the engine gets no more of what is said in it
}

/**
 * Passes on what apps send, and brings back the answers. Android hands over bare packets, and an ordinary app can't send those to the
 * internet. So this plays the other side for the app, and opens a connection of its own to where the app wanted to go.
 *
 * Everything happens in one thread, in [run]. Only [blank], [unused], [take], [wake] and [stop] may be called from others.
 *
 * @param most how many connections there can be at once, and half as many conversations over UDP
 * @param rest how often it looks for connections that are left over, in milliseconds
 */
class Relay(private val tunnel: Tunnel, val outside: Outside, val watcher: Watcher, val mtu: Int, private val most: Int = 600, private val rest: Long = 10_000L) {
    val selector: Selector = Selector.open()
    val answers = Answers()
    var now = clock()
        private set

    private val streams = HashMap<Flow, Stream>()
    private val talks = HashMap<Int, Talk>()
    private val unsure = LinkedHashSet<Stream>()        // wait for the app to confirm something
    private val owing = ArrayList<Stream>()             // have to confirm something to the app
    private val memory = ArrayDeque<ByteArray>()
    private var swept = now

    private val arrived = ConcurrentLinkedQueue<Packet>()
    private val spare = ConcurrentLinkedQueue<Packet>()
    private val room = Semaphore(WAITING)

    @Volatile private var stopped = false

    /** When this last went round, to notice if it ever gets stuck. */
    @Volatile var beat = clock()
        private set

    // ------------------------------------------------------------ for the thread that reads the tunnel

    /** An empty packet to fill. Waits while too many haven't been passed on yet. */
    fun blank(): Packet {
        if (!room.tryAcquire()) {
            wake()
            room.acquire()
        }
        return spare.poll() ?: Packet(mtu)
    }

    fun unused(packet: Packet) {
        spare.add(packet)
        room.release()
    }

    fun take(packet: Packet) {
        arrived.add(packet)
    }

    fun wake() {
        selector.wakeup()
    }

    fun stop() {
        stopped = true
        selector.wakeup()
        room.release(WAITING)
    }

    // ------------------------------------------------------------ going round

    fun run() {
        try {
            while (!stopped) {
                val due = unsure.minOfOrNull { it.due } ?: Long.MAX_VALUE
                selector.select((due - clock()).coerceIn(10, rest))
                now = clock()
                beat = now
                for (i in 0 until WAITING) {
                    val packet = arrived.poll() ?: break
                    if (packet.read()) pass(packet)
                    unused(packet)
                }
                val keys = selector.selectedKeys().iterator()
                while (keys.hasNext()) {
                    val key = keys.next()
                    keys.remove()
                    when (val line = key.attachment()) {
                        is Stream -> line.safely { ready() }
                        is Talk -> try { line.ready() } catch (_: RuntimeException) { line.close() }
                    }
                }
                for (i in owing.indices) owing[i].safely { settle() }
                owing.clear()
                if (now >= due) for (stream in unsure.toList()) stream.safely { if (now >= this.due && !check()) unsure.remove(this) }
                if (now - swept > rest) sweep()
                if (arrived.isNotEmpty()) selector.wakeup()
            }
        } finally {
            streams.values.toList().forEach { it.close() }
            talks.values.toList().forEach { it.close() }
            selector.close()
        }
    }

    private fun pass(packet: Packet) {
        if (packet.protocol == UDP) {
            val port = packet.flow.local * 2 + if (packet.flow.six) 1 else 0
            try {
                val talk = talks[port] ?: run {
                    if (talks.size >= most / 2) leave(talks.values, Talk::owner, Talk::last).close()
                    Talk(this, packet.flow, packet.own).also { talks[port] = it }
                }
                talk.send(packet)
            } catch (_: IOException) {
                // As on any network: the packet is lost, and the app notices
            }
            return
        }
        val known = streams[packet.flow]
        if (known != null && !known.isOver(packet)) return known.safely { take(packet) }
        known?.close()
        if (packet.has(Packet.RST)) return
        if (!packet.has(Packet.SYN) || packet.has(Packet.ACK)) return refuse(packet)
        if (streams.size >= most) leave(streams.values, Stream::owner, Stream::last).fail()
        val stream = try {
            Stream(this, packet)
        } catch (_: IOException) {
            return refuse(packet)
        }
        streams[stream.flow] = stream
        stream.safely { connect() }
    }

    /** When there are too many, one has to go: from the app with the most, the one that was silent the longest. So no app can push out the others. */
    private fun <T> leave(all: Collection<T>, owner: (T) -> Int, last: (T) -> Long): T {
        val greedy = all.groupingBy(owner).eachCount().maxByOrNull { it.value }!!.key
        return all.filter { owner(it) == greedy }.minByOrNull(last)!!
    }

    /** An answer for a connection that isn't there, as a computer gives it. */
    private fun refuse(packet: Packet) {
        val (sequence, confirmed, flags) =
            if (packet.has(Packet.ACK)) Triple(packet.confirmed, 0, Packet.RST)
            else Triple(0, packet.sequence + packet.size + 1, Packet.RST or Packet.ACK)
        tunnel.write(answers.bytes, answers.tcp(packet.flow, packet.own, sequence, confirmed, flags, 0, 0))
    }

    /** One connection that goes wrong doesn't touch the others. */
    private inline fun Stream.safely(what: Stream.() -> Unit) {
        try {
            what()
        } catch (_: IOException) {
            fail()
        } catch (_: RuntimeException) {         // such as a channel that was closed meanwhile
            fail()
        }
    }

    private fun sweep() {
        swept = now
        for (stream in streams.values.toList()) {
            val silent = now - stream.last
            stream.safely { if (silent > rest * 66 || silent > rest * 30 && isHalf()) fail() else if (silent > rest * 60) ask() }
        }
        for (talk in talks.values.toList()) talk.age()
    }

    // ------------------------------------------------------------ for the connections

    fun send(length: Int) = tunnel.write(answers.bytes, length)

    fun isUnsure(stream: Stream) {
        unsure.add(stream)
    }

    fun owes(stream: Stream) {
        owing.add(stream)
    }

    fun remove(stream: Stream) {
        if (streams[stream.flow] === stream) streams.remove(stream.flow)
        unsure.remove(stream)
    }

    fun remove(talk: Talk) {
        talks.values.remove(talk)
    }

    fun ring() = Ring(memory.removeLastOrNull() ?: ByteArray(RING))

    fun free(ring: Ring) {
        if (memory.size < 32) memory.addLast(ring.bytes)
    }

    companion object {
        const val RING = 65_536
        private const val WAITING = 256         // packets
        private val numbers = AtomicLong()

        fun clock() = System.nanoTime() / 1_000_000
        fun number() = numbers.incrementAndGet()
    }
}
