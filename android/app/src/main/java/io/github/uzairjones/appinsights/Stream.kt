package io.github.uzairjones.appinsights

import java.io.IOException
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.SelectionKey
import java.nio.channels.SocketChannel
import java.util.concurrent.ThreadLocalRandom

/** One TCP connection. To the app this is the other side; to the other side it is the app. */
class Stream(private val relay: Relay, start: Packet) {
    val flow = start.flow.copy()
    var last = relay.now
        private set
    private val own = start.own.copyOf()
    private val begin = start.sequence
    val owner get() = seen.owner
    private val seen = Seen(Relay.number(), relay.outside.owner(TCP, flow, own), TCP, flow.address(), flow.remote)
    private val channel = SocketChannel.open()
    private var key: SelectionKey? = null
    private var opening: Opening? = Opening()
    private var copied = 0
    private var closed = false

    // What goes to the app. Numbers count bytes, and start over after the largest one
    private val first = ThreadLocalRandom.current().nextInt()
    private val segment = minOf(start.segment, relay.mtu - if (flow.six) 60 else 40)
    private var out: Ring? = null           // not confirmed by the app yet, and after that, not sent yet
    private var confirmed = first
    private var next = first
    private var furthest = first
    private var window = start.window       // what the app has room for
    private var greeted = false             // the app knows that the connection is there
    private var ended = false               // the other side has said everything
    private var endArrived = false

    // What comes from the app
    private var waiting: Ring? = null       // for the other side to take it
    private var expected = begin + 1
    private var appEnded = false
    private var shown = 0                   // the room we said there is
    private var owes = false

    // When something has to be sent again
    private var since = relay.now
    private var tries = 0
    private var silent = 0
    private var repeats = 0

    private val held get() = out?.size ?: 0

    /** When to look whether the app got everything. */
    val due get() = since + minOf(600L shl minOf(tries, 6), 30_000L)

    fun connect() {
        channel.configureBlocking(false)
        if (!relay.outside.protect(channel.socket())) throw IOException("not allowed past the tunnel")
        channel.socket().tcpNoDelay = true
        val there = channel.connect(InetSocketAddress(seen.address, seen.port))
        key = channel.register(relay.selector, if (there) 0 else SelectionKey.OP_CONNECT, this)
        relay.watcher.changed(seen)
        if (there) greet()
    }

    /** Another connection that the app opens from the same port, after this one. */
    fun isOver(packet: Packet) = packet.has(Packet.SYN) && !packet.has(Packet.ACK) && packet.sequence != begin

    /** The app has said everything, and the other side hasn't. */
    fun isHalf() = appEnded

    /** Makes the app's system confirm that the connection still exists there. Its end can get lost when networks change. */
    fun ask() {
        if (greeted && !closed) relay.send(relay.answers.tcp(flow, own, next - 1, expected, Packet.ACK, shown, 0))
    }

    // ------------------------------------------------------------ from the other side

    fun ready() {
        val key = key ?: return
        if (key.isConnectable) {
            channel.finishConnect()
            greet()
        } else {
            if (key.isWritable) flush()
            if (!closed && key.isReadable) {
                val ring = out ?: relay.ring().also { out = it }
                val count = ring.fill(channel)
                if (count < 0) ended = true
                if (count > 0) count(0, count)
                push()
                listen()
            }
        }
    }

    private fun greet() {
        key?.interestOps(0)
        next = first + 1
        furthest = next
        since = relay.now
        shown = Relay.RING - 1
        relay.send(relay.answers.tcp(flow, own, first, expected, Packet.SYN or Packet.ACK, shown, 0, relay.mtu - if (flow.six) 60 else 40))
        relay.isUnsure(this)
    }

    /** What to wait for. */
    private fun listen() {
        if (closed) return
        val read = greeted && !ended && (out?.room ?: 1) > 0
        val write = (waiting?.size ?: 0) > 0
        val ops = (if (read) SelectionKey.OP_READ else 0) or if (write) SelectionKey.OP_WRITE else 0
        key?.let { if (it.interestOps() != ops) it.interestOps(ops) }
    }

    /** Sends the app what it has room for. [atLeast]: also when it said it has none, to hear whether that is still so. */
    private fun push(atLeast: Int = 0) {
        var least = atLeast
        while (true) {
            val flying = next - confirmed
            val unsent = held - flying
            if (unsent <= 0) break
            val now = minOf(unsent, maxOf(window - flying, least), segment)
            if (now <= 0 || now < segment && now < unsent && flying > 0) break
            val at = relay.answers.room(flow.six, TCP)
            out!!.copy(flying, relay.answers.bytes, at, now)
            say(next, if (now == unsent) Packet.PSH else 0, now)
            least = 0
        }
        if (ended && next - confirmed == held) say(next, Packet.FIN, 0)
        if (next != confirmed || held > 0) relay.isUnsure(this)
    }

    private fun say(sequence: Int, flags: Int, size: Int) {
        if (next == confirmed) since = relay.now
        shown = room()
        owes = false
        relay.send(relay.answers.tcp(flow, own, sequence, expected, flags or Packet.ACK, shown, size))
        next = sequence + size + if (flags and Packet.FIN != 0) 1 else 0
        if (next - furthest > 0) furthest = next
    }

    private fun room() = minOf(waiting?.room ?: Relay.RING, 65_535)

    // ------------------------------------------------------------ from the app

    fun take(packet: Packet) {
        last = relay.now
        silent = 0
        if (packet.has(Packet.RST)) return close()
        if (packet.has(Packet.SYN)) {
            if (next != first && !greeted) greet()          // it didn't hear that the connection is there
            return
        }
        if (next == first) return               // still connecting
        if (packet.has(Packet.ACK)) hear(packet)
        if (!closed && greeted) receive(packet)
        if (!closed) isDone()
    }

    private fun hear(packet: Packet) {
        val gained = packet.confirmed - confirmed
        if (gained in 1..furthest - confirmed) {
            if (greeted) {
                val bytes = minOf(gained, held)
                if (bytes > 0) out!!.drop(bytes)
                if (gained > bytes) endArrived = true
                if (held == 0) out?.let { relay.free(it); out = null }
            }
            greeted = true
            confirmed = packet.confirmed
            if (next - confirmed < 0) next = confirmed
            since = relay.now
            tries = 0
            repeats = 0
        } else if (gained == 0 && next != confirmed && packet.size == 0 && packet.window == window && !packet.has(Packet.FIN)) {
            if (++repeats == 3) next = confirmed        // something got lost on the way: from there again
        }
        if (window == 0 && packet.window > 0) next = confirmed      // at most one byte was on its way, to ask about this
        window = packet.window
        if (greeted) {
            push()
            listen()
        }
    }

    private fun receive(packet: Packet) {
        val old = expected - packet.sequence            // this much of it was here before
        if (packet.size == 0 && !packet.has(Packet.FIN)) {
            if (old != 0) owe()                         // it asks whether anyone is still here
            return
        }
        owe()
        if (old < 0 || old > packet.size || appEnded) return
        val at = packet.start + old
        val fresh = packet.size - old
        var taken = 0
        if (fresh > 0) {
            if ((waiting?.size ?: 0) == 0) taken = channel.write(ByteBuffer.wrap(packet.bytes, at, fresh))
            if (taken < fresh) {
                val ring = waiting ?: relay.ring().also { waiting = it }
                val more = minOf(fresh - taken, ring.room)
                ring.put(packet.bytes, at + taken, more)
                taken += more
                listen()
            }
            expected += taken
            count(taken, 0)
            look(packet.bytes, at, taken)
        }
        if (packet.has(Packet.FIN) && taken == fresh) {
            expected++
            appEnded = true
            flush()
        }
    }

    private fun flush() {
        waiting?.let {
            it.pour(channel)
            if (it.size == 0) {
                relay.free(it)
                waiting = null
            }
        }
        if (waiting == null && appEnded && !channel.socket().isOutputShutdown) channel.socket().shutdownOutput()
        if (shown < segment * 2 && room() > shown) owe()        // there is room again
        listen()
        isDone()
    }

    private fun owe() {
        if (!owes) relay.owes(this)
        owes = true
    }

    /** Confirms what came in, unless that already went along with something else. */
    fun settle() {
        if (owes && !closed) say(next, 0, 0)
    }

    private fun isDone() {
        if (!(ended && endArrived && appEnded && waiting == null)) return
        settle()
        close()
    }

    // ------------------------------------------------------------ what gets lost

    /** Sends again what the app didn't confirm in time. False when there is nothing to wait for. */
    fun check(): Boolean {
        if (closed || next == confirmed && held == 0) return false
        tries++
        if (++silent > 8) {
            fail()
            return false
        }
        since = relay.now
        if (!greeted) {
            greet()
        } else {
            next = confirmed
            push(1)
        }
        return true
    }

    // ------------------------------------------------------------ what it is

    private fun count(sent: Int, received: Int) {
        last = relay.now
        seen.sent += sent
        seen.received += received
        relay.watcher.changed(seen)
    }

    private fun look(bytes: ByteArray, at: Int, count: Int) {
        if (seen.kind == "http") return copy(bytes.copyOfRange(at, at + count))
        val opening = opening ?: return
        when (opening.add(bytes, at, count)) {
            null -> return
            Opening.Kind.TLS -> {
                seen.name = opening.name
                seen.kind = "tls"
            }
            Opening.Kind.HTTP -> {
                seen.kind = "http"
                copy(opening.taken())
            }
            Opening.Kind.OTHER -> {}
        }
        this.opening = null
        relay.watcher.changed(seen)
    }

    private fun copy(bytes: ByteArray) {
        if (copied > COPIED) return
        copied += bytes.size
        relay.watcher.plain(seen, bytes, copied > COPIED)
    }

    // ------------------------------------------------------------ the end

    /** Ends it for both sides, because something went wrong. */
    fun fail() {
        if (closed) return
        relay.send(relay.answers.tcp(flow, own, next, expected, Packet.RST or Packet.ACK, 0, 0))
        close()
    }

    fun close() {
        if (closed) return
        closed = true
        try {
            if (!(ended && appEnded)) channel.socket().setSoLinger(true, 0)     // the other side should hear at once, too
        } catch (_: IOException) {
            // It was closed already
        }
        try {
            channel.close()
        } catch (_: IOException) {
            // The same
        }
        out?.let(relay::free)
        waiting?.let(relay::free)
        out = null
        waiting = null
        relay.remove(this)
        seen.open = false
        relay.watcher.changed(seen)
    }

    private companion object {
        const val COPIED = 2 * 1024 * 1024      // of what an app sends unencrypted in one connection
    }
}
