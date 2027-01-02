package io.github.uzairjones.appinsights

import java.io.IOException
import java.net.Inet6Address
import java.net.InetSocketAddress
import java.net.StandardProtocolFamily
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey

/** Everything an app sends with UDP from one of its ports, to wherever it wants. Calls and games need that to be one port outside, too. */
class Talk(private val relay: Relay, start: Flow, from: ByteArray) {
    private class Place(val target: InetSocketAddress, val seen: Seen?) {
        var last = 0L
        var opening: QuicOpening? = null
        var looked = false
    }

    private val six = start.six
    private val local = start.local
    private val own = from.copyOf()
    private val places = HashMap<Flow, Place>()
    private val channel = DatagramChannel.open(if (six) StandardProtocolFamily.INET6 else StandardProtocolFamily.INET)
    private val sender = Flow()
    var owner = UNKNOWN
        private set
    var last = relay.now
        private set

    init {
        try {
            channel.configureBlocking(false)
            if (!relay.outside.protect(channel.socket())) throw IOException("not allowed past the tunnel")
            channel.register(relay.selector, SelectionKey.OP_READ, this)
        } catch (e: IOException) {
            channel.close()
            throw e
        }
    }

    fun send(packet: Packet) {
        last = relay.now
        val place = places[packet.flow] ?: meet(packet.flow)
        place.last = last
        place.seen?.let {
            if (!place.looked) look(packet, place, it)
            it.sent += packet.size
            it.open = true
            relay.watcher.changed(it)
        }
        try {
            channel.send(ByteBuffer.wrap(packet.bytes, packet.start, packet.size), place.target)
        } catch (e: IOException) {
            if (packet.flow.remote == LOOKUPS && packet.size >= 12) sorry(packet) else throw e
        }
    }

    /** Without a network, no name can be looked up. Hearing that at once is better for the app than waiting for an answer. */
    private fun sorry(packet: Packet) {
        val answer = relay.answers.bytes
        val at = relay.answers.room(six, UDP)
        packet.bytes.copyInto(answer, at, packet.start, packet.start + packet.size)
        answer[at + 2] = (answer[at + 2].toInt() or 0x80).toByte()          // this is an answer,
        answer[at + 3] = 0x82.toByte()                                      // and it says: not possible right now
        relay.send(relay.answers.udp(packet.flow, own, packet.size))
    }

    private fun meet(flow: Flow): Place {
        val to = flow.copy()
        if (places.isEmpty() || owner < 0) owner = relay.outside.owner(UDP, to, own)
        if (places.size >= 200) places.entries.remove(places.entries.minByOrNull { it.value.last }!!.also { it.value.seen?.let(::end) })
        val address = to.address()
        val seen = if (to.remote == LOOKUPS) null else Seen(Relay.number(), owner, UDP, address, to.remote)
        return Place(InetSocketAddress(address, to.remote), seen).also { places[to] = it }
    }

    private fun look(packet: Packet, place: Place, seen: Seen) {
        val opening = place.opening ?: if (QuicOpening.fits(packet.bytes, packet.start, packet.size)) QuicOpening().also { place.opening = it } else null
        if (opening == null) {
            place.looked = true
            return
        }
        val name = opening.add(packet.bytes, packet.start, packet.size)
        seen.kind = "quic"
        if (name != null) {
            seen.name = name
            place.looked = true
            place.opening = null
        }
    }

    fun ready() {
        val answers = relay.answers
        val at = answers.room(six, UDP)
        for (i in 0 until 64) {
            val buffer = ByteBuffer.wrap(answers.bytes, at, answers.bytes.size - at)
            val from = try {
                channel.receive(buffer) as InetSocketAddress? ?: break
            } catch (_: IOException) {
                break
            }
            val size = buffer.position() - at
            val address = from.address.address
            if ((from.address is Inet6Address) != six) continue
            last = relay.now
            sender.setAddress(address, 0, address.size)
            sender.remote = from.port
            sender.local = local
            if (from.port == LOOKUPS) Names.ofLookup(answers.bytes, at, size)?.let { (name, found) -> relay.watcher.lookedUp(owner, name, found) }
            places[sender]?.let { place ->
                place.last = last
                place.seen?.let {
                    it.received += size
                    relay.watcher.changed(it)
                }
            }
            relay.send(answers.udp(sender, own, size))
        }
    }

    /** UDP has no end, so silence has to do. */
    fun age() {
        for (place in places.values) place.seen?.let { if (it.open && relay.now - place.last > 60_000) end(it) }
        if (relay.now - last > if (places.keys.all { it.remote == LOOKUPS }) 15_000 else 180_000) close()
    }

    private fun end(seen: Seen) {
        seen.open = false
        relay.watcher.changed(seen)
    }

    fun close() {
        try {
            channel.close()
        } catch (_: IOException) {
            // It was closed already
        }
        places.values.forEach { place -> place.seen?.let { if (it.open) end(it) } }
        relay.remove(this)
    }

    private companion object {
        const val LOOKUPS = 53
        const val UNKNOWN = -1
    }
}
