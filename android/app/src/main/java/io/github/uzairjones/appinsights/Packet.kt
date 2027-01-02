package io.github.uzairjones.appinsights

import java.net.InetAddress

const val TCP = 6
const val UDP = 17

/** The two ends of a conversation, seen from the phone: the port of the app, and the address and port of the other side. */
class Flow(var six: Boolean = false, var high: Long = 0, var low: Long = 0, var remote: Int = 0, var local: Int = 0) {
    fun copy() = Flow(six, high, low, remote, local)

    fun address(): InetAddress = InetAddress.getByAddress(ByteArray(if (six) 16 else 4).also { putAddress(it, 0) })

    fun putAddress(to: ByteArray, at: Int) {
        if (six) {
            for (i in 0..7) to[at + i] = (high ushr (56 - 8 * i)).toByte()
            for (i in 0..7) to[at + 8 + i] = (low ushr (56 - 8 * i)).toByte()
        } else {
            for (i in 0..3) to[at + i] = (low ushr (24 - 8 * i)).toByte()
        }
    }

    fun setAddress(from: ByteArray, at: Int, size: Int) {
        six = size == 16
        high = 0
        low = 0
        if (six) for (i in 0..7) high = (high shl 8) or (from[at + i].toLong() and 0xFF)
        for (i in size - (if (six) 8 else 4) until size) low = (low shl 8) or (from[at + i].toLong() and 0xFF)
    }

    override fun equals(other: Any?) =
        other is Flow && low == other.low && local == other.local && remote == other.remote && high == other.high && six == other.six

    override fun hashCode(): Int {
        val mixed = (low * 31 + high) * 31 + (remote shl 16 xor local)
        return (mixed xor (mixed ushr 32)).toInt()
    }
}

/** A packet from an app. The same one is used again and again, so nothing of it may be kept. */
class Packet(size: Int) {
    val bytes = ByteArray(size)
    var length = 0

    val flow = Flow()
    val own = ByteArray(16)     // the address the app sends from
    var protocol = 0
        private set
    var start = 0               // of what the app itself sent
        private set
    var size = 0
        private set

    // Only for TCP
    var sequence = 0
        private set
    var confirmed = 0
        private set
    var window = 0
        private set
    var segment = 0             // the most the app wants in one packet, from its first packet
        private set
    private var flags = 0

    fun has(flag: Int) = flags and flag != 0

    /** Takes the packet apart. False for what isn't passed on: parts of packets, and anything but TCP and UDP. */
    fun read(): Boolean {
        if (length < 20) return false
        var at: Int
        val end: Int
        when (byte(0) ushr 4) {
            4 -> {
                at = (byte(0) and 15) * 4
                end = short(2)
                if (at < 20 || short(6) and 0x3FFF != 0) return false       // a part of a larger packet
                protocol = byte(9)
                bytes.copyInto(own, 0, 12, 16)
                flow.setAddress(bytes, 16, 4)
            }
            6 -> {
                if (length < 40) return false
                at = 40
                end = 40 + short(4)
                protocol = byte(6)
                bytes.copyInto(own, 0, 8, 24)
                flow.setAddress(bytes, 24, 16)
                while (protocol == 0 || protocol == 43 || protocol == 60) {     // options before the real contents
                    if (at + 8 > length) return false
                    protocol = byte(at)
                    at += (byte(at + 1) + 1) * 8
                }
            }
            else -> return false
        }
        if (end > length) return false
        when (protocol) {
            TCP -> {
                if (at + 20 > end) return false
                sequence = int(at + 4)
                confirmed = int(at + 8)
                val header = (byte(at + 12) ushr 4) * 4
                flags = byte(at + 13)
                window = short(at + 14)
                start = at + header
                if (header < 20 || start > end) return false
                segment = if (has(SYN)) offered(at + 20) else 0
            }
            UDP -> {
                start = at + 8
                if (start > end) return false
            }
            else -> return false
        }
        flow.local = short(at)
        flow.remote = short(at + 2)
        size = end - start
        return true
    }

    private fun offered(from: Int): Int {
        var at = from
        while (at < start) {
            val kind = byte(at)
            if (kind == 0) break
            if (kind == 1) { at++; continue }
            if (at + 1 >= start) break
            val size = byte(at + 1)
            if (kind == 2 && size == 4 && at + 4 <= start) return short(at + 2)
            if (size < 2) break
            at += size
        }
        return if (flow.six) 1220 else 536      // what the rules say when it isn't mentioned
    }

    private fun byte(at: Int) = bytes[at].toInt() and 0xFF
    private fun short(at: Int) = (byte(at) shl 8) or byte(at + 1)
    private fun int(at: Int) = (short(at) shl 16) or short(at + 2)

    companion object {
        const val FIN = 1
        const val SYN = 2
        const val RST = 4
        const val PSH = 8
        const val ACK = 16
    }
}

/** Makes packets for the apps, as if they came from the other side. One at a time, always in the same place. */
class Answers {
    val bytes = ByteArray(65_535)
    private var number = 0

    /** Where the contents of the next packet go, so that they are copied only once. */
    fun room(six: Boolean, protocol: Int) = (if (six) 40 else 20) + if (protocol == TCP) 20 else 8

    /** The contents, of this size, are already at [room]. Returns the length of the packet. */
    fun tcp(flow: Flow, own: ByteArray, sequence: Int, confirmed: Int, flags: Int, window: Int, size: Int, segment: Int = 0): Int {
        val at = if (flow.six) 40 else 20
        val header = if (segment > 0) 24 else 20
        putPorts(at, flow)
        putInt(at + 4, sequence)
        putInt(at + 8, confirmed)
        bytes[at + 12] = (header / 4 shl 4).toByte()
        bytes[at + 13] = flags.toByte()
        putShort(at + 14, window)
        putShort(at + 16, 0)
        putShort(at + 18, 0)
        if (segment > 0) {
            putShort(at + 20, 0x0204)
            putShort(at + 22, segment)
        }
        val length = at + header + size
        addHeader(flow, own, TCP, length)
        putShort(at + 16, sum(flow.six, TCP, at, length))
        return length
    }

    fun udp(flow: Flow, own: ByteArray, size: Int): Int {
        val at = if (flow.six) 40 else 20
        val length = at + 8 + size
        putPorts(at, flow)
        putShort(at + 4, 8 + size)
        putShort(at + 6, 0)
        addHeader(flow, own, UDP, length)
        val sum = sum(flow.six, UDP, at, length)
        putShort(at + 6, if (sum == 0) 0xFFFF else sum)     // 0 would mean that there is none
        return length
    }

    private fun putPorts(at: Int, flow: Flow) {
        putShort(at, flow.remote)
        putShort(at + 2, flow.local)
    }

    private fun addHeader(flow: Flow, own: ByteArray, protocol: Int, length: Int) {
        if (flow.six) {
            putInt(0, 0x60000000)
            putShort(4, length - 40)
            bytes[6] = protocol.toByte()
            bytes[7] = 64
            flow.putAddress(bytes, 8)
            own.copyInto(bytes, 24, 0, 16)
        } else {
            putShort(0, 0x4500)
            putShort(2, length)
            putShort(4, number++)
            putShort(6, 0x4000)
            bytes[8] = 64
            bytes[9] = protocol.toByte()
            putShort(10, 0)
            flow.putAddress(bytes, 12)
            own.copyInto(bytes, 16, 0, 4)
            putShort(10, folded(add(0, 0, 20)))
        }
    }

    /** Over the contents, and over the addresses in front of them. */
    private fun sum(six: Boolean, protocol: Int, at: Int, length: Int): Int {
        val addresses = if (six) 8 else 12
        return folded(add(add((protocol + length - at).toLong(), addresses, at), at, length))
    }

    private fun add(before: Long, from: Int, to: Int): Long {
        var sum = before
        var at = from
        while (at + 1 < to) {
            sum += (bytes[at].toInt() and 0xFF shl 8) or (bytes[at + 1].toInt() and 0xFF)
            at += 2
        }
        return if (at < to) sum + (bytes[at].toInt() and 0xFF shl 8) else sum
    }

    private fun folded(all: Long): Int {
        var sum = all
        while (sum ushr 16 != 0L) sum = (sum and 0xFFFF) + (sum ushr 16)
        return sum.toInt().inv() and 0xFFFF
    }

    private fun putShort(at: Int, value: Int) {
        bytes[at] = (value ushr 8).toByte()
        bytes[at + 1] = value.toByte()
    }

    private fun putInt(at: Int, value: Int) {
        putShort(at, value ushr 16)
        putShort(at + 2, value)
    }
}
