package io.github.uzairjones.appinsights

import java.nio.Buffer
import java.nio.ByteBuffer
import java.nio.channels.ReadableByteChannel
import java.nio.channels.WritableByteChannel

/** Bytes that wait their turn. Goes round and round in the same piece of memory. */
class Ring(val bytes: ByteArray) {
    private val buffer = ByteBuffer.wrap(bytes)
    private val marks: Buffer = buffer      // older Android versions only know its methods under this name
    private var start = 0
    var size = 0
        private set
    val room get() = bytes.size - size

    fun put(from: ByteArray, at: Int, count: Int) {
        val end = (start + size) % bytes.size
        val first = minOf(count, bytes.size - end)
        from.copyInto(bytes, end, at, at + first)
        from.copyInto(bytes, 0, at + first, at + count)
        size += count
    }

    /** Copies without taking out, from so many bytes after the first. */
    fun copy(skip: Int, to: ByteArray, at: Int, count: Int) {
        val from = (start + skip) % bytes.size
        val first = minOf(count, bytes.size - from)
        bytes.copyInto(to, at, from, from + first)
        bytes.copyInto(to, at + first, 0, count - first)
    }

    fun drop(count: Int) {
        size -= count
        start = if (size == 0) 0 else (start + count) % bytes.size
    }

    /** Takes in what the channel has, as long as it fits. -1 at the end of the channel. */
    fun fill(from: ReadableByteChannel): Int {
        var total = 0
        while (room > 0) {
            val end = (start + size) % bytes.size
            marks.limit(if (end >= start) bytes.size else start)
            marks.position(end)
            val asked = buffer.remaining()
            val count = from.read(buffer)
            if (count < 0) return if (total > 0) total else -1
            size += count
            total += count
            if (count < asked) break
        }
        return total
    }

    /** Hands out as much as the channel takes. */
    fun pour(to: WritableByteChannel): Int {
        var total = 0
        while (size > 0) {
            marks.limit(minOf(start + size, bytes.size))
            marks.position(start)
            val count = to.write(buffer)
            if (count <= 0) break
            drop(count)
            total += count
        }
        return total
    }
}
