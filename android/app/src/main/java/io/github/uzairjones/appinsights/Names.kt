package io.github.uzairjones.appinsights

import android.annotation.SuppressLint
import java.net.InetAddress
import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Apps say which website or service they want before the encryption starts: in the first message of TLS, and when they look up its
 * address. That is all that is read here.
 */
object Names {
    private val NAME = Regex("[A-Za-z0-9_]([A-Za-z0-9_.-]{0,251}[A-Za-z0-9])?")

    fun clean(name: String) = if (NAME.matches(name)) name.lowercase() else ""

    /** What is known from the first message of TLS. Null while there is less than the whole message. */
    fun ofHello(message: ByteArray, size: Int): String? {
        val read = Reader(message, 0, size)
        if (read.byte() != 1) return ""
        val length = (read.byte() shl 16) or read.short()
        if (read.left < length) return null
        val hello = read.part(length)
        hello.skip(34)                          // version and random number
        hello.skip(hello.byte())                // number of the session
        hello.skip(hello.short())               // ways to encrypt
        hello.skip(hello.byte())                // ways to compress
        val extras = hello.part(hello.short())
        while (extras.left >= 4) {
            val kind = extras.short()
            val extra = extras.part(extras.short())
            if (kind != 0) continue
            val list = extra.part(extra.short())
            while (list.left >= 3) {
                val type = list.byte()
                val name = list.part(list.short())
                if (type == 0) return clean(String(name.bytes, name.at, name.left, Charsets.ISO_8859_1))
            }
        }
        return ""
    }

    /** The name that was looked up, and the addresses in the answer. Null for anything but an answer with addresses. */
    fun ofLookup(message: ByteArray, from: Int, size: Int): Pair<String, List<InetAddress>>? {
        val read = Reader(message, from, from + size)
        read.skip(2)
        val flags = read.short()
        if (flags and 0x8000 == 0 || flags and 0xF != 0 || read.short() != 1) return null
        val answers = read.short()
        read.skip(4)
        val name = StringBuilder()
        while (true) {
            val length = read.byte()
            if (length == 0) break
            if (length > 63 || read.left < length) return null
            if (name.isNotEmpty()) name.append('.')
            name.append(String(message, read.at, length, Charsets.ISO_8859_1))
            read.skip(length)
        }
        read.skip(4)
        val addresses = ArrayList<InetAddress>()
        repeat(minOf(answers, 64)) {
            while (read.left > 0) {             // the name again, usually only a reference to the one above
                val length = read.byte()
                if (length == 0) break
                if (length >= 0xC0) { read.skip(1); break }
                read.skip(length)
            }
            val type = read.short()
            read.skip(6)
            val data = read.part(read.short())
            if (type == 1 && data.left == 4 || type == 28 && data.left == 16) {
                addresses.add(InetAddress.getByAddress(data.bytes.copyOfRange(data.at, data.at + data.left)))
            }
        }
        val clean = clean(name.toString())
        return if (clean.isEmpty() || addresses.isEmpty() || read.short) null else clean to addresses
    }

    /** Reads a message from front to back. Reading past the end gives zeros and sets [short], so broken messages do no harm. */
    private class Reader(val bytes: ByteArray, var at: Int, private val end: Int) {
        var short = false
            private set
        val left get() = end - at

        fun byte(): Int {
            if (at < end) return bytes[at++].toInt() and 0xFF
            short = true
            return 0
        }

        fun short(): Int = (byte() shl 8) or byte()

        fun skip(count: Int) {
            if (count > left) short = true
            at = minOf(at + count, end)
        }

        fun part(count: Int): Reader {
            val from = at
            skip(count)
            return Reader(bytes, from, at)
        }
    }
}

/** The start of what an app sends over one TCP connection, until it's clear what it is. */
class Opening {
    enum class Kind { TLS, HTTP, OTHER }

    private var bytes = ByteArray(2048)
    private var size = 0
    var name = ""
        private set

    /** Null as long as more is needed. */
    fun add(from: ByteArray, at: Int, count: Int): Kind? {
        val taken = minOf(count, MOST - size)
        if (size + taken > bytes.size) bytes = bytes.copyOf(maxOf(bytes.size * 2, size + taken))
        from.copyInto(bytes, size, at, at + taken)
        size += taken
        if (bytes[0].toInt() == 22) return if (size < 3) null else if (bytes[1].toInt() == 3) tls() else Kind.OTHER
        val said = String(bytes, 0, minOf(size, 8), Charsets.ISO_8859_1)
        return when {
            METHODS.any { said.startsWith(it) } -> Kind.HTTP
            size < 8 && METHODS.any { it.startsWith(said) } -> null
            else -> Kind.OTHER
        }
    }

    /** Everything so far, for an unencrypted request. */
    fun taken(): ByteArray = bytes.copyOf(size)

    private fun tls(): Kind? {
        val message = ByteArray(size)           // without the headers of the records it came in
        var length = 0
        var at = 0
        while (at + 5 <= size && bytes[at].toInt() == 22) {
            val record = ((bytes[at + 3].toInt() and 0xFF) shl 8) or (bytes[at + 4].toInt() and 0xFF)
            val here = minOf(record, size - at - 5)
            bytes.copyInto(message, length, at + 5, at + 5 + here)
            length += here
            at += 5 + record
        }
        val found = if (length < 4) null else Names.ofHello(message, length)
        if (found == null && size < MOST) return null
        name = found.orEmpty()
        return Kind.TLS
    }

    private companion object {
        const val MOST = 32 * 1024
        val METHODS = listOf("GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "PATCH ", "OPTIONS ")
    }
}

/**
 * The first packets of QUIC, the newer way of fetching web pages. They are encrypted too, but with a key that everyone can work out from
 * the packet itself (RFC 9001, section 5), because nothing secret is in them yet.
 */
class QuicOpening {
    private var key: ByteArray? = null
    private var start = ByteArray(0)
    private var mask = ByteArray(0)
    private val message = ByteArray(16 * 1024)
    private val have = java.util.BitSet()
    private var packets = 0

    /** The name once it is known, "" when it won't be, and null as long as more is needed. */
    fun add(bytes: ByteArray, from: Int, size: Int): String? {
        if (++packets > 12) return ""
        return try {
            read(bytes.copyOfRange(from, from + size))
            val whole = have.nextClearBit(0)
            if (whole < 4) null else Names.ofHello(message, whole)
        } catch (_: GeneralSecurityException) {
            if (packets == 1) "" else null      // not QUIC after all, or a packet that was damaged
        } catch (_: RuntimeException) {         // lengths in it that can't be right
            if (packets == 1) "" else null
        }
    }

    private var at = 0

    private fun read(all: ByteArray) {
        var from = 0
        while (from + 7 < all.size && all[from].toInt() and 0xC0 == 0xC0) {     // a datagram can hold several packets
            val version = int(all, from + 1)
            val second = version == VERSION_2
            if (version != 1 && !second) throw GeneralSecurityException("another version")
            at = from + 5
            val target = all.copyOfRange(at + 1, at + 1 + all[at])
            at += 1 + all[at]
            at += 1 + all[at]
            val initial = (all[from].toInt() and 0x30) == (if (second) 0x10 else 0)
            if (!initial) return
            val token = number(all).toInt()     // this moves on, too
            at += token
            val length = number(all).toInt()
            if (key == null) derive(target, second)
            open(all, from, at, length)
            from = at + length
        }
    }

    private fun derive(target: ByteArray, second: Boolean) {
        val secret = expand(hash(if (second) SALT_2 else SALT_1, target), "client in", 32)
        val name = if (second) "quicv2" else "quic"
        key = expand(secret, "$name key", 16)
        start = expand(secret, "$name iv", 12)
        mask = expand(secret, "$name hp", 16)
    }

    @SuppressLint("GetInstance")        // one block on its own, as the standard says. Nothing is kept secret with it
    private fun open(all: ByteArray, from: Int, numberAt: Int, length: Int) {
        val hide = Cipher.getInstance("AES/ECB/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(mask, "AES"))
            doFinal(all, numberAt + 4, 16)
        }
        all[from] = (all[from].toInt() xor (hide[0].toInt() and 15)).toByte()
        val digits = (all[from].toInt() and 3) + 1
        val nonce = start.copyOf()
        for (i in 0 until digits) {
            all[numberAt + i] = (all[numberAt + i].toInt() xor hide[1 + i].toInt()).toByte()
            val place = 12 - digits + i
            nonce[place] = (nonce[place].toInt() xor all[numberAt + i].toInt()).toByte()
        }
        val plain = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            updateAAD(all, from, numberAt + digits - from)
            doFinal(all, numberAt + digits, length - digits)
        }
        collect(plain)
    }

    /** The first message of TLS comes in pieces, sometimes in any order. */
    private fun collect(plain: ByteArray) {
        val before = at
        at = 0
        while (at < plain.size) {
            when (plain[at++].toInt()) {
                0, 1 -> {}                                                      // filling, or only a sign of life
                2 -> {                                                          // what arrived: two numbers, then how many pairs follow the next one
                    repeat(2) { number(plain) }
                    val pairs = number(plain).toInt()
                    repeat(1 + pairs * 2) { number(plain) }
                }
                6 -> {
                    val offset = number(plain)
                    val size = number(plain).toInt()
                    if (offset + size > message.size) break
                    plain.copyInto(message, offset.toInt(), at, at + size)
                    have.set(offset.toInt(), offset.toInt() + size)
                    at += size
                }
                else -> break
            }
        }
        at = before
    }

    /** A number that says itself how long it is. */
    private fun number(from: ByteArray): Long {
        val first = from[at].toInt() and 0xFF
        var value = (first and 0x3F).toLong()
        val more = (1 shl (first ushr 6)) - 1
        for (i in 1..more) value = (value shl 8) or (from[at + i].toLong() and 0xFF)
        at += more + 1
        if (value > 1 shl 20) throw IndexOutOfBoundsException()
        return value
    }

    companion object {
        private const val VERSION_2 = 0x6b3343cf
        private val SALT_1 = bytes("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
        private val SALT_2 = bytes("0dede3def700a6db819381be6e269dcbf9bd2ed9")

        /** Whether this could be the first packet of a conversation in QUIC. */
        fun fits(bytes: ByteArray, from: Int, size: Int) =
            size >= 1000 && bytes[from].toInt() and 0xC0 == 0xC0 && int(bytes, from + 1).let { it == 1 || it == VERSION_2 }

        private fun int(from: ByteArray, at: Int) = (0..3).fold(0) { all, i -> (all shl 8) or (from[at + i].toInt() and 0xFF) }

        private fun bytes(hex: String) = ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

        private fun hash(key: ByteArray, text: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            doFinal(text)
        }

        private fun expand(secret: ByteArray, label: String, size: Int): ByteArray {
            val name = "tls13 $label".toByteArray()
            return hash(secret, byteArrayOf(0, size.toByte(), name.size.toByte()) + name + byteArrayOf(0, 1)).copyOf(size)
        }
    }
}
