package io.github.uzairjones.appinsights

import java.io.IOException
import java.util.BitSet
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/**
 * Looks inside app files for the parts that others made. An app contains the names of all its classes, and a part from a company such as
 * "Example Ads" keeps its own: com/example/ads/... Only names are read, and nothing of the app is run.
 */
class Inside(private val starts: List<String>) {
    private val wanted = starts.map { ("L$it").toByteArray() }
    val found = BitSet()            // places in the list of names
    var read = 0                    // files with code that could be read
        private set
    var bits = 0                    // 64 when it has parts for 64-bit processors, 32 when only older ones, 0 when neither
        private set

    private var bytes = ByteArray(0)
    private var size = 0

    fun look(path: String) {
        try {
            ZipFile(path).use { file ->
                for (entry in file.entries()) {
                    if (CODE.matches(entry.name)) look(file, entry)
                    else if (entry.name.startsWith("lib/")) bits = maxOf(bits, if ("64/" in entry.name) 64 else 32)
                }
            }
        } catch (_: IOException) {
            // Android hides some of its own files
        }
    }

    private fun look(file: ZipFile, entry: ZipEntry) {
        if (entry.size !in HEADER..MOST) return
        size = entry.size.toInt()
        if (bytes.size < size) bytes = ByteArray(size)
        file.getInputStream(entry).use { stream ->
            var at = 0
            while (at < size) {
                val count = stream.read(bytes, at, size - at)
                if (count < 0) return
                at += count
            }
        }
        try {
            if (String(bytes, 0, 4, Charsets.ISO_8859_1) != "dex\n") return
            search()
            read++
        } catch (_: IndexOutOfBoundsException) {
            // Damaged, perhaps on purpose
        }
    }

    /** The names of all types are in alphabetical order, so a few looks are enough for each name. */
    private fun search() {
        val types = int(64)
        val own = BitSet(types)         // those that are really in here, and not only mentioned
        val classes = int(96)
        for (i in 0 until minOf(classes, 65_536)) own.set(int(int(100) + i * 32))
        for ((number, name) in wanted.withIndex()) {
            if (found.get(number)) continue
            var low = 0
            var high = types
            while (low < high) {
                val middle = (low + high) ushr 1
                if (compare(middle, name) < 0) low = middle + 1 else high = middle
            }
            while (low < types && compare(low, name) == 0) {
                if (own.get(low)) {
                    found.set(number)
                    break
                }
                low++
            }
        }
    }

    /** 0 when the name of the type begins with this. */
    private fun compare(type: Int, name: ByteArray): Int {
        var at = int(int(60) + int(int(68) + type * 4) * 4)
        while (bytes[at++] < 0) { /* the length of the name, in one to five bytes */ }
        for (byte in name) {
            val other = bytes[at++].toInt() and 0xFF
            if (other != byte.toInt()) return other - byte
        }
        return 0
    }

    private fun int(at: Int): Int {
        if (at < 0 || at + 4 > size) throw IndexOutOfBoundsException()
        return (bytes[at].toInt() and 0xFF) or (bytes[at + 1].toInt() and 0xFF shl 8) or (bytes[at + 2].toInt() and 0xFF shl 16) or (bytes[at + 3].toInt() shl 24)
    }

    private companion object {
        val CODE = Regex("classes\\d*\\.dex")
        const val HEADER = 112L
        const val MOST = 64L * 1024 * 1024
    }
}
