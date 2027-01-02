package io.github.uzairjones.appinsights

import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetAddress
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** Collects what is seen, and hands it to the engine now and then: soon while someone is looking, and seldom otherwise. */
class Report(private val app: App) : Watcher {
    private class Text(val seen: Seen, val bytes: ByteArray, val cut: Boolean)
    private class Name(val owner: Int, val name: String, val addresses: List<InetAddress>)

    private val news = ConcurrentLinkedQueue<Seen>()
    private val texts = ConcurrentLinkedQueue<Text>()
    private val names = ConcurrentLinkedQueue<Name>()
    private val held = AtomicInteger()          // bytes of text
    private val heard = AtomicInteger()         // names
    private val planned = AtomicBoolean()
    private val postman = Executors.newSingleThreadScheduledExecutor { Thread(it, "report") }

    override fun changed(seen: Seen) {
        if (seen.noted) return
        seen.noted = true
        news.add(seen)
        plan()
    }

    override fun plain(seen: Seen, bytes: ByteArray, cut: Boolean) {
        if (seen.cut) return
        val full = held.addAndGet(bytes.size + PIECE) > MOST
        if (full) held.addAndGet(-bytes.size)
        seen.cut = cut || full
        texts.add(Text(seen, if (full) ByteArray(0) else bytes, seen.cut))
        plan()
    }

    override fun lookedUp(owner: Int, name: String, addresses: List<InetAddress>) {
        if (heard.incrementAndGet() > NAMES) return
        names.add(Name(owner, name, addresses))
        plan()
    }

    private fun plan() {
        if (planned.compareAndSet(false, true)) postman.schedule(::deliver, if (Phone.looking) 700L else 8000L, TimeUnit.MILLISECONDS)
    }

    /** Someone just opened the pages, and shouldn't see old news. */
    fun hurry() {
        postman.execute(::deliver)
    }

    private fun deliver() {
        planned.set(false)
        try {
            val seen = JSONArray()
            while (true) {
                val one = news.poll() ?: break
                one.noted = false           // before reading, so that what changes now comes again
                seen.put(JSONArray(listOf(one.number, one.owner, if (one.protocol == TCP) "tcp" else "udp", one.kind, one.address.hostAddress.orEmpty().substringBefore('%'), one.port,
                    one.name, one.sent, one.received, one.open, one.since / 1000.0)))
            }
            heard.set(0)
            val looked = JSONArray()
            while (true) {
                val one = names.poll() ?: break
                looked.put(JSONArray(listOf(one.owner, one.name, JSONArray(one.addresses.map { it.hostAddress.orEmpty() }))))
            }
            val engine = app.engine.get()
            engine.callAttr("seen", JSONObject().put("seen", seen).put("names", looked).toString())
            while (true) {
                val text = texts.poll() ?: break
                held.addAndGet(-text.bytes.size - PIECE)
                engine.callAttr("plain", text.seen.number, text.bytes, text.cut)
            }
            engine.callAttr("settle")
        } catch (e: Exception) {
            Log.e("AppInsights", "a report got lost", e)
        }
    }

    private companion object {
        const val MOST = 16 * 1024 * 1024       // bytes of unencrypted requests that wait for the engine
        const val PIECE = 100                   // what each piece of them needs besides, about
        const val NAMES = 10_000                // that were looked up since the last time
    }
}
