package io.github.uzairjones.appinsights

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.util.Log
import java.io.FileDescriptor
import java.io.IOException
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

private const val MTU = 10_000      // large packets, so that there are fewer

/**
 * Sees which app connects where. Android sends the traffic of all apps through here, as it does for a VPN. Nothing goes anywhere else:
 * every connection is opened from this phone, to where the app wanted to go.
 */
class WatchService : VpnService(), Outside {
    /** What a tunnel is made for. When the phone changes to a network where this is different, it needs another one. */
    private data class Shape(val lookups: List<InetAddress>, val six: Boolean)

    private val network by lazy { getSystemService(ConnectivityManager::class.java) }
    private val main = Handler(Looper.getMainLooper())
    private var line: Line? = null
    private var shape: Shape? = null
    private var listening = false

    override fun onCreate() {
        super.onCreate()
        if (Build.VERSION.SDK_INT >= 26) {
            val channel = NotificationChannel(CHANNEL, getString(R.string.watching), NotificationManager.IMPORTANCE_LOW)
            channel.setShowBadge(false)
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, id: Int): Int {
        if (intent?.action == STOP) {
            finish("")
            return START_NOT_STICKY
        }
        try {
            if (Build.VERSION.SDK_INT >= 34) startForeground(1, notification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
            else startForeground(1, notification())
        } catch (e: RuntimeException) {         // newer versions refuse it while the permission for a VPN is missing
            Log.w("AppInsights", "not allowed to start", e)
            finish(getString(R.string.not_allowed))
            return START_NOT_STICKY
        }
        if (line == null) begin()
        return START_STICKY
    }

    private fun begin() {
        if (prepare(this) != null) return finish(getString(R.string.not_allowed))
        open(shape() ?: Shape(emptyList(), false))
        if (line == null) return
        // Not the callback for the default network: to the app that made a tunnel, Android reports that tunnel there
        network.registerNetworkCallback(NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build(), changes)
        listening = true
        main.postDelayed(guard, 20_000)
    }

    private fun open(wanted: Shape) {
        val builder = Builder().setSession(getString(R.string.app_name)).setMtu(MTU).setBlocking(false)
            .addAddress(OWN_4, 32)
            // Everything but what goes to all devices on a network at once, which can't be passed on
            .addRoute("0.0.0.0", 1).addRoute("128.0.0.0", 2).addRoute("192.0.0.0", 3)
            .addDisallowedApplication(packageName)
            .setConfigureIntent(pages())
        if (wanted.six) {
            // All of the internet, what networks use among themselves, and what stands for older addresses in networks that have only newer ones
            builder.addAddress(OWN_6, 128).addRoute("2000::", 3).addRoute("fc00::", 7).addRoute("fec0::", 10).addRoute("64:ff9b::", 32)
        } else {
            builder.allowFamily(OsConstants.AF_INET6)
        }
        wanted.lookups.forEach(builder::addDnsServer)
        if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)          // as metered as the network itself
        val tunnel = try {
            builder.establish()
        } catch (e: RuntimeException) {
            Log.e("AppInsights", "no tunnel", e)
            null
        } ?: return finish(getString(R.string.not_allowed))
        shape = wanted
        line?.move(tunnel) ?: run { line = Line(tunnel, this, (application as App).report) { main.post { if (line === it) finish(getString(R.string.went_wrong)) } } }
        Phone.watching("on", "")
    }

    /** What the network that is used now needs. Null without any network. */
    private fun shape(): Shape? {
        val link = network.activeNetwork?.let(network::getLinkProperties) ?: return null
        val six = link.routes.any { it.isDefaultRoute && it.destination.address is Inet6Address } &&
            link.linkAddresses.any { it.address is Inet6Address && !it.address.isLinkLocalAddress }
        return Shape(link.dnsServers.filter { !it.isLinkLocalAddress && !it.isLoopbackAddress && (six || it is Inet4Address) }, six)
    }

    private val changes = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(now: Network) = soon()
        override fun onLost(now: Network) = soon()
        override fun onLinkPropertiesChanged(now: Network, link: LinkProperties) = soon()
        override fun onCapabilitiesChanged(now: Network, can: NetworkCapabilities) = soon()

        /** Networks change in several small steps. */
        private fun soon() {
            main.removeCallbacks(reopen)
            main.postDelayed(reopen, 300)
        }
    }

    private val reopen = Runnable {
        val wanted = shape()
        if (line != null && wanted != null && wanted != shape) open(wanted)
    }

    /** If passing things on ever gets stuck, the phone must not stay without internet. */
    private val guard = object : Runnable {
        override fun run() {
            val line = line ?: return
            if (Relay.clock() - line.relay.beat > 45_000) return finish(getString(R.string.went_wrong))
            main.postDelayed(this, 20_000)
        }
    }

    /** The user chose another VPN, or took the permission back. */
    override fun onRevoke() = finish(getString(R.string.revoked))

    private fun finish(problem: String) {
        main.removeCallbacksAndMessages(null)
        if (listening) network.unregisterNetworkCallback(changes)
        listening = false
        line?.close()
        line = null
        Phone.watching("off", problem)
        @Suppress("DEPRECATION")
        stopForeground(true)
        stopSelf()
    }

    override fun onDestroy() {
        if (line != null) finish("")
        super.onDestroy()
    }

    // ------------------------------------------------------------ what the relay asks

    override fun owner(protocol: Int, flow: Flow, own: ByteArray): Int = try {
        if (Build.VERSION.SDK_INT < 29) ownerInTable(protocol, flow)
        else network.getConnectionOwnerUid(protocol, InetSocketAddress(InetAddress.getByAddress(own.copyOf(if (flow.six) 16 else 4)), flow.local), InetSocketAddress(flow.address(), flow.remote))
    } catch (_: RuntimeException) {
        -1
    } catch (_: IOException) {
        -1
    }

    /** Before Android 10, any app could look up which app has which connection. */
    private fun ownerInTable(protocol: Int, flow: Flow): Int {
        val local = ":%04X".format(flow.local)
        val remote = ":%04X".format(flow.remote)
        var likely = -1
        for (table in listOf("6", "")) {
            java.io.File("/proc/net/${if (protocol == TCP) "tcp" else "udp"}$table").useLines { lines ->
                for (line in lines) {
                    val parts = line.trim().split(SPACE, 9)
                    if (parts.size < 9 || !parts[1].endsWith(local) || parts[3] == "06") continue       // 06: one that ended already
                    val owner = parts[7].toIntOrNull() ?: continue
                    if (parts[2].endsWith(remote)) return owner
                    likely = owner
                }
            }
        }
        return likely
    }

    // ------------------------------------------------------------ the notification

    private fun pages() = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)

    private fun notification(): Notification {
        val stop = PendingIntent.getService(this, 1, Intent(this, WatchService::class.java).setAction(STOP), PendingIntent.FLAG_IMMUTABLE)
        @Suppress("DEPRECATION")
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, CHANNEL) else Notification.Builder(this).setPriority(Notification.PRIORITY_LOW)
        return builder.setSmallIcon(R.drawable.mark).setContentTitle(getString(R.string.watching)).setContentText(getString(R.string.watching_text))
            .setColor(getColor(R.color.main)).setContentIntent(pages()).setOngoing(true).setShowWhen(false)
            .addAction(Notification.Action.Builder(Icon.createWithResource(this, R.drawable.mark), getString(R.string.stop), stop).build()).build()
    }

    companion object {
        const val STOP = "stop"
        private const val CHANNEL = "watching"
        private const val OWN_4 = "10.231.77.1"
        private const val OWN_6 = "fd5a:9d3c:41e7::1"
        private val SPACE = Regex("\\s+")
    }
}

/** Everything between the tunnel and the relay, from the start of the watching until its end. */
private class Line(tunnel: ParcelFileDescriptor, outside: Outside, watcher: Watcher, private val broke: (Line) -> Unit) {
    @Volatile private var closing = false
    // Both directions of a connection can need memory, and all of them together get half of what the app may use. Older phones allow about 1000 connections
    val relay = Relay(::write, outside, watcher, MTU, (Runtime.getRuntime().maxMemory() / (4 * Relay.RING)).coerceIn(150, 500).toInt())
    private var end = End(tunnel)
    private val passing = thread("relay", relay::run)

    private fun thread(name: String, what: () -> Unit) = Thread({
        try {
            what()
        } catch (e: Exception) {
            if (!closing) {
                Log.e("AppInsights", "watching broke off", e)
                broke(this)
            }
        }
    }, name).apply {
        priority = 7
        start()
    }

    /** Goes on with a new tunnel. What the apps have open stays open. */
    fun move(tunnel: ParcelFileDescriptor) {
        val before = end
        synchronized(this) { end = End(tunnel) }
        before.close()
    }

    private fun write(packet: ByteArray, length: Int) {
        synchronized(this) {
            try {
                Os.write(end.file, packet, 0, length)
            } catch (_: ErrnoException) {
                // No room for it right now, or the tunnel is just being replaced. That is the same as lost on the way: it is sent again
            }
        }
    }

    fun close() {
        closing = true
        relay.stop()
        Thread({
            passing.join(3000)
            end.close()
        }, "closing").start()
    }

    /** One tunnel, and the thread that reads it. */
    private inner class End(private val tunnel: ParcelFileDescriptor) {
        val file: FileDescriptor = tunnel.fileDescriptor
        private val bell = Os.pipe()
        @Volatile private var over = false
        private val reading = thread("tunnel", ::read)

        private fun read() {
            val ready = listOf(file, bell[0]).map { one -> StructPollfd().apply { fd = one; events = OsConstants.POLLIN.toShort() } }.toTypedArray()
            var packet = relay.blank()
            while (true) {
                try {
                    Os.poll(ready, -1)
                    while (!over) {
                        packet.length = Os.read(file, packet.bytes, 0, packet.bytes.size)
                        if (packet.length <= 0) throw IOException("the tunnel is gone")
                        relay.take(packet)
                        packet = relay.blank()
                    }
                } catch (e: ErrnoException) {
                    if (e.errno != OsConstants.EAGAIN && e.errno != OsConstants.EINTR && !over) throw e
                }
                relay.wake()
                if (over) return relay.unused(packet)
            }
        }

        fun close() {
            over = true
            try {
                Os.write(bell[1], byteArrayOf(1), 0, 1)
            } catch (_: ErrnoException) {
                // The thread is gone already
            }
            Thread({
                reading.join(3000)
                tunnel.close()
                bell.forEach(Os::close)
            }, "closing").start()
        }
    }
}
