package io.github.uzairjones.appinsights

import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.telephony.TelephonyManager
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.lang.ref.WeakReference
import java.security.MessageDigest
import java.util.Locale
import java.util.TimeZone

/** What the engine may ask of the app. Python calls these by name, and never on the main thread. */
object Phone {
    lateinit var app: App
    var screen = WeakReference<MainActivity>(null)

    /** Whether the pages are on the screen. */
    @Volatile var looking = false

    @Volatile private var state = "off"
    @Volatile private var problem = ""
    private val installed by lazy { Installed(app) }

    // ------------------------------------------------------------ this phone

    fun about(): String = JSONObject().put("version", BuildConfig.VERSION_NAME).put("android", Build.VERSION.RELEASE).put("level", Build.VERSION.SDK_INT)
        .put("model", Build.MODEL).put("maker", Build.MANUFACTURER).put("language", Locale.getDefault().toLanguageTag()).toString()

    /** What could be recognised in the things that apps send. Stays in memory. */
    @SuppressLint("HardwareIds")        // to find it in what others send, not to use it
    fun facts(): String {
        val content = app.contentResolver
        fun setting(read: () -> String?) = try { read().orEmpty() } catch (_: SecurityException) { "" }
        val network = app.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val phone = app.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
        @Suppress("DEPRECATION")
        val addresses = network.allNetworks.filter { network.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == false }
            .flatMap { network.getLinkProperties(it)?.linkAddresses.orEmpty() }.map { it.address }.filter { !it.isLinkLocalAddress && !it.isLoopbackAddress }.map { it.hostAddress.orEmpty() }
        val metrics = app.resources.displayMetrics
        return JSONObject().put("android_id", setting { Settings.Secure.getString(content, Settings.Secure.ANDROID_ID) })
            .put("device_name", setting { Settings.Global.getString(content, "device_name") })
            .put("model", Build.MODEL).put("maker", Build.MANUFACTURER).put("device", Build.DEVICE).put("fingerprint", Build.FINGERPRINT).put("build", Build.DISPLAY)
            .put("android", Build.VERSION.RELEASE).put("patch", Build.VERSION.SECURITY_PATCH).put("processor", if (Build.VERSION.SDK_INT >= 31) Build.SOC_MODEL else Build.HARDWARE)
            .put("operator", phone?.networkOperatorName.orEmpty()).put("sim", phone?.simOperatorName.orEmpty())
            .put("language", Locale.getDefault().toLanguageTag()).put("zone", TimeZone.getDefault().id)
            .put("screen", "${minOf(metrics.widthPixels, metrics.heightPixels)} × ${maxOf(metrics.widthPixels, metrics.heightPixels)}")
            .put("addresses", JSONArray(addresses)).toString()
    }

    // ------------------------------------------------------------ the apps on it

    fun apps(known: String): String = installed.list(JSONArray(known).let { list -> (0 until list.length()).mapTo(HashSet(), list::getString) }).toString()

    fun powers(): String = installed.powers().toString()

    fun label(name: String): String = installed.label(name)

    fun icon(name: String): String = installed.icon(name)

    fun look(name: String, starts: String): String = installed.look(name, JSONArray(starts).let { list -> (0 until list.length()).map(list::getString) }).toString()

    /** The SHA-256 fingerprint of an app's file, or "". */
    fun fingerprint(name: String): String = try {
        val digest = MessageDigest.getInstance("SHA-256")
        File(app.packageManager.getApplicationInfo(name, 0).sourceDir).inputStream().use { file ->
            val buffer = ByteArray(65_536)
            while (true) digest.update(buffer, 0, file.read(buffer).also { if (it < 0) return@use })
        }
        digest.digest().joinToString("") { "%02x".format(it) }
    } catch (_: IOException) {
        ""
    } catch (_: android.content.pm.PackageManager.NameNotFoundException) {
        ""
    }

    // ------------------------------------------------------------ watching

    /** Off, starting or on; what went wrong; and whether another VPN is on. */
    fun watched(): String = JSONObject().put("watching", state).put("problem", problem).put("other", state == "off" && otherVpn()).toString()

    fun watching(now: String, why: String) {
        state = now
        problem = why
    }

    fun isWatching() = state == "on"

    private fun otherVpn(): Boolean {
        val network = app.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        return network.getNetworkCapabilities(network.activeNetwork ?: return false)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    }

    fun watch(on: Boolean) {
        if (on) screen.get()?.let { it.runOnUiThread(it::startWatching) }
        else app.startService(Intent(app, WatchService::class.java).setAction(WatchService.STOP))
    }

    // ------------------------------------------------------------ other windows

    /** Android's own page about an app, where its permissions can be changed. */
    fun openSettings(name: String): Boolean = open(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", name, null)))

    fun openLink(address: String): Boolean = address.startsWith("https://") && open(Intent(Intent.ACTION_VIEW, Uri.parse(address)))

    private fun open(intent: Intent): Boolean {
        val from = screen.get() ?: return false
        return try {
            from.startActivity(intent)
            true
        } catch (_: ActivityNotFoundException) {
            false
        }
    }

    /** Lets the user choose where a file goes. It is deleted here once it's there. */
    fun save(path: String, name: String, type: String): Boolean {
        val from = screen.get() ?: return false
        from.runOnUiThread { from.save(File(path), name, type) }
        return true
    }
}
