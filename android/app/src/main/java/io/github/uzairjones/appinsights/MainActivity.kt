package io.github.uzairjones.appinsights

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.Color
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.webkit.WebSettings
import android.webkit.WebView
import android.widget.FrameLayout
import android.widget.TextView
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import androidx.webkit.ProxyConfig
import androidx.webkit.ProxyController
import androidx.webkit.WebViewFeature
import java.io.File
import java.io.IOException

/** The window with the pages. */
class MainActivity : Activity() {
    val app get() = application as App
    private lateinit var frame: FrameLayout
    private var view: WebView? = null
    private var bridge: Bridge? = null
    private var inside = false
    private var saving: File? = null
    private val goBack by lazy { if (Build.VERSION.SDK_INT >= 33) OnBackInvokedCallback { run("back()") } else null }

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        Phone.screen = java.lang.ref.WeakReference(this)
        saving = state?.getString("saving")?.let(::File)
        frame = FrameLayout(this).apply { setBackgroundColor(Color.BLACK) }
        setContentView(frame)
        keepClearOfBars(frame)
        open()
    }

    @SuppressLint("SetJavaScriptEnabled")       // these are this app's own pages: see Pages
    private fun open() {
        val newest = try {
            Regex("Chrome/(\\d+)").find(WebSettings.getDefaultUserAgent(this))?.groupValues?.get(1)?.toInt() ?: 0
        } catch (_: Exception) {        // there is no web view, or it is being updated right now
            0
        }
        if (newest < OLDEST) return say(getString(R.string.old_web_view))
        if (BuildConfig.DEBUG) WebView.setWebContentsDebuggingEnabled(true)        // for the tests
        val made = WebView(this)
        made.setBackgroundColor(Color.BLACK)
        made.settings.apply {
            javaScriptEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            minimumFontSize = 1        // otherwise very large letters can't be made to fit in the bar at the bottom
            minimumLogicalFontSize = 1
            blockNetworkLoads = false       // everything is answered in Pages, before it gets to the network
            setSupportMultipleWindows(false)
            setGeolocationEnabled(false)
        }
        made.webViewClient = Pages(assets) { reopen() }
        bridge = Bridge(this).also { made.addJavascriptInterface(it, "app") }
        made.isVerticalScrollBarEnabled = false
        made.overScrollMode = View.OVER_SCROLL_NEVER
        frame.removeAllViews()
        frame.addView(made, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
        view = made
        shutOff { if (view === made) made.loadUrl(Pages.HOME) }
    }

    /**
     * Leaves the web view no way out. The pages don't need one: Pages answers everything. But by itself, it asks Google about the
     * fields it sees in them. Nothing can listen at the address where this leads to, because apps don't get ports below 1024.
     */
    private fun shutOff(done: Runnable) {
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) return done.run()
        ProxyController.getInstance().setProxyOverride(ProxyConfig.Builder().addProxyRule("127.0.0.1:9").removeImplicitRules().build(), ::runOnUiThread, done)
    }

    private fun shut() {
        bridge?.close()
        view?.let { frame.removeView(it); it.destroy() }
        view = null
    }

    private fun reopen() {
        shut()
        setInside(false)
        if (!isFinishing) open()
    }

    private fun say(text: String) {
        val space = (24 * resources.displayMetrics.density).toInt()
        frame.removeAllViews()
        frame.addView(TextView(this).apply {
            this.text = text
            textSize = 17f
            gravity = Gravity.CENTER
            setTextColor(Color.WHITE)
            setPadding(space, space, space, space)
        }, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
    }

    /** Runs a line of script in the pages. */
    fun run(script: String) = runOnUiThread { view?.evaluateJavascript(script, null) }

    fun isDark() = resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES

    override fun onConfigurationChanged(now: Configuration) {
        super.onConfigurationChanged(now)
        run("theme(${isDark()})")
    }

    // ------------------------------------------------------------ the back button

    fun setInside(yes: Boolean) {
        if (Build.VERSION.SDK_INT >= 33 && yes != inside) {
            val callback = goBack!!
            if (yes) onBackInvokedDispatcher.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, callback)
            else onBackInvokedDispatcher.unregisterOnBackInvokedCallback(callback)
        }
        inside = yes
    }

    @SuppressLint("GestureBackNavigation")      // newer ones use the callback
    @Deprecated("Only used before Android 13")
    override fun onBackPressed() {
        @Suppress("DEPRECATION")
        if (inside) run("back()") else super.onBackPressed()
    }

    // ------------------------------------------------------------ watching

    override fun onStart() {
        super.onStart()
        Phone.looking = true
        app.report.hurry()
        run("seen(true)")
    }

    override fun onStop() {
        Phone.looking = false
        run("seen(false)")
        super.onStop()
    }

    /** Android asks the user itself, the first time. */
    fun startWatching() {
        try {
            @Suppress("DEPRECATION")
            VpnService.prepare(this)?.let { startActivityForResult(it, WATCH) } ?: allowed()
        } catch (_: ActivityNotFoundException) {
            Phone.watching("off", getString(R.string.no_vpn))
        }
    }

    private fun allowed() {
        Phone.watching("starting", "")
        val service = Intent(this, WatchService::class.java)
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(service) else startService(service)
        // Only for the line with the Stop button. Watching works without it
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), WATCH)
        }
    }

    // ------------------------------------------------------------ files

    fun save(file: File, name: String, type: String) {
        saving = file
        try {
            @Suppress("DEPRECATION")
            startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType(type).putExtra(Intent.EXTRA_TITLE, name), SAVE)
        } catch (_: ActivityNotFoundException) {
            file.delete()
            run("toast('This phone has no app to choose a folder with.')")
        }
    }

    @Deprecated("The newer way needs a library")
    override fun onActivityResult(request: Int, result: Int, data: Intent?) {
        if (request == WATCH) {
            if (result == RESULT_OK) allowed() else Phone.watching("off", getString(R.string.not_allowed))
            return
        }
        val file = saving
        val place = data?.data
        if (request != SAVE || file == null) return
        saving = null
        if (result != RESULT_OK || place == null) {
            file.delete()
            return
        }
        Thread {
            val done = try {
                contentResolver.openOutputStream(place, "wt")!!.use { out -> file.inputStream().use { it.copyTo(out) } }
                true
            } catch (_: IOException) {
                false
            } catch (_: SecurityException) {
                false
            }
            file.delete()
            run(if (done) "toast('Saved.')" else "toast('It could not be saved there.')")
        }.start()
    }

    override fun onSaveInstanceState(state: Bundle) {
        super.onSaveInstanceState(state)
        saving?.let { state.putString("saving", it.path) }
    }

    override fun onDestroy() {
        shut()
        super.onDestroy()
    }

    private companion object {
        const val SAVE = 1
        const val WATCH = 2
        const val OLDEST = 74       // of Chromium, in which the pages were tested
    }
}
