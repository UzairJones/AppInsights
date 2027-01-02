package io.github.uzairjones.appinsights

import android.app.Application
import android.util.Log
import com.chaquo.python.PyException
import com.chaquo.python.PyObject
import com.chaquo.python.Python
import com.chaquo.python.android.AndroidPlatform
import java.io.File
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.Future

class App : Application() {
    /** The engine, which takes a second or two to start. */
    lateinit var engine: Future<PyObject>
        private set

    val report by lazy { Report(this) }

    override fun onCreate() {
        super.onCreate()
        Phone.app = this
        engine = Executors.newSingleThreadExecutor { Thread(it, "engine") }.submit(Callable {
            if (!Python.isStarted()) Python.start(AndroidPlatform(this))
            Python.getInstance().getModule("main").also { it.callAttr("start", Phone, File(filesDir, "appinsights").path) }
        })
    }

    /** One question from the pages, answered as JSON. */
    fun ask(name: String, given: String): String = try {
        engine.get().callAttr("call", name, given).toString()
    } catch (e: Exception) {
        Log.e("AppInsights", "$name failed", if (e is PyException) e else e.cause ?: e)
        throw e
    }
}
