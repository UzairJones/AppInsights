package io.github.uzairjones.appinsights

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.os.Build
import android.provider.Settings
import android.util.Base64
import android.view.inputmethod.InputMethodManager
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECKey
import java.security.interfaces.RSAKey

/** What Android tells about the apps on this phone. */
@Suppress("DEPRECATION")        // the newer ways do the same, and only work on newer versions
class Installed(private val context: Context) {
    private val manager: PackageManager = context.packageManager

    /** What is quickly known about every app. [known]: the permissions that matter. */
    fun list(known: Set<String>): JSONArray {
        val started = manager.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0).mapTo(HashSet()) { it.activityInfo.packageName }
        val all = JSONArray()
        for (one in manager.getInstalledPackages(PackageManager.GET_PERMISSIONS)) {
            val app = one.applicationInfo ?: continue
            val asked = one.requestedPermissions.orEmpty()
            val allowed = JSONArray()
            val refused = JSONArray()
            for ((i, name) in asked.withIndex()) {
                if (name !in known) continue
                (if (one.requestedPermissionsFlags!![i] and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0) allowed else refused).put(name)
            }
            all.put(JSONObject().put("package", one.packageName).put("uid", app.uid).put("version", one.versionName.orEmpty()).put("code", if (Build.VERSION.SDK_INT >= 28) one.longVersionCode else one.versionCode.toLong())
                .put("first", one.firstInstallTime / 1000).put("changed", one.lastUpdateTime / 1000).put("system", app.flags and ApplicationInfo.FLAG_SYSTEM != 0).put("enabled", app.enabled)
                .put("starts", one.packageName in started).put("asked", asked.size).put("allowed", allowed).put("refused", refused)
                .put("target", app.targetSdkVersion).put("oldest", app.minSdkVersion).put("plain", app.flags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC != 0)
                .put("open", app.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0).put("backup", app.flags and ApplicationInfo.FLAG_ALLOW_BACKUP != 0).put("from", source(one.packageName)))
        }
        return all
    }

    private fun source(name: String): String = try {
        (if (Build.VERSION.SDK_INT >= 30) manager.getInstallSourceInfo(name).installingPackageName else manager.getInstallerPackageName(name)).orEmpty()
    } catch (_: PackageManager.NameNotFoundException) {
        ""
    } catch (_: IllegalArgumentException) {
        ""
    }

    /** Apps with powers that the user gives in the settings, and not in a question: {"accessibility": [...]} */
    fun powers(): JSONObject {
        val content = context.contentResolver
        fun listed(name: String) = try {
            Settings.Secure.getString(content, name).orEmpty().split(':').filter { '/' in it }.map { it.substringBefore('/') }
        } catch (_: SecurityException) {
            emptyList()
        }
        val admins = (context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager).activeAdmins.orEmpty().map { it.packageName }
        val keyboards = (context.getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager).enabledInputMethodList.map { it.packageName }
        return JSONObject().put("accessibility", JSONArray(listed(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES).distinct()))
            .put("notifications", JSONArray(listed("enabled_notification_listeners").distinct()))
            .put("admin", JSONArray(admins.distinct())).put("keyboard", JSONArray(keyboards.distinct()))
    }

    fun label(name: String): String = try {
        manager.getApplicationLabel(manager.getApplicationInfo(name, 0)).toString().trim().take(80).ifEmpty { name }
    } catch (_: PackageManager.NameNotFoundException) {
        name
    }

    fun icon(name: String): String = try {
        val picture = manager.getApplicationIcon(name)
        val bitmap = Bitmap.createBitmap(ICON, ICON, Bitmap.Config.ARGB_8888)
        picture.setBounds(0, 0, ICON, ICON)
        picture.draw(Canvas(bitmap))
        val out = ByteArrayOutputStream()
        bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
        bitmap.recycle()
        "data:image/png;base64," + Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)
    } catch (_: Exception) {        // pictures come from other apps, and can be broken in any way
        ""
    }

    /** What takes longer to find out. [starts]: how the names of parts from others begin. */
    fun look(name: String, starts: List<String>): JSONObject {
        val app = manager.getApplicationInfo(name, 0)
        val files = listOf(app.sourceDir) + app.splitSourceDirs.orEmpty()
        val inside = Inside(starts)
        files.forEach(inside::look)
        return JSONObject().put("size", files.sumOf { File(it).length() }).put("bits", inside.bits).put("read", inside.read)
            .put("parts", JSONArray(starts.indices.filter(inside.found::get))).put("data", JSONArray(openData(name))).put("signer", signer(name) ?: JSONObject.NULL)
    }

    /** Collections of data that any other app may open. */
    private fun openData(name: String): List<String> = try {
        manager.getPackageInfo(name, PackageManager.GET_PROVIDERS).providers.orEmpty().filter { it.exported && it.enabled && it.readPermission == null && it.pathPermissions.isNullOrEmpty() }.map { it.name.substringAfterLast('.') }
    } catch (_: Exception) {        // apps with too many parts don't fit in Android's answer
        emptyList()
    }

    private fun signer(name: String): JSONObject? {
        val signatures = if (Build.VERSION.SDK_INT >= 28) manager.getPackageInfo(name, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo?.let { if (it.hasMultipleSigners()) it.apkContentsSigners else it.signingCertificateHistory?.takeLast(1)?.toTypedArray() }
        else manager.getPackageInfo(name, PackageManager.GET_SIGNATURES).signatures
        val bytes = signatures?.firstOrNull()?.toByteArray() ?: return null
        val said = JSONObject().put("print", MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) })
        try {
            val certificate = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate
            val key = certificate.publicKey
            said.put("name", certificate.subjectX500Principal.name).put("key", key.algorithm).put("bits", when (key) {
                is RSAKey -> key.modulus.bitLength()
                is ECKey -> key.params.order.bitLength()
                else -> 0
            })
        } catch (_: CertificateException) {
            // Android only compares it, and doesn't mind what is in it
        }
        return said
    }

    private companion object {
        const val ICON = 96
    }
}
