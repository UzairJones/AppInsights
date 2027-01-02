import java.util.Properties
import javax.inject.Inject

plugins {
    id("com.android.application")
    id("com.chaquo.python")
}

// The key that signs releases is never in git: see README.md. Without it, releases are signed with the test key of
// this computer. Those install on a phone, but not over a real release.
val signing = Properties().apply {
    val file = rootProject.file("keystore.properties")
    if (file.exists()) file.inputStream().use { load(it) }
}

// Only the 64- and 32-bit ARM processors of phones, unless the build is for a virtual phone on a computer: -Pcomputer
val processors = if (providers.gradleProperty("computer").isPresent) listOf("x86_64") else listOf("arm64-v8a", "armeabi-v7a")

android {
    namespace = "io.github.uzairjones.appinsights"
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }

    defaultConfig {
        applicationId = "io.github.uzairjones.appinsights"
        minSdk = 24
        targetSdk = 36
        versionCode = 1
        versionName = "1.0.0"
        ndk { abiFilters += processors }
    }

    signingConfigs {
        if (!signing.isEmpty) {
            create("release") {
                storeFile = file(signing.getProperty("storeFile"))
                storePassword = signing.getProperty("storePassword")
                keyAlias = signing.getProperty("keyAlias")
                keyPassword = signing.getProperty("storePassword")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.findByName("release") ?: signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures { buildConfig = true }

    lint { disable += listOf("OldTargetApi", "ChromeOsAbiSupport", "AndroidGradlePluginVersion") }     // tested up to Android 16, and made for phones

    testOptions { unitTests.isReturnDefaultValues = true }
}

// The engine is the one of the Windows app. What belongs to Windows is left out, and src/main/python has the phone's own version of it.
val engine = tasks.register<Sync>("engine") {
    from("../../appinsights") {
        into("appinsights")
        include("__init__.py", "export.py", "hosts.py", "message.py", "networks.py", "scanner.py", "store.py")
    }
    from("src/main/python")
    from("../NOTICE") { rename { "notice.txt" } }
    into(layout.buildDirectory.dir("generated/python"))
    duplicatesStrategy = DuplicatesStrategy.FAIL
}

/** The letters of the Windows app, next to the pages. */
abstract class Fonts @Inject constructor(private val system: FileSystemOperations) : DefaultTask() {
    @get:InputFiles @get:PathSensitive(PathSensitivity.NAME_ONLY) abstract val letters: ConfigurableFileCollection
    @get:OutputDirectory abstract val folder: DirectoryProperty

    @TaskAction
    fun copy() {
        system.sync {
            from(letters) { into("web") }
            into(folder)
        }
    }
}

val fonts = tasks.register<Fonts>("fonts") { letters.from(fileTree("../../appinsights/web") { include("*.woff2") }) }
androidComponents { onVariants { it.sources.assets?.addGeneratedSourceDirectory(fonts, Fonts::folder) } }

chaquopy {
    defaultConfig {
        version = "3.11"        // the newest that also runs on 32-bit phones
    }
    sourceSets {
        getByName("main") { setSrcDirs(listOf(layout.buildDirectory.dir("generated/python"))) }
    }
}

tasks.matching { it.name.startsWith("merge") && it.name.endsWith("PythonSources") }.configureEach { dependsOn(engine) }

dependencies {
    implementation("androidx.webkit:webkit:1.18.0")
    testImplementation("junit:junit:4.13.2")
}
