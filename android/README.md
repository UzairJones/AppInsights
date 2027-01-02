# AppInsights for Android

This folder holds the Android version of AppInsights. How to install and use it is in [docs/android.md](../docs/android.md).

## How it works

| Part | Where | What it does |
|---|---|---|
| The engine | `../appinsights`, unchanged | Recognises details about you, names companies and networks, and keeps the history. It runs inside the app with Python 3.11, through [Chaquopy](https://chaquo.com/chaquopy) |
| The phone's side of it | `app/src/main/python` | Permissions, trackers, the score, and what identifies a phone |
| The pages | `app/src/main/assets/web` | Made for the web view of phones from 2019 (Chromium 74) |
| Watching | `WatchService.kt`, `Relay.kt`, `Stream.kt`, `Talk.kt` | A VPN that ends on the phone. It takes the phone's packets, makes the same connections itself, and passes everything on |
| Names | `Names.kt` | Finds the name of a place in DNS answers and in the opening of TLS and QUIC connections |
| Looking inside apps | `Inside.kt`, `Installed.kt` | Reads the names of the parts in each app's code, its signature and its permissions |

Connections are never decrypted. The web view only ever shows the app's own pages, under `https://appinsights.invalid/`, a name that can't exist on
the internet, and everything it asks for is answered inside the app (`Pages.kt`). Besides Chaquopy the app uses AndroidX Webkit, to keep the web view
off the internet. It works without Google's or Huawei's services.

## Build it

You need Python 3.11, JDK 17, and the Android SDK with platform 37.2 and build tools 36.

```bash
cd android
./gradlew :app:assembleDebug
```

Add `-Pcomputer` for a virtual phone on a computer. Android Studio can open the `android` folder, too.

## Test it

```bash
./gradlew :app:testDebugUnitTest             # packets, names, and connections through the relay, also over a bad line
python -m pytest tests                       # the phone's side of the engine; needs pytest
```

## Release it

Raise `versionCode` and `versionName` in `app/build.gradle.kts`, and run `android\release.ps1`. It tests, builds, checks what the finished file may do, and
puts it in `android/release/<version>`.

Releases are signed with a key that is not in this repository. Its place is in `android/keystore.properties`, which git ignores:

```properties
storeFile=C\:/Users/you/your-key/your-key.p12
storePassword=...
keyAlias=...
```

Phones only accept an update that is signed with the same key, so keep two copies of it. Without that file, the app is signed with the test key of your computer.
The certificate of the releases on GitHub has this SHA-256 fingerprint:

```
F0:37:D2:DA:2D:6A:D4:C8:38:80:5B:16:E2:AD:65:40:C6:38:0E:71:F5:D0:D0:D8:2D:40:80:32:84:69:12:55
```
