# AppInsights for Android

Shows what the apps on your phone may do, what is inside them, where they connect, and what they send without encryption.

## What it needs

- Android 7 or newer, on a phone or tablet with an ARM processor (nearly all of them).
- *Android System WebView* (or *Chrome*) 74 or newer. Phones update it through their app store. If yours is older, AppInsights
  says so when it starts.
- No Google services, so it also runs on **Huawei and Honor** phones with EMUI, HarmonyOS 2 to 4 or MagicOS. It does not run on
  HarmonyOS 5 (also called HarmonyOS NEXT), which can't run Android apps at all.

## Install

1. Download `AppInsights-android-<version>.apk` from the [releases page](https://github.com/UzairJones/AppInsights/releases) on
   the phone itself, and open it. Some browsers first ask whether you want to keep this type of file.
2. Android asks whether this browser or file manager may install apps. Allow it, then choose **Install**. On an older phone, go back
   first, and open the file again if nothing happens. You can switch it off again afterwards.
3. Your phone may warn that it doesn't know the app, because it isn't from an app store. If the file came from that page, install it
   anyway. The release notes list its SHA-256 checksum.

**On a Huawei phone** there are two more things:

- *Pure mode* may stop the installation. Switch it off under **Settings > System & updates > Pure mode** (on some phones
  **Settings > Security > Pure mode**), install AppInsights, and switch it on again if you like.
- These phones stop apps in the background to save power, and that ends the watching. Open **Settings > Battery > App launch**, switch
  AppInsights to **Manage manually**, and leave all three switches on.

To update, install the newer file over the old one. Your history stays.

## What it shows

| Page | What you see |
|---|---|
| **Apps** | Every app: its protection score, the trackers inside it, what it may do, the places it contacted, and the details it sent |
| **Connections** | Every connection while you are watching, with the app behind it |
| **Requests** | What apps sent without encryption, with details about you or your phone marked |
| **Your phone** | What could identify you, which apps may look it up, and which apps have the furthest reach |

The score, the trackers and the permissions are there right away. For the rest, choose **Start watching**.

## Watching

Android has only one way to see where apps connect: a VPN. So AppInsights sets one up that ends on the phone itself. Every connection
goes on to where it was going, straight from your phone. Nothing passes through another server, because AppInsights has none.

| Kind of connection | What AppInsights sees |
|---|---|
| Encrypted (nearly all) | Which app, which place, when, and how much. Not what was in it: Android lets nobody read that |
| Not encrypted | Also what was in it. AppInsights marks your phone's name and model, advertising ID, Android ID, email addresses, places on the map, passwords, and more, also when they were hashed or encoded |

While it is watching:

- Another VPN can't be on, because Android allows one at a time.
- "Ping" doesn't work, and finding devices at home, such as a TV, may not.
- The battery runs down a little faster.

## The protection score

Every app starts at 100, and its page lists each point it loses and why:

| Check | Points |
|---|---|
| Signed with a test key that everybody has / with a weak key | 30 / 8 |
| Made for Android 5.1 or older / 8.1 or older / 10 or older | 25 / 12 / 5 |
| Sent something over the internet without encryption / is allowed to | 20 / 4 |
| Left open for inspection, as programmers need it | 20 |
| Installed from a file, or by an app that isn't a well-known store | 8 |
| Gives data to every other app that asks | 4 |
| Only has parts for older 32-bit processors | 3 |

85 and up is good, 65 to 84 fair, below that weak. What an app may do and where it connects don't change its score, and a high score
doesn't mean that an app is harmless.

## Limits

- **Trackers are found by name.** AppInsights knows 99 of them, of 82 companies. An app can hide the names of its parts, and then they are not
  found. Whether a tracker is switched on can't be seen from outside.
- **"Probably"** in front of a name means that the name was looked up for the same address, but not surely by this app.
- **On Android 7 to 9**, a few short connections can stay without the name of their app.
- **An app can give a false name** for the place it connects to. The address next to the name is always the real one.
- **The history keeps the 2000 places** that an app contacted last.
- **It can't change what an app does.** *Permissions and uninstall* opens the page of your phone's settings where you can.

## Your data

- Everything stays on your phone. AppInsights itself sends nothing. There are no adverts, no accounts and no trackers in it.
- The history holds which places an app contacted and which *kinds* of details it sent, never the details. It is deleted after 30 days
  unless you change that.
- The contents of requests stay in memory. Passwords and tokens that AppInsights recognises are never shown in full.
- Android's own backup leaves the history out.
- *Check on VirusTotal* opens your browser with the fingerprint of the app's file. The file itself isn't sent.

## Why it asks for what it asks for

| Android calls it | AppInsights needs it to |
|---|---|
| Full network access, and view network connections | Pass on the connections of your apps while it is watching |
| Query all packages | See which apps are on your phone. Android 11 and newer hide them otherwise |
| Run foreground service, and show notifications | Keep watching while you use another app, and show that it does |
| Connection request (VPN) | See where apps connect. Android asks you about this one when you start watching |

Tested on virtual phones with Android 7, 10, 11, 12 and 16, with and without Google services. It was not tested on a real Huawei phone.
To build it yourself, see [android/README.md](../android/README.md).
