<img src="packaging/icon.svg" width="88" alt="">

# AppInsights

An app for Windows and Android that shows what the programs on your computer or phone send, where they send it, and how well each
one is protected.

**[Download for Windows](https://github.com/UzairJones/AppInsights/releases/latest)** · **[Download for Android](https://github.com/UzairJones/AppInsights/releases?q=android)** · **[Website](https://uzairjones.github.io/AppInsights/)**

![The Inspect page: a program sent the Windows machine ID without encryption](docs/inspect.png)

*The computer and the app in this picture are made up.*

## On Android

You need Android 7 or newer. No Google services are needed, so it also runs on Huawei phones.

![Three pages of the Android app: your apps with their scores, one app that is badly protected, and a request with personal details marked](docs/android.png)

*The phone and the apps in these pictures are made up.*

Download the file ending in `.apk` on your phone, open it, and allow your browser to install it.
**[The guide for Android](docs/android.md)** has each step, also for Huawei phones, and explains what the app shows and what it can't.
The rest of this page is about Windows.

## Install on Windows

You need Windows 10 or 11 (64-bit). So far it has only been tested on Windows 11.

1. Download the file ending in `setup.exe` from the [latest release](https://github.com/UzairJones/AppInsights/releases/latest)
   and run it. Installed just for you, it doesn't need an administrator password. If you plan to measure traffic, installing it
   for all users is safer: other programs can't change its files then, and measuring runs them as administrator.
2. Windows may say that it *protected your PC*, because the app isn't signed with a paid certificate. If you downloaded it
   from that page, choose **More info > Run anyway**.

To run it without installing, download the file ending in `windows.zip`, unpack it and start `AppInsights.exe`.

Uninstalling leaves your history in `%LOCALAPPDATA%\AppInsights`. Delete that folder to remove it too.

## What it shows

| Page | What you see |
|---|---|
| **Apps** | Every running and installed program: publisher, version, protection score, places it contacted, and details it sent |
| **Connections** | Every open connection, with the program behind it. The history can be saved as a spreadsheet |
| **Inspect** | The actual requests of a program you start from here, with details about you or your computer marked |
| **This computer** | The details that could identify you, and which apps sent them |

## Three levels of detail

Most apps encrypt what they send, so how much AppInsights can see depends on what you allow.

| | Needs | Shows |
|---|---|---|
| **Watching** (always on) | Nothing | Which app connects to which address, and whether that kind of connection is normally encrypted |
| **Measuring** | Administrator permission, each time | Bytes sent and received per app, and the names of places it looks up while you measure |
| **Inspecting** | Starting the app from AppInsights | The contents of its web requests |

Inspecting looks for your user name, computer name, serial numbers, Windows machine ID, network card addresses and more. It
finds them as they are, in Base64, and as MD5, SHA-1 or SHA-256 hashes. It also marks email addresses, coordinates, sign-in
tokens and tracking IDs.

## The protection score

Every program starts at 100, and its page lists each point it loses and why:

| Check | Points |
|---|---|
| File changed after it was signed / signature not trusted / not signed | 60 / 30 / 25 |
| Sends data over the internet without encryption | 20 |
| Built without memory protections (ASLR and DEP: 12 each, others 2 to 3) | up to 30 |
| Installed where any program can change it | 8 |
| Accepts connections from other computers | 8 |
| Runs with full control of the computer | 5 |

Parts of Windows don't lose points for the last two. 85 and up is good, 65 to 84 fair, below that weak. What an app sends
doesn't change its score.

## Limits

- **Some apps can't be inspected.** Firefox and Microsoft Store apps can't be started this way. Others refuse the inspection
  certificate or go around the proxy; AppInsights says so when it happens. Turning on *Trust the inspection certificate* helps
  with programs that use the Windows certificate list, such as Git. Windows asks you to confirm, both when you turn it on and
  when you turn it off.
- **An inspected app can only connect while AppInsights is open**, so restart it when you're done. A browser window that
  AppInsights opened closes by itself.
- **"Encrypted" is judged by port** for apps you haven't inspected.
- **Short connections can be missed** without measuring, because AppInsights looks every two seconds.
- **Names appear when an app looks one up.** Connections that were already open when you started measuring often stay without
  one, so you see only whose network they reach, such as Google or Cloudflare. The same goes for browsers, because they look
  names up themselves. Inspect a browser to see the exact sites.
- **"Probably"** in front of a name means another program looked it up for the same address. It's likely, not certain.
- **Amounts leave out packet headers**, so your network card or provider counts a little more.
- Details that an app encrypts itself, or hashes together with something else, can't be recognised.
- A high score doesn't mean a program is harmless.

## Your data

- History (`%LOCALAPPDATA%\AppInsights`) holds places contacted and the *kinds* of details sent, never the details. It is
  deleted after 30 days unless you change that.
- Contents of requests stay in memory. Passwords and tokens that AppInsights recognises are never shown in full.
- A browser is inspected in a separate, empty window. Its cookies and history are deleted when you close AppInsights, or at the
  next start if the browser was still busy.
- *Clear history* also empties the log file, and overwrites what it deletes.
- The inspection certificate is made fresh each time. Its private key is never written to disk.
- AppInsights' own code sends nothing unless you turn on name lookups. *Check on VirusTotal* opens your browser with the
  file's fingerprint. The window uses Microsoft WebView2, which can make connections of its own.

## Run it from the source

You need Python 3.11 or newer:

```powershell
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python -m appinsights
```

To test and build (the result is in `dist`):

```powershell
.venv\Scripts\pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest
powershell -ExecutionPolicy Bypass -File packaging\build.ps1
```

Building takes Python 3.14 or newer, because the app gets its own copy of Python. After changing a version in the
`requirements` files, update `packaging\requirements.lock` with the command at its top.

An installer is made too if [Inno Setup](https://jrsoftware.org/isinfo.php) 6.5.2 or newer is installed.

The Android app is in the folder `android`, with a [README of its own](android/README.md).

## Licence

Copyright 2026 Uzair Jones. Licensed under the [Apache License 2.0](LICENSE).

The font, Overpass, has its own licence: the [SIL Open Font License](appinsights/web/overpass-OFL.txt).
