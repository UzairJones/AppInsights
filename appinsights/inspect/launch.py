"""Starting a program so that its web traffic goes through the inspector. Nothing on the computer is changed:
the settings are given to that one program, and are gone when it closes."""
from __future__ import annotations

import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import psutil

from appinsights import winapi

BROWSERS = {"chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe", "opera.exe", "chromium.exe", "thorium.exe"}
OWN_SETTINGS = {"firefox.exe", "thunderbird.exe", "librewolf.exe", "waterfox.exe"}


class CannotInspect(Exception):
    """The message is shown to the user."""


@dataclass(frozen=True)
class Plan:
    kind: str       # "browser", "electron" or "other"
    note: str       # what to expect, for the user


def plan(program: str) -> Plan:
    path = Path(program)
    if path.suffix.lower() != ".exe" or not path.is_file():
        raise CannotInspect("Choose a program file, ending in .exe.")
    name = path.name.lower()
    if name in OWN_SETTINGS:
        raise CannotInspect(f"{path.stem.capitalize()} ignores outside connection settings, so it can't be inspected this way.")
    if "\\windowsapps\\" in program.lower():
        raise CannotInspect("Windows doesn't let Microsoft Store apps be started with extra settings, so this one can't be inspected.")
    if name in BROWSERS:
        return Plan("browser", "Opens a separate, empty browser window, without your own profile, sign-ins or extensions. "
                               "It closes together with AppInsights, and everything in it is deleted.")
    if _is_electron(path.parent):
        return Plan("electron", "Close the app first if it's open, or it will just switch to the open window.")
    return Plan("other", "Many programs follow these settings, but some ignore them or refuse the inspection certificate. "
                         "AppInsights tells you when that happens.")


def _is_electron(folder: Path) -> bool:
    for place in (folder, *[p for p in _folders(folder)]):
        if (place / "icudtl.dat").is_file() and (
                (place / "resources").is_dir() or any((place / n).is_file() for n in ("chrome_100_percent.pak", "libcef.dll"))):
            return True
    return False


def _folders(folder: Path) -> list[Path]:
    try:
        return [p for p in folder.iterdir() if p.is_dir() and p.name[:1].isdigit()][:5]
    except OSError:
        return []


def arguments(kind: str, port: int, key_hash: str, profile: Path) -> list[str]:
    if kind == "other":
        return []
    given = [f"--proxy-server=http://127.0.0.1:{port}", f"--ignore-certificate-errors-spki-list={key_hash}", "--disable-quic"]
    if kind == "browser":
        given += [f"--user-data-dir={profile}", "--no-first-run", "--no-default-browser-check"]
    return given


def environment(base: dict[str, str], port: int, certificate: Path, bundle: Path) -> dict[str, str]:
    env = {k: v for k, v in base.items() if not k.upper().startswith(("_PYI", "_MEI", "WEBVIEW2_", "APPINSIGHTS_"))}
    proxy = f"http://127.0.0.1:{port}"
    env.update({"HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "ALL_PROXY": proxy, "NO_PROXY": "localhost,127.0.0.1,::1",
                "NODE_USE_ENV_PROXY": "1", "NODE_EXTRA_CA_CERTS": str(certificate), "PYINSTALLER_RESET_ENVIRONMENT": "1"})
    for name in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "PIP_CERT", "AWS_CA_BUNDLE"):
        env[name] = str(bundle)
    return env


def start(program: str, extra: list[str], port: int, key_hash: str, certificate: Path, bundle: Path,
          profile: Path) -> subprocess.Popen:
    kind = plan(program).kind
    if winapi.run_as_administrator_by_choice():
        raise CannotInspect("AppInsights is running as administrator, and a program it starts would get those rights too. "
                            "Close it and open it the normal way.")
    winapi.kernel32.SetDllDirectoryW(None)    # a packaged AppInsights would pass its own folder on
    try:
        return subprocess.Popen([program, *arguments(kind, port, key_hash, profile), *extra],
                                env=environment(dict(os.environ), port, certificate, bundle),
                                cwd=os.path.dirname(program), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, close_fds=True, creationflags=winapi.CREATE_NO_WINDOW)
    except OSError as exc:
        if getattr(exc, "winerror", 0) == 740:
            raise CannotInspect("This program needs administrator rights, and AppInsights doesn't start programs with those.")
        raise CannotInspect(f"Windows could not start it: {exc.strerror or exc}")


# ---------------------------------------------------------------- the separate browser windows

def close_browsers(folder: Path, patience: float = 5) -> bool:
    """Closes the browser windows that keep their data in this folder, and deletes it. A browser may want to ask something
    first, for instance about a download. Then it stays open, and its data is deleted at the next start."""
    winapi.close_windows(_working_in(folder))
    end = time.monotonic() + patience
    while not delete(folder):
        if time.monotonic() > end:
            return False
        time.sleep(0.1)
    return True


def delete(folder: Path) -> bool:
    """Everything or nothing: Windows doesn't let a folder be renamed while a browser has files open in it."""
    old = folder.with_name(folder.name + "-old")
    try:
        folder.rename(old)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    shutil.rmtree(old, ignore_errors=True)
    return True


def _working_in(folder: Path) -> set[int]:
    found = set()
    for process in psutil.process_iter(["name"]):
        if (process.info["name"] or "").lower() in BROWSERS:
            try:
                if any(str(folder) in argument for argument in process.cmdline()):
                    found.add(process.pid)
            except psutil.Error:
                pass
    return found
