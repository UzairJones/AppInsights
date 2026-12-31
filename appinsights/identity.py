"""Collects the details that identify this computer and its user, so they can be recognised in what apps send.

Everything here stays in memory. It is never written to disk and never leaves the computer.
"""
from __future__ import annotations

import locale
import logging
import os
import re
import socket
import subprocess
from dataclasses import dataclass

import psutil

from appinsights import winapi

log = logging.getLogger("appinsights.identity")

# How closely a detail points at one computer or person
PERSONAL, DEVICE, NETWORK, SYSTEM = "personal", "device", "network", "system"


@dataclass(frozen=True)
class Fact:
    id: str
    label: str
    value: str
    group: str
    why: str           # what someone can do with it
    hashed: bool = False   # apps commonly send a hash of it, so look for those too


JUNK = {"", "none", "unknown", "default string", "system serial number", "to be filled by o.e.m.", "not specified",
        "not applicable", "n/a", "0", "invalid", "chassis serial number", "base board serial number"}

SCRIPT = r"""
$p=Get-CimInstance Win32_ComputerSystemProduct; $b=Get-CimInstance Win32_BIOS; $m=Get-CimInstance Win32_BaseBoard
$c=Get-CimInstance Win32_ComputerSystem; $o=Get-CimInstance Win32_OperatingSystem
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
Add-Type -AssemblyName System.DirectoryServices.AccountManagement
$full=''; try { $full=(Get-LocalUser -SID $id.User).FullName } catch {}
[pscustomobject]@{
 uuid=$p.UUID; bios=$b.SerialNumber; board=$m.SerialNumber; model=$c.Model; maker=$c.Manufacturer
 disks=@(Get-CimInstance Win32_DiskDrive | ForEach-Object { "$($_.SerialNumber)".Trim() })
 gpus=@(Get-CimInstance Win32_VideoController | ForEach-Object { $_.Name })
 cpu=(Get-CimInstance Win32_Processor | Select-Object -First 1).Name
 product=$o.SerialNumber; build=$o.Version; os=$o.Caption; sid=$id.User.Value; fullname=$full; zone=[TimeZoneInfo]::Local.Id
} | ConvertTo-Json -Compress
"""


def _usable(value: object, shortest: int = 4) -> str | None:
    text = " ".join(str(value or "").split()).rstrip(".")
    if text.lower() in JUNK or len(text) < shortest or len(set(text) - set("-0 fF")) == 0:
        return None
    return text


def _registry(path: str, name: str) -> str | None:
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            return str(winreg.QueryValueEx(key, name)[0])
    except OSError:
        return None


def _wifi_name() -> str | None:
    try:
        netsh = os.path.join(winapi.system_folder(), "netsh.exe")
        text = subprocess.run([netsh, "wlan", "show", "interfaces"], capture_output=True, timeout=10, env=winapi.clean_environment(),
                              creationflags=winapi.CREATE_NO_WINDOW).stdout.decode("mbcs", "replace")
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = re.search(r"^\s*SSID\s*:\s*(.+?)\s*$", text, re.M)
    return match.group(1) if match else None


def collect(time_zone: str | None = None) -> list[Fact]:
    """time_zone is the internet-style name (Africa/Johannesburg), which only the window's browser engine knows."""
    try:
        found = winapi.powershell(SCRIPT) or {}
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
        log.exception("reading the hardware details failed")
        found = {}
    facts: list[Fact] = []

    def add(id_, label, value, group, why, hashed=False, shortest=4):
        text = _usable(value, shortest)
        if text and all(fact.value.lower() != text.lower() for fact in facts):
            facts.append(Fact(id_, label, text, group, why, hashed))

    add("full_name", "Your full name", found.get("fullname"), PERSONAL, "Names you directly.")
    add("user_name", "Windows user name", os.environ.get("USERNAME"), PERSONAL, "Often your real name.", True, 3)
    add("computer_name", "Computer name", os.environ.get("COMPUTERNAME") or socket.gethostname(), PERSONAL,
        "The same everywhere this computer connects.", True, 3)
    add("sid", "Windows account ID (SID)", found.get("sid"), DEVICE, "Unique to your account on this computer.", True)

    add("machine_guid", "Windows machine ID", _registry(r"SOFTWARE\Microsoft\Cryptography", "MachineGuid"), DEVICE,
        "Unique to this Windows installation. The usual way to recognise a computer.", True)
    add("system_uuid", "Hardware ID (UUID)", found.get("uuid"), DEVICE,
        "Set in the factory. Stays the same if Windows is reinstalled.", True)
    add("bios_serial", "Computer serial number", found.get("bios"), DEVICE,
        "Set in the factory. Ties the computer to its purchase and warranty.", True)
    add("board_serial", "Motherboard serial number", found.get("board"), DEVICE, "Set in the factory.", True)
    for number, serial in enumerate(found.get("disks") or [], 1):
        add(f"disk_serial_{number}", f"Disk {number} serial number", serial, DEVICE, "Set in the factory.", True)
    add("product_id", "Windows product ID", found.get("product"), DEVICE, "Comes from your Windows licence.", True)

    number = 0
    for name, addresses in psutil.net_if_addrs().items():
        for address in addresses:
            if address.family == psutil.AF_LINK and re.fullmatch(r"([0-9A-F]{2}-){5}[0-9A-F]{2}", address.address.upper()):
                if address.address.upper() != "00-00-00-00-00-00":
                    number += 1
                    add(f"mac_{number}", f"Network card address (MAC): {name}", address.address.upper(), DEVICE,
                        "Unique to the network card.", True)
    number = 0
    for name, addresses in psutil.net_if_addrs().items():
        for address in addresses:
            plain = address.address.split("%")[0]
            if address.family in (socket.AF_INET, socket.AF_INET6) and not re.match(r"(127\.|169\.254\.|::1$|fe80)", plain):
                number += 1
                add(f"ip_{number}", f"Network address (IP): {name}", plain, NETWORK,
                    "Where this computer is on your network.")
    add("wifi", "Wi-Fi network name", _wifi_name(), NETWORK, "Wi-Fi names can be looked up to find where you are.", False, 3)

    add("model", "Computer model", found.get("model"), SYSTEM, "Helps to tell your computer apart from others.")
    add("cpu", "Processor", found.get("cpu"), SYSTEM, "Helps to tell your computer apart from others.")
    for number, name in enumerate(found.get("gpus") or [], 1):
        add(f"gpu_{number}", "Graphics card", name, SYSTEM, "Helps to tell your computer apart from others.")
    add("os_build", "Exact Windows version", found.get("build"), SYSTEM, "Shows which security updates are installed.")
    add("time_zone", "Time zone", found.get("zone"), SYSTEM, "A rough idea of where you are.")
    add("time_zone_name", "Time zone (internet name)", time_zone, SYSTEM, "A rough idea of where you are.")
    language = locale.windows_locale.get(winapi.kernel32.GetUserDefaultUILanguage(), "")
    if language:
        facts.append(Fact("language", "Language", language.replace("_", "-"), SYSTEM, "A rough idea of where you are."))
    return facts
