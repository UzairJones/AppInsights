"""What Windows knows about programs: who signed them, what is installed, and what starts by itself."""
from __future__ import annotations

import os
import re
import winreg
from dataclasses import asdict, dataclass

from appinsights import winapi

SIGNATURES = r"""
$paths=[Console]::In.ReadToEnd() | ConvertFrom-Json
ConvertTo-Json -Compress @($paths | ForEach-Object {
  $s=Get-AuthenticodeSignature -LiteralPath $_; $c=$s.SignerCertificate
  [pscustomobject]@{path=$_; status="$($s.Status)"; windows=[bool]$s.IsOSBinary
    signer=if($c){$c.GetNameInfo('SimpleName',$false)}; issuer=if($c){$c.GetNameInfo('SimpleName',$true)};
    expires=if($c){$c.NotAfter.ToString('yyyy-MM-dd')}; timestamped=[bool]$s.TimeStamperCertificate}
})
"""

STORE_APPS = r"""
$names=@{}; Get-StartApps | ForEach-Object { $names[($_.AppID -split '!')[0]]=$_.Name }
ConvertTo-Json -Compress @(Get-AppxPackage | Where-Object { -not $_.IsFramework -and $_.InstallLocation -and $names[$_.PackageFamilyName] } |
  ForEach-Object { [pscustomobject]@{name=$names[$_.PackageFamilyName]; version="$($_.Version)"; folder=$_.InstallLocation
    publisher=($_.Publisher -replace '^CN="?([^",]+).*','$1'); id=$_.PackageFamilyName; system=("$($_.SignatureKind)" -eq 'System')} })
"""


def file_stamp(path: str) -> str | None:
    try:
        info = os.stat(path)
    except OSError:
        return None
    return f"{info.st_mtime_ns}:{info.st_size}"


def check_signatures(paths: list[str]) -> dict[str, dict]:
    results = winapi.powershell(SIGNATURES, paths, timeout=120) or []
    return {item["path"]: item for item in results if item.get("path")}


# ---------------------------------------------------------------- installed programs

@dataclass
class Installed:
    id: str
    name: str
    publisher: str
    version: str
    folder: str
    program: str       # its main .exe, if Windows knows it
    date: str
    size: int          # bytes, 0 if unknown
    source: str        # "Desktop" or "Microsoft Store"

    def as_dict(self) -> dict:
        return asdict(self)


UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
PLACES = [(winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY), (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY),
          (winreg.HKEY_CURRENT_USER, 0)]


def _values(key) -> dict[str, object]:
    values, index = {}, 0
    while True:
        try:
            name, value, _ = winreg.EnumValue(key, index)
        except OSError:
            return values
        values[name] = value
        index += 1


def desktop_programs() -> list[Installed]:
    found: dict[tuple[str, str], Installed] = {}
    for root, view in PLACES:
        try:
            top = winreg.OpenKey(root, UNINSTALL, 0, winreg.KEY_READ | view)
        except OSError:
            continue
        with top:
            index = 0
            while True:
                try:
                    name = winreg.EnumKey(top, index)
                except OSError:
                    break
                index += 1
                try:
                    with winreg.OpenKey(top, name) as key:
                        item = _values(key)
                except OSError:
                    continue
                title = str(item.get("DisplayName") or "").strip()
                if not title or item.get("SystemComponent") == 1 or item.get("ParentKeyName"):
                    continue
                icon = os.path.expandvars(str(item.get("DisplayIcon") or "")).rsplit(",", 1)[0].strip().strip('"')
                folder = os.path.expandvars(str(item.get("InstallLocation") or "")).strip().strip('"').rstrip("\\")
                is_program = icon.lower().endswith(".exe") and not re.search(r"unins|setup|install", os.path.basename(icon), re.I)
                date = str(item.get("InstallDate") or "")
                size = item.get("EstimatedSize")
                entry = Installed(
                    id=f"installed:{name}", name=title, publisher=str(item.get("Publisher") or "").strip(),
                    version=str(item.get("DisplayVersion") or "").strip(), folder=folder,
                    program=icon if is_program else "", source="Desktop",
                    date=f"{date[:4]}-{date[4:6]}-{date[6:8]}" if re.fullmatch(r"\d{8}", date) else "",
                    size=size * 1024 if isinstance(size, int) else 0)
                found.setdefault((title.lower(), entry.version), entry)
    return list(found.values())


def store_programs() -> list[Installed]:
    return [Installed(id=f"store:{item['id']}", name=item["name"], publisher=item["publisher"], version=item["version"],
                      folder=item["folder"], program="", date="", size=0, source="Microsoft Store")
            for item in winapi.powershell(STORE_APPS) or []]


def belongs_to(path: str, installed: list[Installed]) -> Installed | None:
    """Which installed program a running file is part of. The deepest matching folder wins."""
    low, best, depth = path.lower(), None, 0
    for item in installed:
        for folder in (item.folder, os.path.dirname(item.program)):
            folder = folder.lower().rstrip("\\")
            if folder.count("\\") >= 2 and low.startswith(folder + "\\") and len(folder) > depth:
                best, depth = item, len(folder)
    return best


# ---------------------------------------------------------------- what starts by itself

RUN = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"


def startup_commands() -> list[tuple[str, str]]:
    """(command in lower case, how it is started) for sign-in entries. Services are handled by the monitor."""
    commands = []
    for root, view in PLACES:
        try:
            with winreg.OpenKey(root, RUN, 0, winreg.KEY_READ | view) as key:
                commands += [(os.path.expandvars(str(value)).lower(), "when you sign in") for value in _values(key).values()]
        except OSError:
            pass
    return commands
