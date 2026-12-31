# PyInstaller recipe for the Windows app. Run it through packaging\build.ps1.
import shutil
import sys
from importlib.metadata import files, packages_distributions
from pathlib import Path

from PyInstaller.utils.win32.versioninfo import (
    FixedFileInfo, StringFileInfo, StringStruct, StringTable, VarFileInfo, VarStruct, VSVersionInfo)

ROOT = Path(SPECPATH).parent
ICON = str(ROOT / "appinsights" / "appinsights.ico")
sys.path.insert(0, str(ROOT))
from appinsights import __version__  # noqa: E402

numbers = tuple(int(part) for part in __version__.split(".")) + (0,)
strings = {"CompanyName": "Uzair Jones", "FileDescription": "AppInsights", "FileVersion": __version__,
           "InternalName": "AppInsights", "OriginalFilename": "AppInsights.exe", "ProductName": "AppInsights",
           "ProductVersion": __version__}
version = VSVersionInfo(
    ffi=FixedFileInfo(filevers=numbers, prodvers=numbers),
    kids=[StringFileInfo([StringTable("040904B0", [StringStruct(k, v) for k, v in strings.items()])]),
          VarFileInfo([VarStruct("Translation", [1033, 1200])])])

analysis = Analysis(
    [str(ROOT / "packaging" / "entry.py")], pathex=[str(ROOT)],
    datas=[(str(ROOT / "appinsights" / "web"), "appinsights/web"), (ICON, "appinsights")],
    excludes=["tkinter", "pytest", "playwright", "PyQt5", "PyQt6", "PySide2", "PySide6", "qtpy", "gi", "cefpython3"])
# Whoever passes on the app has to pass on its licence too, and those of Python and the packages in it
licences = [("AppInsights", ROOT / "LICENSE"), ("AppInsights", ROOT / "NOTICE"),
            ("Python", Path(sys.base_prefix) / "LICENSE.txt"), ("Microsoft WebView2", ROOT / "packaging" / "webview2-license.txt")]
owners = packages_distributions()
for package in sorted({owner for module, *_ in analysis.pure for owner in owners.get(module.split(".")[0], [])}):
    licences += [(package, file.locate()) for file in files(package) if file.name.upper().startswith("LICENSE")]
analysis.datas += [(f"licences/{package}/{Path(file).name}", str(file), "DATA") for package, file in licences]
exe = EXE(PYZ(analysis.pure), analysis.scripts, [], exclude_binaries=True, name="AppInsights", console=False,
          upx=False,      # packed programs trip virus scanners
          icon=ICON, version=version)
COLLECT(exe, analysis.binaries, analysis.datas, name="AppInsights", upx=False)
# .NET reads its settings next to the program, and PyInstaller puts every other file in a folder below it
shutil.copy(ROOT / "packaging" / "AppInsights.exe.config", Path(DISTPATH) / "AppInsights")
