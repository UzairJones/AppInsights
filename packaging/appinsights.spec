# PyInstaller recipe for the Windows app. Run it through packaging\build.ps1.
import sys
from pathlib import Path

from PyInstaller.utils.win32.versioninfo import (
    FixedFileInfo, StringFileInfo, StringStruct, StringTable, VarFileInfo, VarStruct, VSVersionInfo)

ROOT = Path(SPECPATH).parent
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
    datas=[(str(ROOT / "appinsights" / "web"), "appinsights/web")],
    excludes=["tkinter", "pytest", "playwright", "PyQt5", "PyQt6", "PySide2", "PySide6", "qtpy", "gi", "cefpython3"])
exe = EXE(PYZ(analysis.pure), analysis.scripts, [], exclude_binaries=True, name="AppInsights", console=False,
          upx=False,      # packed programs trip virus scanners
          icon=str(ROOT / "packaging" / "appinsights.ico"), version=version)
COLLECT(exe, analysis.binaries, analysis.datas, name="AppInsights", upx=False)
