"""The Windows calls AppInsights needs that Python has no module for."""
from __future__ import annotations

import contextlib
import ctypes
import ipaddress
import json
import os
import string
import struct
import subprocess
import threading
import uuid
import zlib
from ctypes import wintypes

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
user32 = ctypes.WinDLL("user32", use_last_error=True)
gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)
ole32 = ctypes.WinDLL("ole32")
version_dll = ctypes.WinDLL("version", use_last_error=True)

CREATE_NO_WINDOW = 0x08000000
INVALID_HANDLE = ctypes.c_void_p(-1).value

kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.GetCurrentProcess.restype = wintypes.HANDLE
kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                 wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
kernel32.CreateFileW.restype = wintypes.HANDLE
kernel32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                                ctypes.POINTER(wintypes.DWORD)]
advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                         ctypes.POINTER(wintypes.DWORD)]


# ---------------------------------------------------------------- Windows' own folders and programs

kernel32.GetSystemDirectoryW.argtypes = kernel32.GetSystemWindowsDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]


def _ask_folder(question) -> str:
    folder = ctypes.create_unicode_buffer(260)
    if not 0 < question(folder, 260) < 260:
        raise ctypes.WinError(ctypes.get_last_error())
    return folder.value


def system_folder() -> str:
    """Asked of Windows, because any program can change the user's SystemRoot variable."""
    return _ask_folder(kernel32.GetSystemDirectoryW)


def windows_folder() -> str:
    return _ask_folder(kernel32.GetSystemWindowsDirectoryW)


def clean_environment() -> dict[str, str]:
    """For Windows' own programs. The user's variables also reach the measuring helper, which runs as administrator, and
    some of them make a program load any file they name (COR_PROFILER_PATH, PSModulePath). So nothing that could name a
    program or a folder with programs is passed on, only where to keep temporary files and personal settings."""
    windows, system = windows_folder(), system_folder()
    kept = {name: os.environ[name] for name in ("TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "USERNAME", "USERDOMAIN",
                                                "COMPUTERNAME") if name in os.environ}
    return {**kept, "SystemRoot": windows, "windir": windows, "SystemDrive": windows[:2], "PATHEXT": ".COM;.EXE",
            "ComSpec": os.path.join(system, "cmd.exe"), "PATH": ";".join((system, windows, os.path.join(system, "Wbem"))),
            # Without this, PowerShell looks for commands in the user's Documents folder first
            "PSModulePath": os.path.join(system, r"WindowsPowerShell\v1.0\Modules")}


# ---------------------------------------------------------------- PowerShell

def powershell(script: str, stdin: object = None, timeout: float = 60):
    """Run a fixed script and return the JSON it prints. Values go in through stdin, never into the script."""
    exe = os.path.join(system_folder(), r"WindowsPowerShell\v1.0\powershell.exe")
    prefix = ("$ErrorActionPreference='SilentlyContinue';$ProgressPreference='SilentlyContinue';"
              "$u=New-Object System.Text.UTF8Encoding $false;[Console]::InputEncoding=$u;[Console]::OutputEncoding=$u;")
    done = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                           prefix + script],
                          input=json.dumps(stdin).encode() if stdin is not None else b"",
                          capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW, env=clean_environment(),
                          cwd=system_folder())
    text = done.stdout.decode("utf-8", "replace").strip().lstrip("\ufeff")
    if not text and done.returncode:
        raise RuntimeError("PowerShell: " + done.stderr.decode("utf-8", "replace").strip()[:500])
    return json.loads(text) if text else None


# ---------------------------------------------------------------- processes and folders

def _token_number(process: int, question: int) -> int | None:
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(process, 0x0008, ctypes.byref(token)):  # TOKEN_QUERY
        return None
    try:
        value, size = wintypes.DWORD(), wintypes.DWORD()
        return value.value if advapi32.GetTokenInformation(token, question, ctypes.byref(value), 4, ctypes.byref(size)) else None
    finally:
        kernel32.CloseHandle(token)


def is_elevated(pid: int | None = None) -> bool | None:
    """Whether a process has administrator rights. None if Windows won't say, which it doesn't for system processes."""
    handle = kernel32.OpenProcess(0x1000, False, os.getpid() if pid is None else pid)  # QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        elevated = _token_number(handle, 20)      # TokenElevation
        return None if elevated is None else bool(elevated)
    finally:
        kernel32.CloseHandle(handle)


def run_as_administrator_by_choice() -> bool:
    """Whether this program got administrator rights that the user's other programs don't have. Without User Account
    Control everything has them, and then there is nothing to choose."""
    return _token_number(kernel32.GetCurrentProcess(), 18) == 2      # TokenElevationType, Full


def process_path(pid: int) -> str | None:
    handle = kernel32.OpenProcess(0x1000, False, pid)
    if not handle:
        return None
    try:
        size = wintypes.DWORD(32768)
        buffer = ctypes.create_unicode_buffer(size.value)
        return buffer.value if kernel32.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size)) else None
    finally:
        kernel32.CloseHandle(handle)


kernel32.QueryDosDeviceW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]


def drive_path(path: str) -> str | None:
    """\\Device\\HarddiskVolume3\\Windows\\x.exe -> C:\\Windows\\x.exe"""
    buffer = ctypes.create_unicode_buffer(1024)
    for letter in string.ascii_uppercase:
        if kernel32.QueryDosDeviceW(letter + ":", buffer, 1024) and path.lower().startswith(buffer.value.lower() + "\\"):
            return letter + ":" + path[len(buffer.value):]
    return None


def documents_folder() -> str:
    """Where the user keeps documents, which may be inside OneDrive."""
    found, documents = ctypes.c_wchar_p(), uuid.UUID("fdd39ad0-238f-46af-adb4-6c85480369c7").bytes_le
    try:
        if shell32.SHGetKnownFolderPath(documents, 0, None, ctypes.byref(found)) == 0 and found.value:
            return found.value
        return os.path.expanduser("~")
    finally:
        ole32.CoTaskMemFree(found)


def folder_writable(folder: str) -> bool | None:
    """Whether this user could add a file to the folder. Only asks for the permission; nothing is written."""
    handle = kernel32.CreateFileW(folder, 0x0002, 0x7, None, 3, 0x02000000, None)  # FILE_ADD_FILE, BACKUP_SEMANTICS
    if handle == INVALID_HANDLE or handle is None:
        return False if ctypes.get_last_error() == 5 else None
    kernel32.CloseHandle(handle)
    return True


# ---------------------------------------------------------------- version details of a program file

version_dll.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
version_dll.GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
version_dll.VerQueryValueW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p),
                                       ctypes.POINTER(wintypes.UINT)]


def version_details(path: str) -> dict[str, str]:
    size = version_dll.GetFileVersionInfoSizeW(path, None)
    if not size:
        return {}
    data = ctypes.create_string_buffer(size)
    if not version_dll.GetFileVersionInfoW(path, 0, size, data):
        return {}
    pointer, length = ctypes.c_void_p(), wintypes.UINT()

    def query(name: str) -> bytes | None:
        if version_dll.VerQueryValueW(data, name, ctypes.byref(pointer), ctypes.byref(length)) and length.value:
            return pointer.value
        return None

    tables = ["040904B0", "040904E4", "000004B0"]
    address = query(r"\VarFileInfo\Translation")
    if address:
        language, codepage = struct.unpack("<HH", ctypes.string_at(address, 4))
        tables.insert(0, f"{language:04X}{codepage:04X}")
    details = {}
    for field in ("FileDescription", "ProductName", "CompanyName", "ProductVersion", "FileVersion"):
        for table in tables:
            address = query(rf"\StringFileInfo\{table}\{field}")
            if address:
                text = ctypes.wstring_at(address, length.value).split("\0")[0].strip()
                if text:
                    details[field] = text
                    break
    return details


# ---------------------------------------------------------------- names Windows has already looked up

def looked_up_names() -> dict[str, list[str]]:
    """Address -> the names that programs on this computer looked up for it. No lookup leaves the computer.
    Recent versions of Windows 11 only show the list to administrators."""
    rows = powershell('Import-Module "$PSHOME\\Modules\\DnsClient\\DnsClient.psd1";'
                      'ConvertTo-Json -Compress @(Get-DnsClientCache | Select-Object Entry,Data)') or []
    asked, addresses = {}, {}       # an alias -> the names that lead to it, and an address -> the names that end at it
    for row in rows:
        name, data = (str(row.get(part) or "").lower().rstrip(".") for part in ("Entry", "Data"))
        try:
            addresses.setdefault(str(ipaddress.ip_address(data)), set()).add(name)
        except ValueError:
            if data and data != name:
                asked.setdefault(data, set()).add(name)

    def origins(name: str, passed: frozenset = frozenset()) -> set[str]:
        """The program asked for www.example.com, not for the server it turned out to be an alias of."""
        before = asked.get(name, set()) - passed - {name}
        return set().union(*(origins(other, passed | {name}) for other in before)) if before else {name}

    return {address: sorted(set().union(*map(origins, names))) for address, names in addresses.items()}


# ---------------------------------------------------------------- icons

class _IconInfo(ctypes.Structure):
    _fields_ = [("icon", wintypes.BOOL), ("x", wintypes.DWORD), ("y", wintypes.DWORD),
                ("mask", wintypes.HBITMAP), ("color", wintypes.HBITMAP)]


class _BitmapHeader(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("width", wintypes.LONG), ("height", wintypes.LONG),
                ("planes", wintypes.WORD), ("bits", wintypes.WORD), ("compression", wintypes.DWORD),
                ("image_size", wintypes.DWORD), ("xppm", wintypes.LONG), ("yppm", wintypes.LONG),
                ("used", wintypes.DWORD), ("important", wintypes.DWORD)]


user32.PrivateExtractIconsW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                        ctypes.POINTER(wintypes.HICON), ctypes.POINTER(wintypes.UINT),
                                        wintypes.UINT, wintypes.UINT]
user32.GetIconInfo.argtypes = [wintypes.HICON, ctypes.POINTER(_IconInfo)]
user32.DestroyIcon.argtypes = [wintypes.HICON]
user32.GetDC.argtypes = [wintypes.HWND]
user32.GetDC.restype = wintypes.HDC
user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
gdi32.GetDIBits.argtypes = [wintypes.HDC, wintypes.HBITMAP, wintypes.UINT, wintypes.UINT, ctypes.c_void_p,
                            ctypes.c_void_p, wintypes.UINT]
gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]


def png(width: int, height: int, rgba: bytes) -> bytes:
    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

    rows = b"".join(b"\0" + rgba[y * width * 4:(y + 1) * width * 4] for y in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def icon_png(path: str, size: int = 96) -> bytes | None:
    """The program's own icon, or None if it has none. Asked for in one size, because the usual one depends on the screen."""
    icon, number = wintypes.HICON(), wintypes.UINT()
    if user32.PrivateExtractIconsW(path, 0, size, size, ctypes.byref(icon), ctypes.byref(number), 1, 0) != 1 or not icon:
        return None
    info, dc = _IconInfo(), None
    try:
        if not user32.GetIconInfo(icon, ctypes.byref(info)) or not info.color:
            return None
        header = _BitmapHeader(size=40, width=size, height=-size, planes=1, bits=32)
        pixels = ctypes.create_string_buffer(size * size * 4)
        dc = user32.GetDC(None)
        if not gdi32.GetDIBits(dc, info.color, 0, size, pixels, ctypes.byref(header), 0):
            return None
        data = bytearray(pixels.raw)
        data[0::4], data[2::4] = data[2::4], data[0::4]  # BGRA to RGBA
        if not any(data[3::4]):
            data[3::4] = b"\xff" * (size * size)
        return png(size, size, bytes(data))
    finally:
        if dc:
            user32.ReleaseDC(None, dc)
        for bitmap in (info.color, info.mask):
            if bitmap:
                gdi32.DeleteObject(bitmap)
        user32.DestroyIcon(icon)


# ---------------------------------------------------------------- windows

_VisitWindow = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
user32.EnumWindows.argtypes = [_VisitWindow, wintypes.LPARAM]
user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
user32.GetWindowTextW.argtypes = user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user32.SetWindowPos.argtypes = [wintypes.HWND, wintypes.HWND] + [ctypes.c_int] * 4 + [wintypes.UINT]
user32.IsWindowVisible.argtypes = user32.SetForegroundWindow.argtypes = [wintypes.HWND]
user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]


def _windows() -> list[tuple[int, int, str, str]]:
    """(window, process id, kind, title) of every window."""
    found = []

    def visit(window, _):
        title, kind, owner = ctypes.create_unicode_buffer(128), ctypes.create_unicode_buffer(128), wintypes.DWORD()
        user32.GetWindowTextW(window, title, 128)
        user32.GetClassNameW(window, kind, 128)
        user32.GetWindowThreadProcessId(window, ctypes.byref(owner))
        found.append((window, owner.value, kind.value, title.value))
        return True

    user32.EnumWindows(_VisitWindow(visit), 0)
    return found


def find_window(title: str, pid: int | None = None) -> int | None:
    """An AppInsights window. A folder of the same name open in Explorer has the same title, so the kind counts too."""
    return next((window for window, owner, kind, text in _windows()
                 if text == title and kind.startswith("WindowsForms") and pid in (None, owner)), None)


def close_windows(pids: set[int]) -> None:
    """Like clicking the X of each of their windows, so the programs can still ask something first."""
    for window, owner, _, _ in _windows():
        if owner in pids and user32.IsWindowVisible(window):
            user32.PostMessageW(window, 0x0010, 0, 0)      # WM_CLOSE


@contextlib.contextmanager
def questions_in_front():
    """Windows opens some of its questions behind the window that caused them, where nobody sees them."""
    done, moved = threading.Event(), set()

    def watch():
        while not done.wait(0.1):
            for window, owner, kind, _ in _windows():
                if owner == os.getpid() and kind == "#32770" and window not in moved and user32.IsWindowVisible(window):
                    user32.SetWindowPos(window, -1, 0, 0, 0, 0, 0x0001 | 0x0002)      # TOPMOST, without moving or resizing
                    user32.SetForegroundWindow(window)
                    moved.add(window)

    threading.Thread(target=watch, daemon=True).start()
    try:
        yield
    finally:
        done.set()


# ---------------------------------------------------------------- starting something as administrator

class _ExecuteInfo(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("mask", wintypes.ULONG), ("hwnd", wintypes.HWND), ("verb", wintypes.LPCWSTR),
                ("file", wintypes.LPCWSTR), ("parameters", wintypes.LPCWSTR), ("directory", wintypes.LPCWSTR),
                ("show", ctypes.c_int), ("instance", wintypes.HINSTANCE), ("id_list", ctypes.c_void_p),
                ("class_name", wintypes.LPCWSTR), ("class_key", wintypes.HKEY), ("hot_key", wintypes.DWORD),
                ("icon", wintypes.HANDLE), ("process", wintypes.HANDLE)]


def run_as_administrator(program: str, arguments: list[str], directory: str, window: int | None = None) -> bool:
    """Windows asks the user first. False if they say no. Without a window to belong to, the question can open as a
    flashing button on the taskbar instead of in front."""
    info = _ExecuteInfo(size=ctypes.sizeof(_ExecuteInfo), mask=0x100, hwnd=window, verb="runas", file=program,  # NOASYNC
                        parameters=subprocess.list2cmdline(arguments), directory=directory, show=0)
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(_ExecuteInfo)]
    if shell32.ShellExecuteExW(ctypes.byref(info)):
        return True
    if ctypes.get_last_error() == 1223:  # ERROR_CANCELLED
        return False
    raise ctypes.WinError(ctypes.get_last_error())
