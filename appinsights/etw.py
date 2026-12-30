"""Reads Windows' own network, DNS and program-start events (Event Tracing for Windows). Starting a session needs
administrator rights.

Windows reports each send and receive with the program it belongs to, so nothing is sniffed off the wire, and
contents are never seen: only sizes, addresses and looked-up names.
"""
from __future__ import annotations

import ctypes
import socket
import struct
import uuid
from ctypes import wintypes

SESSION = "AppInsights-Network"
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)


class GUID(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_ubyte * 16)]

    @classmethod
    def of(cls, text: str) -> "GUID":
        return cls.from_buffer_copy(uuid.UUID(text).bytes_le)


NETWORK = "7dd42a49-5329-4832-8dfd-43d979153a88"   # Microsoft-Windows-Kernel-Network
DNS = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d"       # Microsoft-Windows-DNS-Client
PROCESS = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716"   # Microsoft-Windows-Kernel-Process
NETWORK_BYTES, DNS_BYTES, PROCESS_BYTES = (uuid.UUID(provider).bytes_le for provider in (NETWORK, DNS, PROCESS))

# Event number -> (protocol, IPv6, sent)
NETWORK_EVENTS = {10: ("tcp", False, True), 11: ("tcp", False, False), 26: ("tcp", True, True), 27: ("tcp", True, False),
                  42: ("udp", False, True), 43: ("udp", False, False), 58: ("udp", True, True), 59: ("udp", True, False)}
DNS_ANSWERED = 3008
PROGRAM_STARTED = 1


class _Properties(ctypes.Structure):
    _fields_ = [("BufferSize", wintypes.ULONG), ("ProviderId", wintypes.ULONG), ("HistoricalContext", ctypes.c_uint64),
                ("TimeStamp", ctypes.c_int64), ("Guid", GUID), ("ClientContext", wintypes.ULONG), ("Flags", wintypes.ULONG),
                ("BufferKB", wintypes.ULONG), ("MinimumBuffers", wintypes.ULONG), ("MaximumBuffers", wintypes.ULONG),
                ("MaximumFileSize", wintypes.ULONG), ("LogFileMode", wintypes.ULONG), ("FlushTimer", wintypes.ULONG),
                ("EnableFlags", wintypes.ULONG), ("AgeLimit", wintypes.LONG), ("NumberOfBuffers", wintypes.ULONG),
                ("FreeBuffers", wintypes.ULONG), ("EventsLost", wintypes.ULONG), ("BuffersWritten", wintypes.ULONG),
                ("LogBuffersLost", wintypes.ULONG), ("RealTimeBuffersLost", wintypes.ULONG),
                ("LoggerThreadId", wintypes.HANDLE), ("LogFileNameOffset", wintypes.ULONG),
                ("LoggerNameOffset", wintypes.ULONG)]


class _PropertiesWithName(ctypes.Structure):
    _fields_ = [("p", _Properties), ("name", ctypes.c_wchar * 256)]


class _EventRecord(ctypes.Structure):
    _fields_ = [("Size", wintypes.USHORT), ("HeaderType", wintypes.USHORT), ("Flags", wintypes.USHORT),
                ("EventProperty", wintypes.USHORT), ("ThreadId", wintypes.ULONG), ("ProcessId", wintypes.ULONG),
                ("TimeStamp", ctypes.c_int64), ("ProviderId", GUID), ("Id", wintypes.USHORT), ("Version", ctypes.c_ubyte),
                ("Channel", ctypes.c_ubyte), ("Level", ctypes.c_ubyte), ("Opcode", ctypes.c_ubyte), ("Task", wintypes.USHORT),
                ("Keyword", ctypes.c_uint64), ("KernelTime", wintypes.ULONG), ("UserTime", wintypes.ULONG),
                ("ActivityId", GUID), ("BufferContext", wintypes.ULONG), ("ExtendedDataCount", wintypes.USHORT),
                ("UserDataLength", wintypes.USHORT), ("ExtendedData", ctypes.c_void_p), ("UserData", ctypes.c_void_p),
                ("UserContext", ctypes.c_void_p)]


_Callback = ctypes.WINFUNCTYPE(None, ctypes.POINTER(_EventRecord))


class _Logfile(ctypes.Structure):
    _fields_ = [("LogFileName", wintypes.LPWSTR), ("LoggerName", wintypes.LPWSTR), ("CurrentTime", ctypes.c_int64),
                ("BuffersRead", wintypes.ULONG), ("ProcessTraceMode", wintypes.ULONG),
                ("CurrentEvent", ctypes.c_uint64 * 11), ("LogfileHeader", ctypes.c_uint64 * 35),
                ("BufferCallback", ctypes.c_void_p), ("BufferSize", wintypes.ULONG), ("Filled", wintypes.ULONG),
                ("EventsLost", wintypes.ULONG), ("EventRecordCallback", _Callback), ("IsKernelTrace", wintypes.ULONG),
                ("Context", ctypes.c_void_p)]


assert (ctypes.sizeof(_Properties), ctypes.sizeof(_EventRecord), ctypes.sizeof(_Logfile)) == (120, 112, 448)

advapi32.StartTraceW.argtypes = [ctypes.POINTER(ctypes.c_uint64), wintypes.LPCWSTR, ctypes.POINTER(_PropertiesWithName)]
advapi32.ControlTraceW.argtypes = [ctypes.c_uint64, wintypes.LPCWSTR, ctypes.POINTER(_PropertiesWithName), wintypes.ULONG]
advapi32.EnableTraceEx2.argtypes = [ctypes.c_uint64, ctypes.POINTER(GUID), wintypes.ULONG, ctypes.c_ubyte, ctypes.c_uint64,
                                    ctypes.c_uint64, wintypes.ULONG, ctypes.c_void_p]
advapi32.OpenTraceW.argtypes = [ctypes.POINTER(_Logfile)]
advapi32.OpenTraceW.restype = ctypes.c_uint64
advapi32.ProcessTrace.argtypes = [ctypes.POINTER(ctypes.c_uint64), wintypes.ULONG, ctypes.c_void_p, ctypes.c_void_p]
advapi32.CloseTrace.argtypes = [ctypes.c_uint64]


def _properties() -> _PropertiesWithName:
    block = _PropertiesWithName()
    block.p.BufferSize = ctypes.sizeof(block)
    block.p.Flags = 0x00020000            # WNODE_FLAG_TRACED_GUID
    block.p.ClientContext = 1
    block.p.BufferKB, block.p.MinimumBuffers, block.p.MaximumBuffers = 128, 16, 128     # room for a fast download
    block.p.LogFileMode = 0x00000100      # EVENT_TRACE_REAL_TIME_MODE
    block.p.FlushTimer = 1
    block.p.LoggerNameOffset = _PropertiesWithName.name.offset
    return block


def stop_session(handle: int = 0) -> None:
    """With a handle only that session ends, not one that a newer helper has started since."""
    advapi32.ControlTraceW(handle, None if handle else SESSION, ctypes.byref(_properties()), 1)   # EVENT_TRACE_CONTROL_STOP


def events_lost(handle: int) -> int:
    """Events that Windows dropped because they came faster than they were read."""
    now = _properties()
    error = advapi32.ControlTraceW(handle, None, ctypes.byref(now), 0)    # EVENT_TRACE_CONTROL_QUERY
    return 0 if error else now.p.EventsLost + now.p.RealTimeBuffersLost


def start_session() -> int:
    stop_session()   # left over if the last run was killed
    handle = ctypes.c_uint64()
    error = advapi32.StartTraceW(ctypes.byref(handle), SESSION, ctypes.byref(_properties()))
    if error:
        raise ctypes.WinError(error)
    # Network: 0x10 IPv4, 0x20 IPv6. DNS: 0 is everything. Process: 0x10 starting and ending
    for provider, keywords in ((NETWORK, 0x30), (DNS, 0), (PROCESS, 0x10)):
        error = advapi32.EnableTraceEx2(handle, ctypes.byref(GUID.of(provider)), 1, 4, keywords, 0, 0, None)
        if error:
            stop_session(handle.value)
            raise ctypes.WinError(error)
    return handle.value


def read_events(handler, file: str | None = None) -> None:
    """Calls handler(provider bytes, event number, process id, data) until the session stops, or the file ends."""
    problems: list[BaseException] = []

    def receive(pointer):
        try:
            record = pointer.contents
            data = ctypes.string_at(record.UserData, record.UserDataLength) if record.UserDataLength else b""
            handler(bytes(record.ProviderId.bytes), record.Id, record.ProcessId, data)
        except Exception as exc:   # must not escape into Windows
            if not problems:
                problems.append(exc)

    callback = _Callback(receive)
    log = _Logfile(ProcessTraceMode=0x10000000 | (0 if file else 0x100), EventRecordCallback=callback)  # EVENT_RECORD, REAL_TIME
    if file:
        log.LogFileName = file
    else:
        log.LoggerName = SESSION
    trace = ctypes.c_uint64(advapi32.OpenTraceW(ctypes.byref(log)))
    if trace.value == 0xFFFFFFFFFFFFFFFF:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        error = advapi32.ProcessTrace(ctypes.byref(trace), 1, None, None)
    finally:
        advapi32.CloseTrace(trace)
    if error:
        raise ctypes.WinError(error)
    if problems:
        raise problems[0]


# ---------------------------------------------------------------- what the events say

def parse_network(event: int, data: bytes, own_addresses: set[str]):
    """(process id, protocol, other computer's address, its port, bytes, sent) or None."""
    kind = NETWORK_EVENTS.get(event)
    if kind is None:
        return None
    protocol, six, sent = kind
    width = 16 if six else 4
    if len(data) < 12 + 2 * width:
        return None
    pid, size = struct.unpack_from("<II", data)
    family = socket.AF_INET6 if six else socket.AF_INET
    to = socket.inet_ntop(family, data[8:8 + width])
    source = socket.inet_ntop(family, data[8 + width:8 + 2 * width])
    to_port, source_port = struct.unpack_from(">HH", data, 8 + 2 * width)
    # For received datagrams the "to" address is this computer, so go by which address is ours
    if to in own_addresses and source not in own_addresses:
        return pid, protocol, source, source_port, size, sent
    return pid, protocol, to, to_port, size, sent


def parse_dns(event: int, data: bytes) -> tuple[str, list[str]] | None:
    """(name, addresses) from a finished lookup."""
    if event != DNS_ANSWERED:
        return None
    end = _text_end(data, 0)
    name = data[:end].decode("utf-16-le", "replace")
    rest = end + 2 + 4 + 8                      # type, options
    if len(data) < rest + 4 or struct.unpack_from("<I", data, rest)[0] != 0:
        return None
    answers = data[rest + 4:_text_end(data, rest + 4)].decode("utf-16-le", "replace")
    addresses = []
    for part in answers.split(";"):
        part = part.strip().removeprefix("::ffff:")
        for family in (socket.AF_INET, socket.AF_INET6):
            try:
                addresses.append(socket.inet_ntop(family, socket.inet_pton(family, part)))
            except (OSError, ValueError):
                pass
    return (name.lower().rstrip("."), addresses) if name and addresses else None


def parse_start(event: int, data: bytes) -> tuple[int, str] | None:
    """(process id, path) of a program that just started, the path as Windows itself names it: \\Device\\HarddiskVolume3\\..."""
    at = data.find("\\Device\\".encode("utf-16-le"))        # what comes before it differs per version of Windows
    if event != PROGRAM_STARTED or at < 4:
        return None
    return struct.unpack_from("<I", data)[0], data[at:_text_end(data, at)].decode("utf-16-le", "replace")


def _text_end(data: bytes, start: int) -> int:
    for at in range(start, len(data) - 1, 2):
        if data[at] == 0 and data[at + 1] == 0:
            return at
    return len(data)
