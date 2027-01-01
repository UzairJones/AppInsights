import socket
import struct

import pytest

from appinsights import etw, hosts, security
from appinsights.pe import Protections, parse_protections, read_protections
from appinsights.store import Store

STRONG = Protections(64, True, True, True, True, False)
SIGNED = {"status": "Valid", "signer": "Example Ltd", "windows": False}


# ---------------------------------------------------------------- hosts

@pytest.mark.parametrize("host,expected", [
    ("www.google-analytics.com", ("Google", "Analytics")), ("o123.ingest.sentry.io", ("Sentry", "Crash reports")),
    ("notsentry.io", None), ("sentry.io.example.com", None), (None, None), ("example.com", None)])
def test_collectors_match_whole_name_parts(host, expected):
    assert hosts.collector(host) == expected


def test_scope_and_exposure():
    assert [hosts.scope(a) for a in ("127.0.0.1", "192.168.0.4", "fe80::1%12", "::ffff:10.0.0.1", "93.184.216.34")] == [
        "self", "local", "local", "local", "internet"]
    assert hosts.exposed("example.com", "93.184.216.34", 80)
    assert not hosts.exposed("example.com", "93.184.216.34", 443)
    assert not hosts.exposed("printer", "192.168.0.4", 80)
    assert not hosts.exposed("ocsp.digicert.com", "93.184.216.34", 80)


def test_network_owner():
    assert hosts.network_owner("104.18.2.2") == "Cloudflare"
    assert hosts.network_owner("2607:f8b0::5") == "Google"
    assert hosts.network_owner("203.0.113.9") is None


# ---------------------------------------------------------------- security

def test_a_well_built_program_scores_full_marks():
    result = security.evaluate(security.Subject(signature=SIGNED, protections=STRONG, folder_writable=False, elevated=False))
    assert (result["score"], result["rating"]) == (100, "good")
    assert {c["status"] for c in result["checks"]} == {"pass"}


def test_every_lost_point_is_explained():
    result = security.evaluate(security.Subject(
        signature={"status": "NotSigned"}, protections=Protections(32, False, False, False, False, False),
        folder_writable=True, elevated=True, exposed_hosts=["a.example"], open_ports=[8080]))
    assert result["rating"] == "weak"
    assert result["score"] == max(0, 100 - sum(c["points"] for c in result["checks"]))
    assert all(c["detail"] for c in result["checks"])
    assert all(c["status"] in ("fail", "warn") for c in result["checks"] if c["points"])


def test_no_score_before_the_signature_is_known():
    assert security.evaluate(security.Subject(protections=STRONG))["score"] is None
    assert security.evaluate(security.Subject(signature={"status": "Failed"}, protections=STRONG))["score"] is None


def test_windows_itself_is_not_marked_down_for_system_rights():
    windows = {"status": "Valid", "signer": "Microsoft Windows", "windows": True}
    result = security.evaluate(security.Subject(signature=windows, protections=STRONG, system_account=True, open_ports=[135]))
    assert result["score"] == 100
    fake = security.evaluate(security.Subject(signature={**windows, "status": "HashMismatch"}, protections=STRONG, system_account=True))
    assert not fake["windows"] and fake["rating"] == "weak"


# ---------------------------------------------------------------- program files

def header(magic=0x20B, flags=0x4160, dotnet=0):
    optional = bytearray(240)
    struct.pack_into("<H", optional, 0, magic)
    struct.pack_into("<H", optional, 70, flags)
    struct.pack_into("<I", optional, (112 if magic == 0x20B else 96) + 14 * 8, dotnet)
    return b"PE\0\0" + b"\0" * 20 + bytes(optional)


def test_reads_protections_from_the_header():
    assert parse_protections(header(), 0) == Protections(64, True, True, True, True, False)
    assert parse_protections(header(0x10B, 0, 1), 0) == Protections(32, False, False, False, False, True)
    assert parse_protections(b"PE\0\0", 0) is None


def test_reads_a_real_windows_program_and_refuses_other_files(tmp_path):
    real = read_protections(r"C:\Windows\explorer.exe")
    assert real.bits == 64 and real.aslr and real.dep and real.cfg
    (tmp_path / "x.exe").write_bytes(b"MZ")
    assert read_protections(str(tmp_path / "x.exe")) is None
    assert read_protections(str(tmp_path / "missing.exe")) is None


# ---------------------------------------------------------------- Windows events

def test_reads_network_events():
    own = {"192.168.1.23", "fd00::5"}
    v4 = struct.pack("<II", 42, 1500) + socket.inet_aton("93.184.216.34") + socket.inet_aton("192.168.1.23") + struct.pack(">HH", 443, 50000)
    assert etw.parse_network(10, v4 + b"\0" * 16, own) == (42, "tcp", "93.184.216.34", 443, 1500, True)
    # A received datagram has this computer as its destination
    udp = struct.pack("<II", 42, 60) + socket.inet_aton("192.168.1.23") + socket.inet_aton("8.8.8.8") + struct.pack(">HH", 50000, 53)
    assert etw.parse_network(43, udp, own) == (42, "udp", "8.8.8.8", 53, 60, False)
    v6 = struct.pack("<II", 7, 9) + socket.inet_pton(socket.AF_INET6, "2606:4700::1") + socket.inet_pton(socket.AF_INET6, "fd00::5") + struct.pack(">HH", 443, 1)
    assert etw.parse_network(26, v6, own) == (7, "tcp", "2606:4700::1", 443, 9, True)
    assert etw.parse_network(10, b"\0" * 5, own) is None
    assert etw.parse_network(99, v4, own) is None


def dns(name, status, answers):
    return name.encode("utf-16-le") + b"\0\0" + struct.pack("<IQI", 1, 0, status) + answers.encode("utf-16-le") + b"\0\0"


def test_reads_dns_events():
    answers = "type:  5 cdn.example.net;::ffff:93.184.216.34;2606:4700::1;"
    assert etw.parse_dns(3008, dns("WWW.Example.com", 0, answers)) == ("www.example.com", ["93.184.216.34", "2606:4700::1"])
    assert etw.parse_dns(3008, dns("nothing.example", 9003, "")) is None
    assert etw.parse_dns(3006, dns("a.example", 0, answers)) is None
    assert etw.parse_dns(3008, b"a\0") is None


# ---------------------------------------------------------------- storage

def test_history_adds_up_and_can_be_cleared():
    store = Store(":memory:")
    store.save_apps([("a", "App", "Maker", r"C:\a.exe")])
    store.add_places([("a", "1.2.3.4", 443, "tcp", None, 1, 10, 0), ("a", "1.2.3.4", 443, "tcp", "x.example", 1, 5, 7)])
    store.add_places([("a", "1.2.3.4", 443, "tcp", None, 0, 1, 0)])
    [place] = store.places("a")
    assert (place["host"], place["times"], place["sent"], place["received"]) == ("x.example", 2, 16, 7)
    store.add_findings("a", "x.example", [("mac_1", "MAC", "device", "as is")] * 2)
    store.add_findings("a", "x.example", [("mac_1", "MAC", "device", "as is")])
    assert store.findings("a")[0]["times"] == 2
    store.forget(30)
    assert store.places() and store.findings()
    store.forget()
    assert not store.places() and not store.findings() and not store.apps()


def test_store_packages_count_as_signed():
    result = security.evaluate(security.Subject(signature={"status": "Package"}, protections=STRONG))
    assert result["score"] == 100


# ---------------------------------------------------------------- names Windows has looked up

def test_reads_the_names_that_programs_asked_for(monkeypatch):
    from appinsights import winapi

    assert winapi.powershell("ConvertTo-Json (Test-Path \"$PSHOME\\Modules\\DnsClient\\DnsClient.psd1\")") is True
    assert isinstance(winapi.looked_up_names(), dict)       # empty without administrator rights on recent Windows 11
    monkeypatch.setattr(winapi, "powershell", lambda script: [
        {"Entry": "WWW.Example.com", "Data": "edge.example.net"}, {"Entry": "edge.example.net", "Data": "server7.example.net."},
        {"Entry": "server7.example.net", "Data": "93.184.216.34"}, {"Entry": "server7.example.net", "Data": "2606:2800:21F:0::1"},
        {"Entry": "shop.example", "Data": "93.184.216.34"}, {"Entry": "gone.example", "Data": None},
        {"Entry": "loop-a.example", "Data": "loop-b.example"}, {"Entry": "loop-b.example", "Data": "loop-a.example"},
        {"Entry": "loop-a.example", "Data": "203.0.113.9"}])
    names = winapi.looked_up_names()
    assert names["93.184.216.34"] == ["shop.example", "www.example.com"] and names["2606:2800:21f::1"] == ["www.example.com"]
    assert "203.0.113.9" in names


# ---------------------------------------------------------------- programs starting

def drive(letter):
    """Windows' internal name of a drive, such as \\Device\\HarddiskVolume3"""
    import ctypes

    buffer = ctypes.create_unicode_buffer(1024)
    assert ctypes.windll.kernel32.QueryDosDeviceW(letter, buffer, 1024)
    return buffer.value


def program_start(pid, path, version=4):
    """What Windows reports, as its own description of event 1 of Microsoft-Windows-Kernel-Process lays it out."""
    label = bytes([1, 1, 0, 0, 0, 0, 0, 16]) + struct.pack("<I", 0x2000)
    before = {0: struct.pack("<IQII", pid, 1, 4, 1), 2: struct.pack("<IQIII", pid, 1, 4, 1, 0),
              4: struct.pack("<IQQIQIIII", pid, 9, 1, 4, 8, 1, 0, 1, 0) + label}[version]
    return before + (path + "\0").encode("utf-16-le") + struct.pack("<II", 0, 0) + "\0\0".encode("utf-16-le")


@pytest.mark.parametrize("version", [0, 2, 4])
def test_reads_which_program_started(version):
    from appinsights import etw, winapi

    device = drive("C:")
    data = program_start(4711, device + r"\Program Files\Notely\notely.exe", version)
    assert etw.parse_start(1, data) == (4711, device + r"\Program Files\Notely\notely.exe")
    assert winapi.drive_path(etw.parse_start(1, data)[1]) == r"C:\Program Files\Notely\notely.exe"
    assert etw.parse_start(2, data) is None and etw.parse_start(1, b"") is None
    assert winapi.drive_path(r"\Device\Mup\server\share\x.exe") is None


def test_history_is_saved_where_the_user_may_save():
    import os
    from appinsights import winapi

    folder = winapi.documents_folder()
    assert os.path.isabs(folder) and os.path.isdir(folder) and winapi.folder_writable(folder)


def test_icons_are_whole_on_a_scaled_screen():
    """At 150% Windows hands out bigger icons than usual. Only part of them was read, so they looked cut off."""
    import ctypes
    import zlib

    from appinsights import winapi

    aware = ctypes.windll.user32.SetThreadDpiAwarenessContext
    aware.argtypes, aware.restype = [ctypes.c_void_p], ctypes.c_void_p
    before = aware(-4)                                   # as the app's own window is
    try:
        picture = winapi.icon_png(winapi.__file__.replace("winapi.py", "appinsights.ico"))
    finally:
        aware(before)
    width, height = struct.unpack(">II", picture[16:24])
    rows = zlib.decompressobj().decompress(picture[picture.index(b"IDAT") + 4:])
    seen = [[rows[y * (width * 4 + 1) + x * 4 + 4] > 0 for x in range(width)] for y in range(height)]
    assert width == height == 96
    for lines in (seen, list(zip(*seen))):               # the icon is a square, as far from one edge as from the other
        filled = [n for n, line in enumerate(lines) if any(line)]
        assert abs(filled[0] - (len(lines) - 1 - filled[-1])) <= 1
        assert not (lines[filled[0]][filled[0]] or lines[filled[-1]][filled[-1]])      # with round corners


def test_no_two_companies_claim_the_same_address():
    blocks = sorted(hosts._BLOCKS)
    furthest = {}
    for version, first, last, owner in blocks:
        end, other = furthest.get(version, (-1, owner))
        assert first > end or other == owner, (owner, other)
        furthest[version] = max((last, owner), (end, other))
    assert hosts.network_owner("52.84.150.39") == "Amazon" and hosts.network_owner("185.15.58.224") == "Wikimedia"
