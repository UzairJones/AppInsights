import os
import subprocess
import sys
import threading
import time
from multiprocessing.connection import Client
from pathlib import Path

from appinsights import winapi
from appinsights.measure import FLAG, Measuring, Totals
from appinsights.etw import NETWORK_BYTES
from test_parts import dns, drive, program_start
from appinsights import etw

ROOT = str(Path(__file__).resolve().parents[1])


def wait(check, seconds=8):
    until = time.time() + seconds
    while not check() and time.time() < until:
        time.sleep(0.02)
    return check()


def pretend_helper(ended, reports=None):
    """Behaves like the real one, without needing permission. Leaves by itself after so many reports."""
    def launch(pipe, key):
        def helper():
            with Client(pipe, family="AF_PIPE", authkey=bytes.fromhex(key)) as connection:
                connection.send_bytes(b'{"started": true, "cache": {"1.2.3.4": "a.example"}}')
                try:
                    for _ in range(reports or 10000):
                        connection.send_bytes(b'{"traffic": [], "names": [], "lost": 0}')
                        time.sleep(0.05)
                except OSError:
                    pass
            ended.set()
        threading.Thread(target=helper, daemon=True).start()
        return True
    return launch


def test_reports_arrive_and_stopping_ends_the_helper():
    got, ended = [], threading.Event()
    measuring = Measuring(got.append)
    assert measuring.start(pretend_helper(ended)) and measuring.state == "on"
    assert got[0]["cache"] == {"1.2.3.4": "a.example"}
    assert wait(lambda: len(got) > 2)
    measuring.stop()
    assert measuring.state == "off" and ended.wait(5) and not measuring.problem


def test_a_new_run_is_not_ended_by_the_one_before_it():
    got, first, second = [], threading.Event(), threading.Event()
    measuring = Measuring(got.append)
    measuring.start(pretend_helper(first))
    measuring.stop()
    assert measuring.start(pretend_helper(second)) and first.wait(5)
    time.sleep(0.7)
    count = len(got)
    assert measuring.state == "on" and wait(lambda: len(got) > count)
    measuring.stop()
    assert second.wait(5)


def test_the_window_says_so_when_the_helper_is_gone():
    ended = threading.Event()
    measuring = Measuring(lambda message: None)
    assert measuring.start(pretend_helper(ended, reports=3)) and ended.wait(5)
    assert wait(lambda: measuring.state == "off") and "helper closed" in measuring.problem


def test_a_report_that_cannot_be_used_stops_measuring_instead_of_hanging():
    def report(message):
        if "traffic" in message:
            raise RuntimeError("for this test")
    ended, measuring = threading.Event(), Measuring(report)
    measuring.start(pretend_helper(ended))
    assert wait(lambda: measuring.state == "off") and "error" in measuring.problem and ended.wait(5)


def test_saying_no_to_windows_is_not_an_error():
    measuring = Measuring(lambda message: None)
    assert not measuring.start(lambda pipe, key: False)
    assert measuring.state == "off" and "permission" in measuring.problem


def test_the_real_helper_explains_itself_without_permission():
    """The same program Windows starts as administrator, started without those rights."""
    if winapi.is_elevated():
        return
    started = []
    measuring = Measuring(lambda message: None)
    measuring.start(lambda pipe, key: started.append(
        subprocess.Popen([sys.executable, "-m", "appinsights", FLAG, pipe, key], cwd=ROOT)) or True)
    assert wait(lambda: measuring.state == "off") and "refused" in measuring.problem
    assert started[0].wait(10) == 1


def test_totals_add_up_per_program_and_place():
    import socket
    import struct

    totals = Totals()
    data = struct.pack("<II", os.getpid(), 100) + socket.inet_aton("93.184.216.34") + socket.inet_aton("10.0.0.1") + struct.pack(">HH", 443, 5)
    for event in (10, 10, 11):
        totals.add(NETWORK_BYTES, event, 0, data)
    totals.add(etw.DNS_BYTES, 3008, os.getpid(), dns("a.example", 0, "93.184.216.34;"))
    report = totals.take()
    [[pid, path, protocol, address, port, sent, received]] = report["traffic"]
    assert (pid, protocol, address, port, sent, received) == (os.getpid(), "tcp", "93.184.216.34", 443, 200, 100)
    assert os.path.basename(path).lower().startswith("python")
    assert report["names"] == [[os.getpid(), path, "93.184.216.34", "a.example"]]
    assert totals.take() == {"traffic": [], "names": []}


def test_a_program_that_closed_at_once_is_still_known():
    import socket
    import struct

    totals, gone = Totals(), 0x7FFFFFF0
    totals.add(etw.PROCESS_BYTES, 1, 4, program_start(gone, drive("C:") + r"\Windows\System32\nslookup.exe"))
    totals.add(NETWORK_BYTES, 42, 0, struct.pack("<II", gone, 44) + socket.inet_aton("192.168.1.1") + socket.inet_aton("192.168.1.23") + struct.pack(">HH", 53, 5))
    assert totals.take()["traffic"] == [[gone, r"C:\Windows\System32\nslookup.exe", "udp", "192.168.1.1", 53, 44, 0]]
