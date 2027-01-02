"""The phone's engine on a computer: the same files that go into the app, and a stand-in for Android."""
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

ANDROID = Path(__file__).resolve().parents[1]
MAIN = ANDROID / "app" / "src" / "main"

# As the build does it: the shared parts of the Windows app, and then the phone's own
ENGINE = Path(tempfile.mkdtemp(prefix="appinsights-phone-"))
shutil.copytree(MAIN / "python", ENGINE, dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__"))
SHARED = re.findall(r'"(\w+\.py)"', re.search(r'into\("appinsights"\)\s+include\((.*?)\)', (ANDROID / "app" / "build.gradle.kts").read_text(encoding="utf-8")).group(1))
for name in SHARED:
    assert not (ENGINE / "appinsights" / name).exists(), f"{name} is there twice"
    shutil.copy(ANDROID.parent / "appinsights" / name, ENGINE / "appinsights")
shutil.copy(ANDROID.parent / "NOTICE", ENGINE / "notice.txt")
sys.path.insert(0, str(ENGINE))


def pytest_unconfigure():
    shutil.rmtree(ENGINE, ignore_errors=True)


def app(package, uid, label, **other):
    return {"package": package, "uid": uid, "label": label, "version": "1.0", "code": 1, "first": 1, "changed": 1, "system": uid < 10_000, "enabled": True, "starts": True, "asked": 3, "allowed": [], "refused": [],
            "target": 35, "oldest": 24, "plain": False, "open": False, "backup": False, "from": "com.android.vending", **other}


class FakePhone:
    """Answers like Phone.kt, about a made-up phone, and remembers what it was asked to do."""

    def __init__(self):
        self.list = [
            app("com.example.shop", 10101, "Corner Shop", allowed=["android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION"], refused=["android.permission.CAMERA"]),
            app("com.example.torch", 10102, "Torch", target=22, open=True, plain=True, **{"from": ""}),
            app("com.example.chat", 10103, "Chat", asked=40),
            app("com.example.chat.keys", 10103, "Chat Keys", asked=2),
            app("com.android.settings", 1000, "Settings"),
        ]
        self.inside = {"com.example.shop": ["com/google/android/gms/ads/MobileAds"]}
        self.done, self.looks = [], []
        self.language = "en-ZA"

    def about(self):
        return json.dumps({"version": "1.0.0", "android": "10", "level": 29, "model": "Karoo One", "maker": "HUAWEI", "language": self.language})

    def facts(self):
        return json.dumps({"android_id": "9f3c5a7be1d24680", "device_name": "Thandi's phone", "model": "Karoo One", "maker": "HUAWEI", "fingerprint": "karoo/one/one:10/QP1A/77:user/release-keys",
                           "build": "QP1A.190711.020", "operator": "Veld Mobile", "sim": "Veld Mobile", "language": self.language, "zone": "Africa/Johannesburg", "addresses": ["192.168.1.44", "2001:db8::44"]})

    def apps(self, known):
        assert "android.permission.CAMERA" in json.loads(known)
        return json.dumps([{key: value for key, value in one.items() if key != "label"} for one in self.list])

    def powers(self):
        return json.dumps({"accessibility": [], "notifications": ["com.example.chat"], "admin": [], "keyboard": []})

    def label(self, name):
        return next(one["label"] for one in self.list if one["package"] == name)

    def icon(self, name):
        self.done.append(("icon", name))
        return "data:image/png;base64,AAAA"

    def look(self, name, starts):
        self.looks.append(name)
        starts = json.loads(starts)
        return json.dumps({"size": 5000, "bits": 64, "read": True, "parts": [starts.index(part) for part in self.inside.get(name, [])], "data": [],
                           "signer": {"print": "00" * 32, "name": "CN=Somebody", "key": "RSA", "bits": 2048}})

    def fingerprint(self, name):
        return "ab" * 32

    def watched(self):
        return json.dumps({"watching": "on", "problem": "", "other": False})

    def isWatching(self):
        return True

    def watch(self, on):
        self.done.append(("watch", on))

    def openSettings(self, name):
        self.done.append(("settings", name))
        return True

    def openLink(self, address):
        self.done.append(("link", address))
        return True

    def save(self, path, name, kind):
        self.done.append(("save", Path(path).read_text(encoding="utf-8-sig"), name, kind))
        return True


@pytest.fixture
def phone():
    return FakePhone()


@pytest.fixture
def main(phone, tmp_path):
    """The engine as the app starts it, after it has looked at everything."""
    import time

    import main
    main.start(phone, str(tmp_path / "home"))
    assert main.engine.monitor.ready.wait(10)
    until = time.time() + 10
    while (main.engine.monitor.counts()["unlooked"] or not main.engine.facts) and time.time() < until:
        time.sleep(0.01)
    yield main
    main.engine.monitor.stop()
    main.engine.store.close()
