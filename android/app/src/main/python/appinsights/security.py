"""Turns what is known about an app into checks a person can read, and a score out of 100. The phone's version of this part.

The score only covers how well the app is protected. What it may do and what it sends are reported separately: a well-built app can
still send a lot about you, and the two shouldn't cancel out.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

PASS, WARN, FAIL, INFO, UNKNOWN = "pass", "warn", "fail", "info", "unknown"

# Where apps usually come from: the package that installed it -> its name
STORES = {
    "com.android.vending": "Google Play", "com.huawei.appmarket": "Huawei AppGallery", "com.sec.android.app.samsungapps": "the Galaxy Store", "com.amazon.venezia": "the Amazon Appstore",
    "com.xiaomi.mipicks": "Xiaomi GetApps", "com.xiaomi.market": "the Xiaomi store", "com.heytap.market": "the OPPO store", "com.oppo.market": "the OPPO store", "com.vivo.appstore": "the vivo store", "com.bbk.appstore": "the vivo store",
    "com.hihonor.appmarket": "the Honor store", "com.transsnet.store": "Palm Store", "com.aptoide.partners": "Aptoide", "cm.aptoide.pt": "Aptoide", "org.fdroid.fdroid": "F-Droid", "com.aurora.store": "Aurora Store", "ru.vk.store": "RuStore",
}
# What brings the apps of an old phone to a new one. Where they came from before, Android doesn't say
MOVERS = ("com.hicloud.android.clone", "com.huawei.kobackup", "com.hihonor.android.clone", "com.sec.android.easymover", "com.miui.huanji", "com.coloros.backuprestore", "com.oneplus.backuprestore", "com.vivo.easyshare")
VERSIONS = {21: "5", 22: "5.1", 23: "6", 24: "7", 25: "7.1", 26: "8", 27: "8.1", 28: "9", 29: "10", 30: "11", 31: "12", 32: "12L", 33: "13", 34: "14", 35: "15", 36: "16"}


def origin(source: str) -> str:
    """Where an app came from, to put after "From". Empty when it is no place that everybody knows."""
    return STORES.get(source) or ("another phone" if source.lower() in MOVERS else "")


def version(level: int) -> str:
    return "Android " + (VERSIONS.get(level) or ("4 or older" if level < 21 else str(level - 20)))


@dataclass
class Subject:
    """Everything the checks look at. None means it isn't known yet, or could not be found out."""
    target: int                             # the version of Android it was made for
    plain: bool                             # it may connect without encryption
    open: bool                              # anyone with a cable can look inside while it runs
    system: bool                            # came with the phone
    source: str = ""                        # the package that installed it
    signer: dict | None = None
    data: list[str] | None = None           # collections of data that other apps may open
    bits: int | None = None
    exposed_hosts: list[str] = field(default_factory=list)


@dataclass
class Check:
    id: str
    title: str
    status: str
    detail: str
    points: int = 0      # taken off the score


def _source(subject: Subject) -> Check:
    if subject.system:
        return Check("source", "Came with the phone", PASS, "The maker of the phone put it there.")
    if subject.source in STORES:
        return Check("source", "From an app store", PASS, f"Installed by {STORES[subject.source]}, which checks apps and updates them.")
    if origin(subject.source):
        return Check("source", "From another phone", INFO, "It was copied from another phone together with other apps. Android doesn't say where it came from before that.")
    return Check("source", "Not from a known app store", WARN, "It was installed from a file, or by an app that isn't a well-known store. Make sure you know where it came from.", 8)


def _signer(subject: Subject) -> Check:
    signer = subject.signer
    if signer is None:
        return Check("signer", "Signature", UNKNOWN, "Not checked yet.")
    if "CN=Android Debug" in signer.get("name", "") or signer.get("print") in TEST_KEYS:
        return Check("signer", "Signed with a test key", FAIL, "Apps get a key like this while they are being made. Anyone can have one, so nothing proves who made it.", 30)
    if signer.get("key") == "RSA" and 0 < signer.get("bits", 0) < 2048:
        return Check("signer", "Weak signature", WARN, f"Its key has only {signer['bits']} bits. Someone with enough computers could make a false update.", 8)
    return Check("signer", "Signed by its maker", PASS, "Android only accepts updates with the same signature, so nobody else can change it.")


# The keys that come with the source of Android, so everybody has them: platform, testkey, media, shared, networkstack, bluetooth, nfc and sdk_sandbox
TEST_KEYS = {
    "c8a2e9bccf597c2fb6dc66bee293fc13f2fc47ec77bc6b2b0d52c11f51192ab8", "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc",
    "465983f7791f2abeb43ea2cbdc7f21a8260b72bc08a55c839fc1a43bc741a81e", "28bbfe4a7b97e74681dc55c2fbb6ccb8d6c74963733f6af6ae74d8c3a6e879fd",
    "e1dbadce60dc080d15b58a014b0dcf9400e24de23fa00b287a5a982bfebda2ee", "a6ccc500ff0e7421200eb66a7fe174ef1b00e52ca91727070cbedf061ff76c35",
    "fae9122a8721d6e2a196d2224dffcf773c9127e2bb956cbddb40b009192ffdfd", "abf21f9e2af1d881cc673fddcefa6ed9c269a437bd64b279cf45844cfd589126",
}


def _age(subject: Subject) -> Check:
    made = version(subject.target)
    if subject.target < 23:
        return Check("age", "Made for a very old Android", FAIL, f"It was made for {made}, so it gets everything it asks for without a question.", 25)
    if subject.target < 28:
        return Check("age", "Made for an old Android", WARN, f"It was made for {made}. Newer protections are off for it.", 12)
    if subject.target < 31:
        return Check("age", "Hasn’t been kept up to date", WARN, f"It was made for {made}. Some newer protections are off for it.", 5)
    return Check("age", "Kept up to date", PASS, f"It was made for {made}, with the protections that came with it.")


def _data(parts: list[str], system: bool) -> Check:
    if not parts:
        return Check("data", "Its data is closed to other apps", PASS, "Other apps can’t ask it for data without permission.")
    if system:
        return Check("data", "Other apps can ask it for data", INFO, "It came with the phone, and other apps may need that.")
    shown = ", ".join(parts[:3]) + (" and others" if len(parts) > 3 else "")
    return Check("data", "Other apps can ask it for data", WARN, f"Every app may open this: {shown}. That can be meant that way.", 4)


def evaluate(subject: Subject) -> dict:
    checks = [_source(subject), _signer(subject), _age(subject)]
    if subject.exposed_hosts:
        shown = ", ".join(subject.exposed_hosts[:3]) + (" and others" if len(subject.exposed_hosts) > 3 else "")
        checks.append(Check("encryption", "Uses unencrypted connections", FAIL, f"What it sends to {shown} can be read by others along the way.", 20))
    elif subject.plain:
        checks.append(Check("encryption", "May connect without encryption", WARN, "Android doesn’t stop it from doing that. It hasn’t been seen doing it.", 4))
    else:
        checks.append(Check("encryption", "Meant to use encryption", PASS, "Android stops it from opening web addresses without encryption, unless it listed exceptions."))
    if subject.open:
        checks.append(Check("open", "Open for inspection", FAIL, "It was left in the state for programmers: with a cable, its data can be read from the phone.", 20))
    if subject.data is not None:
        checks.append(_data(subject.data, subject.system))
    if subject.bits == 32:
        checks.append(Check("bits", "Only for older processors", WARN, "It has no parts for 64-bit processors, which make break-ins through faults harder.", 3))
    score = max(0, 100 - sum(check.points for check in checks))
    settled = subject.signer is not None
    order = [FAIL, WARN, UNKNOWN, INFO, PASS]
    return {"score": score if settled else None, "rating": None if not settled else "good" if score >= 85 else "fair" if score >= 65 else "weak",
            "checks": [asdict(check) for check in sorted(checks, key=lambda c: (order.index(c.status), -c.points))]}
