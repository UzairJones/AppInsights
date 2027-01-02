"""What Android lets apps do, in plain words. Only permissions that matter to the person who owns the phone."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Right:
    id: str
    label: str
    text: str
    names: tuple[str, ...]      # any of these gives it
    strong: bool = False        # worth a second thought


RIGHTS = [Right(id_, label, text, tuple("android.permission." + name if "." not in name else name for name in names.split()), strong) for id_, label, text, names, strong in (
    ("location", "Your exact location", "Where you are, to within a few metres.", "ACCESS_FINE_LOCATION", True),
    ("area", "Roughly where you are", "Your location to within a few kilometres.", "ACCESS_COARSE_LOCATION", False),
    ("location_always", "Your location all the time", "Also while you aren’t using the app.", "ACCESS_BACKGROUND_LOCATION", True),
    ("camera", "Camera", "Take pictures and video.", "CAMERA", False),
    ("microphone", "Microphone", "Record sound.", "RECORD_AUDIO", True),
    ("contacts", "Contacts", "Names, numbers and addresses of the people you know.", "READ_CONTACTS WRITE_CONTACTS", True),
    ("accounts", "Accounts on the phone", "Which accounts you use, usually with your email address.", "GET_ACCOUNTS", False),
    ("calls", "Call history", "Whom you called, when and for how long.", "READ_CALL_LOG WRITE_CALL_LOG", True),
    ("messages", "Text messages", "Read your text messages, also those with sign-in codes.", "READ_SMS RECEIVE_SMS RECEIVE_MMS", True),
    ("send", "Send text messages", "That can cost money.", "SEND_SMS", True),
    ("phone", "Phone number and calls", "Your number and provider, and whether you are on a call.", "READ_PHONE_STATE READ_PHONE_NUMBERS", False),
    ("call", "Make calls", "Call a number without asking you first.", "CALL_PHONE", False),
    ("calendar", "Calendar", "Your appointments, and who else is there.", "READ_CALENDAR WRITE_CALENDAR", False),
    ("photos", "Photos and files", "Pictures often say when and where they were taken.", "READ_EXTERNAL_STORAGE READ_MEDIA_IMAGES READ_MEDIA_VIDEO", False),
    ("all_files", "All your files", "Read, change and delete everything in the phone’s shared storage.", "MANAGE_EXTERNAL_STORAGE", True),
    ("sensors", "Body sensors", "Your heart rate and the like, from a watch.", "BODY_SENSORS", True),
    ("activity", "Physical activity", "Whether you walk, cycle or drive, and how many steps you take.", "ACTIVITY_RECOGNITION", False),
    ("nearby", "Devices near you", "Bluetooth devices around you, which also show where you are.", "BLUETOOTH_SCAN NEARBY_WIFI_DEVICES", False),
    ("apps", "Your other apps", "The list of apps you have says a lot about you.", "QUERY_ALL_PACKAGES", False),
    ("usage", "How you use the phone", "Which apps you open, and for how long.", "PACKAGE_USAGE_STATS", True),
    ("overlay", "Draw over other apps", "Put its own pictures and buttons on top of other apps.", "SYSTEM_ALERT_WINDOW", True),
    ("install", "Install other apps", "It still has to ask you each time.", "REQUEST_INSTALL_PACKAGES", True),
    ("advertising", "Advertising ID", "A number by which ad companies recognise you in every app.", "com.google.android.gms.permission.AD_ID", False),
)]

KNOWN = sorted({name for right in RIGHTS for name in right.names})
BY_ID = {right.id: right for right in RIGHTS}

# Given in the settings of the phone, and not in a question: these reach the furthest
POWERS = {
    "accessibility": ("Sees and controls the screen", "It can read everything on the screen, in every app, and tap for you. Meant for people who need help with that."),
    "notifications": ("Reads your notifications", "Also those with messages and sign-in codes of other apps."),
    "admin": ("Manages the phone", "It can lock the phone, or erase it."),
    "keyboard": ("Sees what you type", "It is one of your keyboards, so everything you type with it passes through it."),
}

# These can't be refused before the app is opened, or Android doesn't say whether they were
ASKED_ELSEWHERE = {"all_files", "usage", "overlay", "install"}


def of(app: dict) -> tuple[list[dict], list[dict]]:
    """What an app may do, and what it would like to but may not."""
    allowed, refused = set(app["allowed"]), set(app["refused"])
    may, wants = [], []
    for right in RIGHTS:
        line = {"id": right.id, "label": right.label, "text": right.text, "strong": right.strong}
        if right.id in ASKED_ELSEWHERE and (allowed | refused).intersection(right.names):
            may.append({**line, "unsure": not allowed.intersection(right.names)})
        elif allowed.intersection(right.names):
            may.append({**line, "unsure": False})
        elif refused.intersection(right.names):
            wants.append(line)
    if any(line["id"] == "location" for line in may):
        may = [line for line in may if line["id"] != "area"]
    return may, wants
