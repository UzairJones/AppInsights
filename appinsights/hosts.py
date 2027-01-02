"""What can be said about a place an app connects to, without asking anyone else about it."""
from __future__ import annotations

import functools
import ipaddress
from bisect import bisect

from appinsights.networks import NETWORKS

ADS, ANALYTICS, TELEMETRY, CRASHES = "Advertising", "Analytics", "Telemetry", "Crash reports"

# Well-known collection services, by the end of the host name
COLLECTORS: dict[str, tuple[str, str]] = {
    "doubleclick.net": ("Google", ADS), "googlesyndication.com": ("Google", ADS),
    "googleadservices.com": ("Google", ADS), "google-analytics.com": ("Google", ANALYTICS),
    "analytics.google.com": ("Google", ANALYTICS), "googletagmanager.com": ("Google", ANALYTICS),
    "app-measurement.com": ("Google", ANALYTICS), "crashlytics.com": ("Google", CRASHES),
    "crashlyticsreports-pa.googleapis.com": ("Google", CRASHES), "firebaselogging-pa.googleapis.com": ("Google", TELEMETRY),
    "firebase-settings.crashlytics.com": ("Google", CRASHES), "play.googleapis.com": ("Google", TELEMETRY),
    "events.data.microsoft.com": ("Microsoft", TELEMETRY), "vortex.data.microsoft.com": ("Microsoft", TELEMETRY),
    "telemetry.microsoft.com": ("Microsoft", TELEMETRY), "watson.microsoft.com": ("Microsoft", CRASHES),
    "watson.telemetry.microsoft.com": ("Microsoft", CRASHES), "applicationinsights.azure.com": ("Microsoft", TELEMETRY),
    "applicationinsights.microsoft.com": ("Microsoft", TELEMETRY), "services.visualstudio.com": ("Microsoft", TELEMETRY),
    "in.applicationinsights.azure.com": ("Microsoft", TELEMETRY), "bat.bing.com": ("Microsoft", ADS),
    "clarity.ms": ("Microsoft", ANALYTICS), "ads.msn.com": ("Microsoft", ADS),
    "telemetry.mozilla.org": ("Mozilla", TELEMETRY), "facebook.net": ("Meta", ADS), "graph.facebook.com": ("Meta", ANALYTICS),
    "sentry.io": ("Sentry", CRASHES), "bugsnag.com": ("Bugsnag", CRASHES), "rollbar.com": ("Rollbar", CRASHES),
    "bugsplat.com": ("BugSplat", CRASHES), "backtrace.io": ("Backtrace", CRASHES), "raygun.io": ("Raygun", CRASHES),
    "segment.io": ("Segment", ANALYTICS), "segment.com": ("Segment", ANALYTICS), "mixpanel.com": ("Mixpanel", ANALYTICS),
    "amplitude.com": ("Amplitude", ANALYTICS), "heap.io": ("Heap", ANALYTICS), "heapanalytics.com": ("Heap", ANALYTICS),
    "posthog.com": ("PostHog", ANALYTICS), "hotjar.com": ("Hotjar", ANALYTICS), "hotjar.io": ("Hotjar", ANALYTICS),
    "fullstory.com": ("FullStory", ANALYTICS), "mparticle.com": ("mParticle", ANALYTICS), "statsig.com": ("Statsig", ANALYTICS),
    "statsigapi.net": ("Statsig", ANALYTICS), "featuregates.org": ("Statsig", ANALYTICS),
    "launchdarkly.com": ("LaunchDarkly", ANALYTICS), "optimizely.com": ("Optimizely", ANALYTICS),
    "branch.io": ("Branch", ANALYTICS), "adjust.com": ("Adjust", ADS), "appsflyer.com": ("AppsFlyer", ADS),
    "kochava.com": ("Kochava", ADS), "flurry.com": ("Flurry", ANALYTICS), "scorecardresearch.com": ("Comscore", ANALYTICS),
    "quantserve.com": ("Quantcast", ADS), "criteo.com": ("Criteo", ADS), "adnxs.com": ("Xandr", ADS),
    "rubiconproject.com": ("Magnite", ADS), "taboola.com": ("Taboola", ADS), "outbrain.com": ("Outbrain", ADS),
    "adsrvr.org": ("The Trade Desk", ADS), "amazon-adsystem.com": ("Amazon", ADS),
    "nr-data.net": ("New Relic", TELEMETRY), "newrelic.com": ("New Relic", TELEMETRY),
    "datadoghq.com": ("Datadog", TELEMETRY), "datadoghq.eu": ("Datadog", TELEMETRY),
    "browser-intake-datadoghq.com": ("Datadog", TELEMETRY), "honeycomb.io": ("Honeycomb", TELEMETRY),
    "loggly.com": ("Loggly", TELEMETRY), "logrocket.io": ("LogRocket", ANALYTICS), "logrocket.com": ("LogRocket", ANALYTICS),
    "omtrdc.net": ("Adobe", ANALYTICS), "demdex.net": ("Adobe", ADS), "2o7.net": ("Adobe", ANALYTICS),
    "metrics.apple.com": ("Apple", TELEMETRY), "xp.apple.com": ("Apple", TELEMETRY),
    "telemetry.dropbox.com": ("Dropbox", TELEMETRY), "events.gfe.nvidia.com": ("NVIDIA", TELEMETRY),
    "telemetry.nvidia.com": ("NVIDIA", TELEMETRY), "gfwsl.geforce.com": ("NVIDIA", TELEMETRY),
}

# Checking and fetching certificates is done over plain HTTP by design: the answers are signed
CERTIFICATE_HOSTS = ("ocsp.", "crl.", "crl3.", "crl4.", "ctldl.", "cacerts.", "o.pki.", "c.pki.", "x1.c.lencr", "r10.o.lencr")

ENCRYPTED, PLAIN, UNKNOWN = "encrypted", "plain", "unknown"
PORTS: dict[int, tuple[str, str]] = {
    443: ("HTTPS", ENCRYPTED), 8443: ("HTTPS", ENCRYPTED), 853: ("DNS over TLS", ENCRYPTED), 993: ("IMAP over TLS", ENCRYPTED),
    995: ("POP3 over TLS", ENCRYPTED), 465: ("Mail over TLS", ENCRYPTED), 990: ("FTP over TLS", ENCRYPTED),
    22: ("SSH", ENCRYPTED), 636: ("LDAP over TLS", ENCRYPTED), 5223: ("Apple push", ENCRYPTED), 5228: ("Google push", ENCRYPTED),
    3389: ("Remote Desktop", ENCRYPTED), 51820: ("WireGuard", ENCRYPTED), 8883: ("MQTT over TLS", ENCRYPTED),
    80: ("HTTP", PLAIN), 8080: ("HTTP", PLAIN), 21: ("FTP", PLAIN), 23: ("Telnet", PLAIN), 25: ("Mail", PLAIN),
    110: ("POP3 mail", PLAIN), 143: ("IMAP mail", PLAIN), 389: ("LDAP", PLAIN), 1883: ("MQTT", PLAIN), 53: ("DNS", PLAIN),
    5353: ("Local discovery", PLAIN), 1900: ("Local discovery", PLAIN), 123: ("Time", PLAIN),
    445: ("File sharing", UNKNOWN), 587: ("Mail", UNKNOWN), 5222: ("Chat", UNKNOWN), 3306: ("MySQL", UNKNOWN),
    5432: ("PostgreSQL", UNKNOWN), 1433: ("SQL Server", UNKNOWN), 3478: ("Calls", UNKNOWN),
}


def collector(host: str | None) -> tuple[str, str] | None:
    """(company, purpose) if the host is a known analytics, advertising, telemetry or crash-report service."""
    parts = (host or "").lower().rstrip(".").split(".")
    for start in range(len(parts) - 1):
        match = COLLECTORS.get(".".join(parts[start:]))
        if match:
            return match
    return None


def protocol(port: int) -> tuple[str, str]:
    return PORTS.get(port, (f"Port {port}", UNKNOWN))


@functools.lru_cache(20000)
def scope(address: str) -> str:
    """"self", "local" for the home or office network, or "internet"."""
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return "internet"
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_loopback or ip.is_unspecified:
        return "self"
    return "local" if ip.is_private or ip.is_link_local or ip.is_multicast else "internet"


def is_certificate_check(host: str | None, port: int) -> bool:
    low = (host or "").lower()
    return port == 80 and (low.startswith(CERTIFICATE_HOSTS) or ".ocsp." in low or low.endswith((".lencr.org", ".pki.goog")))


def exposed(host: str | None, address: str, port: int) -> bool:
    """Whether what is sent there can be read along the way, over the internet."""
    return protocol(port)[1] == PLAIN and scope(address) == "internet" and not is_certificate_check(host, port)


# In order, and none is inside another one
_BLOCKS = sorted((block.version, int(block[0]), int(block[-1]), owner)
                 for owner, blocks in NETWORKS.items() for block in map(ipaddress.ip_network, blocks.split()))


@functools.lru_cache(20000)
def network_owner(address: str) -> str | None:
    """Works offline, for when the host name isn't known."""
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    number = int(ip)
    version, first, last, owner = _BLOCKS[max(0, bisect(_BLOCKS, (ip.version, number + 1)) - 1)]
    return owner if version == ip.version and first <= number <= last else None
