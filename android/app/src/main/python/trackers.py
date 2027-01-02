"""Well-known parts that companies make for other people's apps, and that report to them: how the names of their classes begin,
and which addresses they use. Only what has a clear purpose is listed. Parts for signing in, payments or maps are not."""
from __future__ import annotations

from dataclasses import dataclass

from appinsights.hosts import ADS, ANALYTICS, CRASHES, TELEMETRY

MESSAGES, LOCATION = "Marketing messages", "Location data"

TEXTS = {
    ADS: "Shows ads, or finds out which ad brought you here. The same company is in many apps, so it can tell which of them you use.",
    ANALYTICS: "Reports what you do in the app.",
    CRASHES: "Reports faults, usually with the kind of phone you have.",
    TELEMETRY: "Measures how the app runs on your phone.",
    MESSAGES: "Keeps a profile of you to decide which messages you get.",
    LOCATION: "Collects where you are, if the app is allowed to know that.",
}


@dataclass(frozen=True)
class Tracker:
    name: str
    company: str
    purpose: str
    code: tuple[str, ...]


TRACKERS = [Tracker(name, company, purpose, tuple(code.split())) for name, company, purpose, code in (
    ("AdMob", "Google", ADS, "com/google/android/gms/ads/MobileAds com/google/android/gms/ads/AdActivity com/google/android/gms/ads/internal/ClientApi com/google/android/libraries/ads/mobile/sdk/"),
    ("Audience Network", "Meta", ADS, "com/facebook/ads/"),
    ("AppLovin", "AppLovin", ADS, "com/applovin/sdk/ com/applovin/mediation/"),
    ("Unity Ads", "Unity", ADS, "com/unity3d/ads/ com/unity3d/services/ads/"),
    ("ironSource", "Unity", ADS, "com/ironsource/mediationsdk/ com/ironsource/sdk/ com/unity3d/mediation/"),
    ("Vungle", "Liftoff", ADS, "com/vungle/ads/ com/vungle/warren/"),
    ("Chartboost", "Chartboost", ADS, "com/chartboost/sdk/"),
    ("InMobi", "InMobi", ADS, "com/inmobi/ads/ com/inmobi/media/"),
    ("Mintegral", "Mintegral", ADS, "com/mbridge/msdk/ com/mintegral/msdk/"),
    ("Pangle", "ByteDance", ADS, "com/bytedance/sdk/openadsdk/"),
    ("Digital Turbine", "Digital Turbine", ADS, "com/fyber/ com/digitalturbine/ignite/"),
    ("AdColony", "Digital Turbine", ADS, "com/adcolony/sdk/"),
    ("Tapjoy", "Unity", ADS, "com/tapjoy/"),
    ("Start.io", "Start.io", ADS, "com/startapp/sdk/"),
    ("Amazon Ads", "Amazon", ADS, "com/amazon/device/ads/ com/amazon/aps/ads/"),
    ("Criteo", "Criteo", ADS, "com/criteo/publisher/"),
    ("Smaato", "Smaato", ADS, "com/smaato/sdk/"),
    ("PubMatic", "PubMatic", ADS, "com/pubmatic/sdk/"),
    ("Moloco", "Moloco", ADS, "com/moloco/sdk/"),
    ("Yandex Ads", "Yandex", ADS, "com/yandex/mobile/ads/"),
    ("myTarget", "VK", ADS, "com/my/target/"),
    ("Petal Ads", "Huawei", ADS, "com/huawei/hms/ads/ com/huawei/openalliance/ad/"),
    ("Ogury", "Ogury", ADS, "com/ogury/"),
    ("HyBid", "Verve", ADS, "net/pubnative/lite/"),
    ("BidMachine", "BidMachine", ADS, "io/bidmachine/"),
    ("Appodeal", "Appodeal", ADS, "com/appodeal/ads/"),
    ("Bigo Ads", "Bigo", ADS, "sg/bigo/ads/"),
    ("Taboola", "Taboola", ADS, "com/taboola/android/"),
    ("Outbrain", "Outbrain", ADS, "com/outbrain/OBSDK/"),
    ("Teads", "Teads", ADS, "tv/teads/sdk/"),
    ("MoPub", "AppLovin", ADS, "com/mopub/mobileads/"),
    ("Pollfish", "Prodege", ADS, "com/pollfish/"),
    ("AppsFlyer", "AppsFlyer", ADS, "com/appsflyer/"),
    ("Adjust", "Adjust", ADS, "com/adjust/sdk/"),
    ("Kochava", "Kochava", ADS, "com/kochava/"),
    ("Singular", "Singular", ADS, "com/singular/sdk/"),
    ("Airbridge", "AB180", ADS, "co/ab180/airbridge/"),
    ("Tenjin", "Tenjin", ADS, "com/tenjin/android/"),
    ("TikTok Business", "ByteDance", ADS, "com/tiktok/TikTokBusinessSdk com/tiktok/appevents/"),

    ("Google Analytics", "Google", ANALYTICS, "com/google/firebase/analytics/FirebaseAnalytics com/google/android/gms/measurement/AppMeasurement com/google/android/gms/analytics/GoogleAnalytics"),
    ("Google Tag Manager", "Google", ANALYTICS, "com/google/android/gms/tagmanager/"),
    ("Facebook App Events", "Meta", ANALYTICS, "com/facebook/appevents/"),
    ("Huawei Analytics", "Huawei", ANALYTICS, "com/huawei/hms/analytics/"),
    ("AppMetrica", "Yandex", ANALYTICS, "io/appmetrica/analytics/ com/yandex/metrica/"),
    ("Branch", "Branch", ANALYTICS, "io/branch/referral/"),
    ("Mixpanel", "Mixpanel", ANALYTICS, "com/mixpanel/android/"),
    ("Amplitude", "Amplitude", ANALYTICS, "com/amplitude/"),
    ("Segment", "Twilio", ANALYTICS, "com/segment/analytics/"),
    ("RudderStack", "RudderStack", ANALYTICS, "com/rudderstack/android/"),
    ("Snowplow", "Snowplow", ANALYTICS, "com/snowplowanalytics/"),
    ("Flurry", "Yahoo", ANALYTICS, "com/flurry/android/ com/flurry/sdk/"),
    ("Comscore", "Comscore", ANALYTICS, "com/comscore/"),
    ("Chartbeat", "Chartbeat", ANALYTICS, "com/chartbeat/androidsdk/"),
    ("Adobe Analytics", "Adobe", ANALYTICS, "com/adobe/marketing/mobile/ com/adobe/mobile/"),
    ("Countly", "Countly", ANALYTICS, "ly/count/android/sdk/"),
    ("Matomo", "Matomo", ANALYTICS, "org/matomo/sdk/"),
    ("PostHog", "PostHog", ANALYTICS, "com/posthog/"),
    ("Heap", "Contentsquare", ANALYTICS, "com/heapanalytics/android/"),
    ("Contentsquare", "Contentsquare", ANALYTICS, "com/contentsquare/android/"),
    ("FullStory", "FullStory", ANALYTICS, "com/fullstory/"),
    ("UXCam", "UXCam", ANALYTICS, "com/uxcam/"),
    ("Smartlook", "Cisco", ANALYTICS, "com/smartlook/"),
    ("Microsoft Clarity", "Microsoft", ANALYTICS, "com/microsoft/clarity/"),
    ("App Center Analytics", "Microsoft", ANALYTICS, "com/microsoft/appcenter/analytics/"),
    ("Umeng", "Alibaba", ANALYTICS, "com/umeng/"),
    ("AppLog", "ByteDance", ANALYTICS, "com/bytedance/applog/"),
    ("Sensors Data", "Sensors Data", ANALYTICS, "com/sensorsdata/analytics/"),
    ("Statsig", "Statsig", ANALYTICS, "com/statsig/androidsdk/"),
    ("Optimizely", "Optimizely", ANALYTICS, "com/optimizely/ab/"),
    ("LaunchDarkly", "LaunchDarkly", ANALYTICS, "com/launchdarkly/sdk/android/"),
    ("Localytics", "Upland", ANALYTICS, "com/localytics/"),

    ("Crashlytics", "Google", CRASHES, "com/google/firebase/crashlytics/ com/crashlytics/android/"),
    ("Sentry", "Sentry", CRASHES, "io/sentry/"),
    ("Bugsnag", "SmartBear", CRASHES, "com/bugsnag/android/"),
    ("Instabug", "Instabug", CRASHES, "com/instabug/library/"),
    ("Embrace", "Embrace", CRASHES, "io/embrace/android/"),
    ("App Center Crashes", "Microsoft", CRASHES, "com/microsoft/appcenter/crashes/"),
    ("Bugly", "Tencent", CRASHES, "com/tencent/bugly/"),

    ("Firebase Performance", "Google", TELEMETRY, "com/google/firebase/perf/"),
    ("Datadog", "Datadog", TELEMETRY, "com/datadog/android/"),
    ("New Relic", "New Relic", TELEMETRY, "com/newrelic/agent/android/"),
    ("Dynatrace", "Dynatrace", TELEMETRY, "com/dynatrace/android/"),

    ("OneSignal", "OneSignal", MESSAGES, "com/onesignal/"),
    ("Airship", "Airship", MESSAGES, "com/urbanairship/"),
    ("Braze", "Braze", MESSAGES, "com/braze/ com/appboy/"),
    ("CleverTap", "CleverTap", MESSAGES, "com/clevertap/android/"),
    ("MoEngage", "MoEngage", MESSAGES, "com/moengage/"),
    ("WebEngage", "WebEngage", MESSAGES, "com/webengage/sdk/"),
    ("Insider", "Insider", MESSAGES, "com/useinsider/insider/"),
    ("Batch", "Batch", MESSAGES, "com/batch/android/"),
    ("Leanplum", "CleverTap", MESSAGES, "com/leanplum/"),
    ("Swrve", "Swrve", MESSAGES, "com/swrve/sdk/"),
    ("Pushwoosh", "Pushwoosh", MESSAGES, "com/pushwoosh/"),
    ("Iterable", "Iterable", MESSAGES, "com/iterable/iterableapi/"),
    ("Customer.io", "Customer.io", MESSAGES, "io/customer/"),
    ("Bloomreach", "Bloomreach", MESSAGES, "com/exponea/sdk/"),
    ("Emarsys", "SAP", MESSAGES, "com/emarsys/"),

    ("Radar", "Radar", LOCATION, "io/radar/sdk/"),
    ("Foursquare", "Foursquare", LOCATION, "com/foursquare/pilgrim/ com/foursquare/movement/"),
)]

# How the names begin, each with the number of the part it belongs to
STARTS = [(start, number) for number, tracker in enumerate(TRACKERS) for start in tracker.code]

# Collection services that are mostly used by phone apps, on top of those that the engine knows: the end of the name -> company, purpose
HOSTS = {
    "admob.com": ("Google", ADS), "firebaselogging.googleapis.com": ("Google", TELEMETRY), "firebaseremoteconfigrealtime.googleapis.com": ("Google", ANALYTICS),
    "an.facebook.com": ("Meta", ADS), "applovin.com": ("AppLovin", ADS), "applvn.com": ("AppLovin", ADS), "unityads.unity3d.com": ("Unity", ADS),
    "supersonicads.com": ("Unity", ADS), "ironsrc.com": ("Unity", ADS), "ironsrc.mobi": ("Unity", ADS), "isprog.com": ("Unity", ADS), "vungle.com": ("Liftoff", ADS), "liftoff.io": ("Liftoff", ADS),
    "chartboost.com": ("Chartboost", ADS), "inmobi.com": ("InMobi", ADS), "inmobicdn.net": ("InMobi", ADS), "mintegral.com": ("Mintegral", ADS), "rayjump.com": ("Mintegral", ADS),
    "pangle.io": ("ByteDance", ADS), "pangleglobal.com": ("ByteDance", ADS), "pangolin-sdk-toutiao.com": ("ByteDance", ADS), "analytics.tiktok.com": ("ByteDance", ADS), "ads.tiktok.com": ("ByteDance", ADS),
    "fyber.com": ("Digital Turbine", ADS), "inner-active.mobi": ("Digital Turbine", ADS), "adcolony.com": ("Digital Turbine", ADS), "tapjoy.com": ("Unity", ADS), "tapjoyads.com": ("Unity", ADS),
    "startappservice.com": ("Start.io", ADS), "startapp.com": ("Start.io", ADS), "smaato.net": ("Smaato", ADS), "pubmatic.com": ("PubMatic", ADS), "openx.net": ("OpenX", ADS), "casalemedia.com": ("Index Exchange", ADS),
    "3lift.com": ("TripleLift", ADS), "moloco.com": ("Moloco", ADS), "adsmoloco.com": ("Moloco", ADS), "bidmachine.io": ("BidMachine", ADS), "appodeal.com": ("Appodeal", ADS), "bigo.sg": ("Bigo", ADS),
    "ogury.io": ("Ogury", ADS), "presage.io": ("Ogury", ADS), "pubnative.net": ("Verve", ADS), "teads.tv": ("Teads", ADS), "adform.net": ("Adform", ADS), "smartadserver.com": ("Equativ", ADS), "2mdn.net": ("Google", ADS),
    "singular.net": ("Singular", ADS), "appsflyersdk.com": ("AppsFlyer", ADS), "airbridge.io": ("AB180", ADS), "tenjin.com": ("Tenjin", ADS), "tr.snapchat.com": ("Snap", ADS), "ads-twitter.com": ("X", ADS),
    "samsungads.com": ("Samsung", ADS), "ad.xiaomi.com": ("Xiaomi", ADS), "ad.intl.xiaomi.com": ("Xiaomi", ADS), "data.mistat.xiaomi.com": ("Xiaomi", TELEMETRY), "data.mistat.intl.xiaomi.com": ("Xiaomi", TELEMETRY), "tracking.miui.com": ("Xiaomi", TELEMETRY),
    "data.hicloud.com": ("Huawei", ANALYTICS), "dt.hicloud.com": ("Huawei", ANALYTICS), "dt.dbankcloud.cn": ("Huawei", ANALYTICS), "ads.huawei.com": ("Huawei", ADS), "op.hicloud.com": ("Huawei", ADS),
    "appmetrica.yandex.net": ("Yandex", ANALYTICS), "mc.yandex.ru": ("Yandex", ANALYTICS), "mc.yandex.com": ("Yandex", ANALYTICS), "mobile.yandexadexchange.net": ("Yandex", ADS), "an.yandex.ru": ("Yandex", ADS),
    "umeng.com": ("Alibaba", ANALYTICS), "umengcloud.com": ("Alibaba", ANALYTICS), "bugly.qq.com": ("Tencent", CRASHES), "sensorsdata.cn": ("Sensors Data", ANALYTICS),
    "rudderstack.com": ("RudderStack", ANALYTICS), "count.ly": ("Countly", ANALYTICS), "contentsquare.net": ("Contentsquare", ANALYTICS), "uxcam.com": ("UXCam", ANALYTICS), "smartlook.com": ("Cisco", ANALYTICS), "smartlook.cloud": ("Cisco", ANALYTICS),
    "appcenter.ms": ("Microsoft", CRASHES), "instabug.com": ("Instabug", CRASHES), "emb-api.com": ("Embrace", CRASHES), "dynatrace.com": ("Dynatrace", TELEMETRY), "chartbeat.net": ("Chartbeat", ANALYTICS),
    "onesignal.com": ("OneSignal", MESSAGES), "urbanairship.com": ("Airship", MESSAGES), "airship.eu": ("Airship", MESSAGES), "braze.com": ("Braze", MESSAGES), "braze.eu": ("Braze", MESSAGES), "appboy.com": ("Braze", MESSAGES),
    "clevertap-prod.com": ("CleverTap", MESSAGES), "moengage.com": ("MoEngage", MESSAGES), "webengage.com": ("WebEngage", MESSAGES), "useinsider.com": ("Insider", MESSAGES), "batch.com": ("Batch", MESSAGES), "leanplum.com": ("CleverTap", MESSAGES),
    "swrve.com": ("Swrve", MESSAGES), "pushwoosh.com": ("Pushwoosh", MESSAGES), "iterable.com": ("Iterable", MESSAGES), "customer.io": ("Customer.io", MESSAGES), "exponea.com": ("Bloomreach", MESSAGES), "emarsys.net": ("SAP", MESSAGES),
    "radar.io": ("Radar", LOCATION),
}
