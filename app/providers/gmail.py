from app.providers.base import ProviderProfile, register

GMAIL = register(
    ProviderProfile(
        key="gmail",
        name="Gmail",
        host="imap.gmail.com",
        port=993,
        security="ssl",
        auth_types=("app_password", "oauth2"),
        default_auth="app_password",
        spam_folder_fallback="[Gmail]/Spam",
        authserv_patterns=("mx.google.com",),
        received_patterns=("mx.google.com", "*.mx.google.com"),
        own_networks=(
            "209.85.128.0/17", "64.233.160.0/19", "66.102.0.0/20", "66.249.80.0/20", "72.14.192.0/18",
            "74.125.0.0/16", "108.177.8.0/21", "173.194.0.0/16", "172.217.0.0/19", "216.58.192.0/19",
            "2001:4860:4000::/36", "2404:6800:4000::/36", "2607:f8b0:4000::/36", "2800:3f0:4000::/36",
            "2a00:1450:4000::/36", "2c0f:fb50:4000::/36",
        ),
        hints=(
            "App-Passwort erstellen unter myaccount.google.com › Sicherheit › App-Passwörter "
            "(Bestätigung in zwei Schritten nötig).",
            "Gmail löscht Spam nach 30 Tagen auch selbst.",
            "Für OAuth2 muss die Google-App „In Produktion“ sein – im Testmodus laufen Refresh-Tokens "
            "nach 7 Tagen ab.",
        ),
    )
)
