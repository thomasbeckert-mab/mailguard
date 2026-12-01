from app.providers.base import ProviderProfile, register

ICLOUD = register(
    ProviderProfile(
        key="icloud",
        name="iCloud",
        host="imap.mail.me.com",
        port=993,
        security="ssl",
        auth_types=("app_password",),
        default_auth="app_password",
        spam_folder_fallback="Junk",
        # iCloud setzt je Verfahren einen eigenen Header: spf.icloud.com, dkim-verifier.icloud.com, dmarc.icloud.com
        authserv_patterns=("*.icloud.com", "icloud.com"),
        received_patterns=("*.icloud.com", "*.me.com", "*.apple.com"),
        own_networks=("17.0.0.0/8",),
        hints=(
            "Nur mit app-spezifischem Passwort (appleid.apple.com › Anmeldung und Sicherheit).",
            "Benutzername ist die vollständige iCloud-Adresse.",
        ),
    )
)
