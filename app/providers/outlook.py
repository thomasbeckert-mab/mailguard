from app.providers.base import ProviderProfile, register

OUTLOOK = register(
    ProviderProfile(
        key="outlook",
        name="Outlook.com",
        host="outlook.office365.com",
        port=993,
        security="ssl",
        auth_types=("oauth2",),
        default_auth="oauth2",
        spam_folder_fallback="Junk",
        # Exchange Online schreibt "Authentication-Results: spf=pass (...) ..." ohne authserv-id
        authserv_patterns=("*.outlook.com", "*.protection.outlook.com", "outlook.com"),
        allow_missing_authserv=True,
        received_patterns=("*.outlook.com", "*.outlook.office365.com", "*.hotmail.com"),
        own_networks=("40.92.0.0/15", "40.107.0.0/16", "52.100.0.0/14", "104.47.0.0/17", "2a01:111:f400::/48",
                      "2a01:111:f403::/48", "2603:1000::/24"),
        hints=(
            "Microsoft hat die Passwort-Anmeldung für private Konten abgeschaltet – nur OAuth2.",
            "Anmeldung per Gerätecode: Code auf microsoft.com/devicelogin eingeben.",
        ),
    )
)
