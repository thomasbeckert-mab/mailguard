from app.providers.base import ProviderProfile, register

GENERIC = register(
    ProviderProfile(
        key="generic",
        name="Anderer IMAP-Server",
        host=None,
        port=993,
        security="ssl",
        auth_types=("password",),
        default_auth="password",
        spam_folder_fallback="Junk",
        hints=("Server, Port, Verschlüsselung und Zugangsdaten frei eingeben.",),
    )
)
