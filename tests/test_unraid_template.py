"""Unraid-Template: gültig, vollständig, Geheimnisse verdeckt, passt zu .env.example und README."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VARS = {
    "SPAM_RETENTION_DAYS", "SPAM_DELETE_SCOPE", "TRASH_BEFORE_DELETE", "DELETE_SAFETY_LIMIT", "POLL_INTERVAL_MINUTES",
    "DRY_RUN", "LOG_RETENTION_DAYS", "MAILGUARD_SECRET_KEY", "ADMIN_USER", "ADMIN_PASSWORD", "ALLOW_REGISTRATION",
    "ALLOW_USER_SUBSCRIPTIONS", "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "MS_CLIENT_ID", "MS_TENANT", "BASE_URL",
    "OIDC_ISSUER", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "AUTH_PROXY_HEADER", "DNSBL_RESOLVER", "SPAMHAUS_DQS_KEY",
    "PUID", "PGID", "TZ", "LOG_LEVEL",
}
SECRETS = {"MAILGUARD_SECRET_KEY", "ADMIN_PASSWORD", "GOOGLE_CLIENT_SECRET", "OIDC_CLIENT_SECRET", "SPAMHAUS_DQS_KEY"}


def configs():
    root = ET.parse(ROOT / "unraid" / "mailguard.xml").getroot()
    return root, {c.get("Target"): c for c in root.findall("Config")}


def test_template_complete_and_masked():
    root, cfg = configs()
    assert VARS <= set(cfg)
    for name in SECRETS:
        assert cfg[name].get("Mask") == "true", name
        assert not (cfg[name].text or "").strip(), f"{name} darf keinen Wert enthalten"
    assert cfg["/config"].text == "/mnt/user/appdata/mailguard"
    assert cfg["8080"].get("Type") == "Port"
    assert root.find("WebUI").text == "http://[IP]:[PORT:8080]/"
    assert root.find("Icon").text.endswith("unraid/mailguard.png") and (ROOT / "unraid" / "mailguard.png").exists()
    for c in cfg.values():
        assert c.get("Description"), c.get("Name")


def test_defaults_match_settings():
    from app.config import Settings

    _, cfg = configs()
    s = Settings.from_env({})
    assert cfg["SPAM_RETENTION_DAYS"].text == str(s.spam_retention_days)
    assert cfg["DELETE_SAFETY_LIMIT"].text == str(s.delete_safety_limit)
    assert cfg["POLL_INTERVAL_MINUTES"].text == str(s.poll_interval_minutes)
    assert cfg["MS_TENANT"].text == s.ms_tenant and cfg["TZ"].text == s.tz


def test_env_example_and_readme_list_all_vars():
    env = (ROOT / ".env.example").read_text()
    readme = (ROOT / "README.md").read_text()
    env_vars = set(re.findall(r"^([A-Z_]+)=", env, re.M))
    assert VARS <= env_vars
    assert all(v in readme for v in VARS)


CA_CATEGORIES = {
    "Backup:", "Cloud:", "Downloaders:", "GameServers:", "HomeAutomation:", "Productivity:", "Security:",
    "Tools:", "Tools:System", "Tools:Utilities", "Network:Web", "Network:DNS", "Network:Proxy",
    "Network:Management", "Network:Messenger", "Network:VPN", "Network:Privacy", "Network:Other", "Other:",
}


def test_community_applications_metadata():
    root, _ = configs()
    for tag in ("Name", "Repository", "Category", "Icon", "Overview", "Project", "Support", "TemplateURL"):
        assert (root.find(tag).text or "").strip(), tag
    assert set(root.find("Category").text.split()) <= CA_CATEGORIES
    assert root.find("TemplateURL").text.endswith("/master/unraid/mailguard.xml")
    profile = ET.parse(ROOT / "ca_profile.xml").getroot()
    assert profile.tag == "CommunityApplications"
    assert (profile.find("Profile").text or "").strip()
    assert profile.find("Icon").text == root.find("Icon").text
