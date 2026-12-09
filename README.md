# mailguard

Self-hosted spam filter for IMAP mailboxes – packaged as a Docker container for Unraid.

mailguard maintains whitelists and blacklists, checks new mail in Gmail, Outlook.com, iCloud and any IMAP
mailbox, moves matches to the spam folder and removes them from there after a retention period. Several users
can share one mailguard instance; each user only sees their own mailboxes.

More documentation is in the [wiki](https://github.com/thomasbeckert-mab/mailguard/wiki).

- **Rules:** exact address, domain including subdomains, wildcard (`*@*.xyz`), regex, subject, any header
- **Heuristics:** DMARC/SPF as reported by your own provider, spoofed display names ("PayPal" from a foreign
  domain), lookalike domains (`paypa1.de`, punycode, typos), optional DKIM
- **Online lists:** DNSBL, RHSBL, URIBL and DNSWL per RFC 5782 (e.g. Spamhaus, SpamCop, SURBL)
- **External lists:** one-time import (TXT, CSV, JSON) or subscription by URL with protection against broken updates
- **Learning:** recipients from the Sent folder, control folders `mailguard/Blacklist` and `mailguard/Whitelist`,
  suggestions from rescued mail and mail you sort yourself
- **Safe:** mail is never marked as read (`BODY.PEEK`), credentials are encrypted, dry run,
  safety limit for deletions, rule tester without any effect on the mailbox

The whitelist always wins. Order: personal whitelist › global whitelist › DNSWL ›
personal blacklist › global blacklist and subscriptions › heuristics and DNSBL.

---

## Contents

1. [Installation on Unraid](#installation-on-unraid)
2. [First start and users](#first-start-and-users)
3. [Setting up mailboxes](#setting-up-mailboxes)
4. [Control folders](#control-folders)
5. [Lists, subscriptions and DNSBL](#lists-subscriptions-and-dnsbl) and [Newsletters](#newsletters)
6. [Unbound as your own resolver](#unbound-as-your-own-resolver)
7. [Notifications](#notifications)
8. [REST API](#rest-api) and [Home Assistant (MQTT)](#home-assistant-mqtt)
9. [Backup](#backup)
10. [Updates](#updates)
11. [All settings](#all-settings)
12. [Security](#security)
13. [Development and tests](#development-and-tests)

---

## Installation on Unraid

### From Community Applications

1. In Unraid open **Apps**, search for **mailguard** and click **Install**.
2. Fill in the two required fields – everything else can stay at its default:
   - **MAILGUARD_SECRET_KEY** – a random key that encrypts stored credentials and tokens. Generate it once and
     **never change it**, otherwise mailguard can no longer read the stored passwords. In the Unraid terminal:
     ```bash
     openssl rand -base64 48 | tr -d '/+=\n' | cut -c1-48
     ```
   - **ADMIN_PASSWORD** – password of the first admin (at least 10 characters). `ADMIN_USER` defaults to `admin`.
3. If port 8080 is already in use, change **WebUI-Port** (e.g. to 8095).
4. **Apply**, then open **WebUI** from the container menu and sign in with `ADMIN_USER` / `ADMIN_PASSWORD`.
   Change the password under **Profile** – the template value only counts on the very first start.
5. Add a mailbox (see [Setting up mailboxes](#setting-up-mailboxes)). New mailboxes start in **dry run**:
   check the log first, then switch dry run off.

Data lives in `/mnt/user/appdata/mailguard` – include that folder in your backup.

**Provider notes**

- **Gmail, iCloud, most IMAP servers:** an app password is enough; no extra settings needed.
- **Outlook.com / Hotmail:** Microsoft only allows OAuth2. Register a free app in Microsoft Entra ID once and set
  `MS_CLIENT_ID` (shown under *Show more settings*) – see [Outlook.com](#outlookcom--hotmail--live). No public
  address is needed (device code flow).
- **Gmail via OAuth2 (optional)** and **OIDC sign-in** need a fixed address in `BASE_URL`, e.g. behind a
  reverse proxy – see [Gmail – OAuth2](#gmail--oauth2-optional).

Support: <https://github.com/thomasbeckert-mab/mailguard/issues>

### With the template (manual)

1. Download the template in the Unraid terminal:
   ```bash
   wget -O /boot/config/plugins/dockerMan/templates-user/my-mailguard.xml https://raw.githubusercontent.com/thomasbeckert-mab/mailguard/master/unraid/mailguard.xml
   ```
2. Choose **Docker → Add Container → Template: mailguard**.
3. Fill in the required fields:
   - **MAILGUARD_SECRET_KEY** – generate it randomly once and **never change it**, otherwise stored
     credentials become unreadable. For example in the Unraid terminal:
     ```bash
     openssl rand -base64 48 | tr -d '/+=\n' | cut -c1-48
     ```
   - **ADMIN_PASSWORD** – password of the first admin (at least 10 characters)
4. If port 8080 is already taken, enter a different host port for **WebUI-Port** (e.g. 8095).
5. **Apply**. The database is stored in `/mnt/user/appdata/mailguard`; migrations run automatically on
   startup.

The image is built automatically from this repository and published as `ghcr.io/thomasbeckert-mab/mailguard`
(tag `latest` for the current state, `1.2.3` for releases).

### With docker compose

```bash
cp .env.example .env    # set MAILGUARD_SECRET_KEY and ADMIN_PASSWORD
docker compose up -d --build
```

The compose file optionally includes Unbound as your own resolver, see [below](#unbound-as-your-own-resolver).

### Building from source on the server

If you don't want to use the image from the registry:

```bash
git clone https://github.com/thomasbeckert-mab/mailguard.git /mnt/user/appdata/mailguard-src
cd /mnt/user/appdata/mailguard-src && docker build -t mailguard:latest .
```

Then set `Repository` to `mailguard:latest` in the template.

---

## First start and users

1. Open the web interface (Unraid: container icon → **WebUI**) and sign in with `ADMIN_USER` / `ADMIN_PASSWORD`.
2. Change the password under **Profil** (Profile). `ADMIN_PASSWORD` in the template only takes effect on the
   very first start.
3. The admin creates further users under **Administration → Benutzer** (Users). Users can also be locked,
   have their passwords reset and their roles changed there.

Each user only sees their own mailboxes, lists, suggestions and logs – this is enforced on the server for every
request. The admin sees statistics per user, but no senders, subjects or credentials of other users' mailboxes.

After five wrong password attempts an account is locked for 15 minutes. Optionally, sign-in via OIDC
(Authentik, Authelia) or via a header behind a reverse proxy is possible – see [settings](#all-settings).

> The web interface is available in German and English. It follows your browser language; you can switch it on
> the sign-in page or in the profile header. Stored texts (log entries, rule reasons, notifications) stay German.
> Menu names in this README are given in German with the English label in parentheses.

---

## Setting up mailboxes

Under **Postfächer → Postfach hinzufügen** (Mailboxes → Add mailbox) choose the provider; server, port and spam
folder are pre-filled. "Verbindung testen" (Test connection) works even before saving and detects the spam,
trash and sent folders.

> **Tip:** New mailboxes start in **dry run** by default – mailguard then only logs what it would do. Check the
> log first, then switch off dry run under **Bearbeiten** (Edit).

On its first run mailguard only sets a starting point; existing mail is left untouched. To check existing mail
as well, use **Rückwirkend prüfen** (Check retroactively; one-time, e.g. the last 30 days).

### Gmail – app password

1. Enable **2-Step Verification** in your Google account.
2. Create an app password for "mailguard" at <https://myaccount.google.com/apppasswords>.
3. Enter the Gmail address and the 16-character app password in mailguard (spaces don't matter).

Gmail also deletes spam after 30 days on its own. mailguard moves mail with MOVE – this removes the INBOX label.

### Gmail – OAuth2 (optional)

Only needed if you don't want to use app passwords. Requirement: mailguard is reachable at a fixed
address (`BASE_URL`).

1. Create a project in the [Google Cloud Console](https://console.cloud.google.com/) and enable the **Gmail API**.
2. **OAuth consent screen**: type "External", enter an app name, add yourself as a test user.
   Then set the app to **"In production"** – in testing mode refresh tokens expire after 7 days.
   For the scope `https://mail.google.com/` Google shows an "unverified app" warning; for private use you can
   confirm it.
3. **Credentials → OAuth client ID → Web application**, authorized redirect URI:
   `https://<your-BASE_URL>/oauth/google/callback`
4. Set the client ID and client secret as `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` and restart the
   container. The Gmail mailbox then shows "Mit Google anmelden (OAuth2)" (Sign in with Google).

### Outlook.com / Hotmail / Live

Microsoft has disabled password sign-in for personal accounts – only OAuth2 works. mailguard uses the
**device code flow**, so mailguard does not need a public address.

App registration in **Microsoft Entra ID** (one-time):

1. <https://entra.microsoft.com> → **App registrations → New registration**.
2. Name: `mailguard`. Supported account types: **Personal Microsoft accounts only** (or "Accounts in any
   organizational directory and personal Microsoft accounts"). Do not enter a redirect URI.
3. In the app under **Authentication** → **Allow public client flows: Yes** → Save.
4. Under **API permissions → Add a permission → APIs my organization uses →
   Office 365 Exchange Online → Delegated permissions → `IMAP.AccessAsUser.All`** add the permission
   (for personal accounts the permission is requested during sign-in; the entry doesn't hurt).
5. Set the **Application (client) ID** as `MS_CLIENT_ID`; `MS_TENANT` stays `consumers`. Restart the
   container.

In mailguard, create the Outlook mailbox, click **Gerätecode anfordern** (Request device code), enter the
displayed code at <https://microsoft.com/devicelogin> and sign in with the Outlook account. The page notices the
confirmation by itself.

mailguard renews the tokens automatically and stores them encrypted. If a refresh token expires
(e.g. after a password change at Microsoft), the mailbox shows **"Neu anmelden"** (Sign in again) and you are
notified.

### iCloud

1. At <https://account.apple.com> → **Sign-In and Security → App-Specific Passwords** create a password for
   "mailguard" (requires two-factor authentication).
2. Enter the **full iCloud address** and the app-specific password in mailguard.

### Other IMAP servers

Enter server, port, encryption (SSL/TLS or STARTTLS), user and password freely. Under
**Bearbeiten → Erweitert** (Edit → Advanced) you can set the hostname patterns of your own server for `Received`
headers and `Authentication-Results`; if left empty, mailguard derives them from the address and server.

### Options per mailbox

| Option | Meaning |
|---|---|
| Folders to check | default `INBOX`, several separated by commas |
| Retention period | at most `SPAM_RETENTION_DAYS`, can only be shortened |
| Learn Sent folder as whitelist | recipients of the last 24 months, then new ones (default on) |
| Control folders | see below (default on) |
| IDLE | detect new mail in the INBOX immediately instead of only at the interval |
| Dry run | log only |

---

## Control folders

mailguard creates two folders in every mailbox (name configurable, can be disabled):

| Folder | Effect |
|---|---|
| `mailguard/Blacklist` | the sender is added to your blacklist, the mail moves to the spam folder |
| `mailguard/Whitelist` | the sender is added to your whitelist, the mail moves to the INBOX |

This lets you maintain your lists from any mail client, including on your phone: just drag the mail into the
matching folder. Per mailbox you can choose whether the **address** (default) or the **whole domain** is learned.
If you put three addresses of the same domain into the blacklist folder, mailguard suggests blocking the whole
domain. Every action appears in the log with source "Steuerordner" (control folder). In dry run the control
folders are disabled.

mailguard also learns from what you do yourself (under **Vorschläge** / Suggestions, never applied
automatically):

- If you move a mail that mailguard moved back to the INBOX, the sender is suggested as a whitelist candidate –
  together with the rule that matched and the option to disable it for you. The mail is not moved again.
- If you move mail to the spam folder yourself, the sender is suggested as a blacklist candidate.

---

## Lists, subscriptions and DNSBL

**Listen & Regeln** (Lists & rules): add entries via quick entry (rule type, value, applies to all mailboxes or
one, comment). Global entries from the admin and subscribed lists can be disabled for yourself with
**"Für mich aus"** (Off for me), as can individual heuristics. Import and export as TXT, CSV or JSON.

**Regeltester** (Rule tester): paste mail headers or pick a mail from the mailbox. mailguard shows step by step
which rules would match and why – including sender IP, authentication and DNSBL responses. Nothing happens in
the mailbox.

### Subscribing to external lists

Under **Abos & DNSBL → Abo hinzufügen** (Subscriptions & DNSBL → Add subscription) choose a preset (e.g.
disposable email domains) or enter your own HTTPS URL. mailguard downloads the list at the configured interval
(default daily), honours ETag/Last-Modified and replaces the entries completely. If a new version is **empty or
more than 50 % smaller**, it is discarded and the old one stays active. Formats: one entry per line (`#` for
comments, hosts format too), CSV, JSON or mailguard's own export. Size limit 50 MB.

The admin creates global subscriptions; users can create their own if `ALLOW_USER_SUBSCRIPTIONS=true`.

### DNSBL (online reputation lists)

Under **Abos & DNSBL → DNSBL hinzufügen** (Add DNSBL) choose a preset. By default no list is active.
Before enabling one, use **"Testeintrag prüfen"** (Check test entry) and read the linked **terms of use**.

| Preset | Type | Note |
|---|---|---|
| Spamhaus ZEN | IP | free under a fair-use policy, needs your own resolver |
| Spamhaus DBL | Domain + links | needs your own resolver |
| Spamhaus ZRD | Domain + links | only with a free DQS key (`SPAMHAUS_DQS_KEY`) |
| SpamCop | IP | |
| Mailspike | IP | |
| Barracuda BRBL | IP | free registration of the resolver required |
| SURBL | Links | free for small installations |
| URIBL | Links | needs your own resolver |
| DNSWL.org | Whitelist | a hit acts as whitelist, needs your own resolver |

SORBS is not included – the list was shut down in June 2024. Error codes returned by the lists (e.g.
`127.255.255.254` at Spamhaus) never count as hits; after five errors in a row mailguard pauses the list.
The sender IP is taken from the first `Received` header of your own provider; if it cannot be determined
reliably, the IP check is skipped for that mail instead of guessing.


### Exporting and importing settings

Under **Profil → Export & Import** (Profile → Export & import) you can download all of your settings as a JSON
file: lists, shared lists (without members), what you switched off, mailbox options, subscriptions, DNSBLs
and newsletter and profile options. Passwords, tokens, keys and the Apprise URL are never included. An import
only adds: existing entries stay, duplicates are skipped, and mailbox options go to your mailboxes with the
same address (mailboxes are never created). DNSBLs that need a key are imported switched off.

### Shared lists

Under **Listen & Regeln → Geteilt** (Lists & rules → Shared) you can create a shared black- or whitelist, for
example a family list. Invite other users by user name and decide whether they may add and remove entries.
The entries apply to every member and all of their mailboxes. Members see only the list name, the entries
and the user names, never anyone's mailboxes. Members can leave a list at any time.

### Contacts as whitelist (CardDAV)

Under **Abos & DNSBL → Abo hinzufügen** (Subscriptions & DNSBL → Add subscription), "Kontakte als Whitelist
(CardDAV)" (contacts as whitelist) puts every e-mail address from your address book on your personal
whitelist and refreshes the list regularly. You can enter the server (mailguard finds the address books) or
an address book URL directly:

- iCloud: `https://contacts.icloud.com` with your Apple ID and an app-specific password
- Nextcloud: `https://cloud.example.org/remote.php/dav` (an app password is recommended)

Google only offers CardDAV with OAuth and is not supported. The password is stored encrypted. The shrink
protection of subscriptions applies here too.

### Newsletters

mailguard recognizes newsletters by `List-Unsubscribe`, `List-Id` and `Precedence: bulk` and lists them
under **Newsletter**. Spam always takes priority. If you set a **Newsletter-Ordner** (newsletter folder) for
a mailbox (Postfächer → Bearbeiten, i.e. Mailboxes → Edit), newsletters are moved there and the folder is
created if needed. Senders on your whitelist always stay in the inbox. If you move a newsletter back to the
inbox, or undo the move in the log, that list stays in the inbox from then on. You can also switch this per
newsletter on the overview page.

**Als Spam** (mark as spam) puts the newsletter's sender on your blacklist and moves the mails from that sender
that are already in the inbox, in the other checked folders and in the newsletter folder to the spam folder.
mailguard finds them with a search on the mail server. Your whitelist still takes priority. Every move shows
up in the log and can be undone there. New issues go straight to spam.

**Unsubscribe with one click** uses the standard from RFC 8058. mailguard sends a single `POST` to the
newsletter's https address. This works only when the newsletter offers it, when your mail server confirmed
the sender (DMARC, or SPF/DKIM without DMARC) and after you confirm. As a safeguard against addresses in
foreign mails, mailguard accepts only https targets that resolve to public IP addresses and follows no
redirects. Optionally the sender is put on the blacklist at the same time. Newsletters that only offer
unsubscribing by mail get a "Per Mail abmelden" link (unsubscribe by mail) that opens your mail program.

---

## Unbound as your own resolver

Spamhaus, URIBL and DNSWL.org do not answer queries via public resolvers (8.8.8.8, 1.1.1.1, often also your
ISP's router), or only with error codes. Your own **recursive** resolver solves this.

Important: by default the image `mvance/unbound` forwards all queries to Cloudflare. For DNSBL this forwarding
must be off – that's what the empty file
[`docker/unbound/forward-records.conf`](docker/unbound/forward-records.conf) in this repository is for.

### On Unraid

```bash
mkdir -p /mnt/user/appdata/unbound
wget -O /mnt/user/appdata/unbound/forward-records.conf https://raw.githubusercontent.com/thomasbeckert-mab/mailguard/master/docker/unbound/forward-records.conf
```

```bash
docker run -d --name unbound --restart unless-stopped -p 5335:53/udp -p 5335:53/tcp -v /mnt/user/appdata/unbound/forward-records.conf:/opt/unbound/etc/unbound/forward-records.conf:ro mvance/unbound:1.22.0
```

Then set `DNSBL_RESOLVER=<IP-of-the-Unraid-server>:5335` for mailguard (e.g. `192.168.1.10:5335`) and restart
the container. **Abos & DNSBL** then shows "Eigener Resolver: …" (Own resolver), and "Testeintrag prüfen" should
report `127.0.0.2` for Spamhaus ZEN.

### With docker compose

```bash
docker compose --profile unbound up -d
```

and in `.env`: `DNSBL_RESOLVER=172.20.0.53`.

Right after startup Unbound's cache is empty; the first queries to individual lists may fail. mailguard then
continues without a DNSBL result. After a few minutes the lists answer in 10–50 ms.

---

## Notifications

Under **Profil → Benachrichtigungen** (Profile → Notifications) enter an
[Apprise URL](https://github.com/caronc/apprise/wiki), e.g. `ntfys://ntfy.sh/my-topic`, `gotifys://host/token`,
`tgram://bot-token/chat-id` or `mailtos://user:pass@mail.example.org`, and check it with
"Testnachricht senden" (Send test message).

You are notified about sign-in errors of a mailbox, expired tokens and when the cleanup run hits the safety
limit. Admins additionally get errors of global subscriptions and paused global DNSBLs.

---

## REST API

For scripts and home automation. Create a token under **Profil → API-Tokens** (Profile → API tokens): give it
a name, choose "Lesen" (read) or "Lesen & Ändern" (read and write) and optionally an expiry. The token
(`mg_…`) is shown only once; mailguard stores only its hash.

```bash
curl -H "Authorization: Bearer mg_…" https://mailguard.example.org/api/v1/stats
```

A token has exactly the rights of its user. Read tokens cover `/me`, `/stats`, `/mailboxes`, `/rules`,
`/suggestions` and `/log`. Write tokens can also add, change and delete list entries, accept or dismiss
suggestions, start a check (`/run`) and undo actions. The API accepts only the bearer token, not the browser
session. Tokens stop working when they expire, when they are revoked, when the user is deactivated or when an
admin resets the user's password. The interactive documentation is at `/docs`.

### Home Assistant (MQTT)

Set `MQTT_HOST` (plus `MQTT_USER` and `MQTT_PASSWORD` if your broker needs them, e.g. the Mosquitto add-on)
and mailguard announces itself through MQTT discovery. No YAML is needed. Every user with mailboxes gets a
device with "Spam heute" (spam today), "Spam 7 Tage" (spam in 7 days), "Offene Vorschläge" (open
suggestions) and "Postfach-Problem" (mailbox problem). Every mailbox gets a device with spam today, status,
"Fehler" (error, with the last error as an attribute), "Neu anmelden nötig" (sign-in expired), last run and
dry-run.

States are sent as retained JSON to `mailguard/user/<id>/state` and `mailguard/mailbox/<id>/state`, and
availability to `mailguard/status` (last will). mailguard updates them every minute and a few seconds after
each hit or error. It never publishes senders or subjects. Deleted mailboxes disappear from Home Assistant.
The connection status is shown under **Administration → System**.

### Prometheus

With `METRICS_ENABLED=true` mailguard serves metrics at `/metrics`. If you also set `METRICS_TOKEN`, scrapes
need that token:

```yaml
scrape_configs:
  - job_name: mailguard
    authorization: { credentials: "<METRICS_TOKEN>" }
    static_configs: [{ targets: ["unraid:8095"] }]
```

The metrics cover the whole instance: spam moved by hit type (`mailguard_mails_moved_total{reason=…}`),
rescued and deleted mails, spam in the last 24 hours, mails waiting for deletion, mailboxes by provider and
status, `mailguard_mailbox_up` and the last run per mailbox ID, active list entries, subscriptions, global
DNSBL queries, hits, errors and response times, and the MQTT connection. They contain no senders, subjects,
addresses or user names.

---

## Backup

Everything important is in **`/mnt/user/appdata/mailguard`** (SQLite database `mailguard.db` with `-wal`/`-shm`).

- Back up with the **Appdata Backup** plugin (Community Applications); it stops the container meanwhile.
- Manually: stop the container, copy the folder, start the container.
- **`MAILGUARD_SECRET_KEY` is part of the backup!** Without the same key, stored passwords and tokens are
  unreadable after a restore. Unraid stores it in the template on the USB flash drive
  (`/boot/config/plugins/dockerMan/templates-user/my-mailguard.xml`) – so back up the flash drive too,
  or additionally keep the key in your password manager.

Restore: copy the folder back and start the container with the same key.

---

## Updates

- **Unraid:** in the Docker overview choose **Update** for mailguard (or "Check for updates").
- **docker compose:** `docker compose pull && docker compose up -d` (or `--build` when building from source).
- **From source:** `git pull`, rebuild, recreate the container.

Database migrations run automatically on startup. Make a backup before larger updates. On stop mailguard
finishes running work cleanly (SIGTERM, up to 30 seconds).

---

## All settings

| Variable | Default | Meaning |
|---|---|---|
| `MAILGUARD_SECRET_KEY` | – | **Required.** Key for credentials and tokens – never change it |
| `ADMIN_USER` / `ADMIN_PASSWORD` | – | First admin, created on first start |
| `SPAM_RETENTION_DAYS` | `30` | Days until removal from the spam folder (per mailbox it can only be shortened) |
| `SPAM_DELETE_SCOPE` | `mailguard` | `mailguard` = only mail moved by mailguard, `all` = everything in the spam folder |
| `TRASH_BEFORE_DELETE` | `true` | move to trash first instead of deleting immediately |
| `DELETE_SAFETY_LIMIT` | `500` | cleanup aborts if more mails would be affected |
| `POLL_INTERVAL_MINUTES` | `5` | check interval |
| `DRY_RUN` | `false` | simulate only, globally |
| `LOG_RETENTION_DAYS` | `90` | log retention |
| `DIGEST_HOUR` | `7` | hour (local `TZ`) of the daily spam digest; "Not spam" links need `BASE_URL` |
| `MQTT_HOST` | – | MQTT broker for Home Assistant; empty = off |
| `MQTT_PORT` | `1883` | broker port (`8883` by default with `MQTT_TLS`) |
| `MQTT_USER` / `MQTT_PASSWORD` | – | broker login |
| `MQTT_TLS` | `false` | connect with TLS |
| `MQTT_PREFIX` | `mailguard` | topic prefix for states and availability |
| `MQTT_DISCOVERY_PREFIX` | `homeassistant` | Home Assistant discovery prefix |
| `METRICS_ENABLED` | `false` | serve Prometheus metrics at `/metrics` |
| `METRICS_TOKEN` | – | require `Authorization: Bearer <token>` for `/metrics` (also turns it on) |
| `RSPAMD_URL` | – | optional rspamd, e.g. `http://rspamd:11333`; its verdict adds points |
| `RSPAMD_PASSWORD` | – | password header for rspamd, if set there |
| `ALLOW_REGISTRATION` | `false` | allow self-registration |
| `ALLOW_USER_SUBSCRIPTIONS` | `true` | users may create their own subscriptions and DNSBLs |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | – | optional, Gmail via OAuth2 |
| `MS_CLIENT_ID` / `MS_TENANT` | – / `consumers` | for Outlook.com |
| `BASE_URL` | – | public URL (for Google OAuth, OIDC; with `https://` cookies are marked secure) |
| `OIDC_ISSUER` / `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | – | optional, sign-in via OIDC |
| `AUTH_PROXY_HEADER` | – | optional, header sign-in behind a reverse proxy |
| `DNSBL_RESOLVER` | – | your own resolver, e.g. `192.168.1.10:5335` |
| `SPAMHAUS_DQS_KEY` | – | optional Spamhaus DQS key |
| `PUID` / `PGID` / `TZ` / `LOG_LEVEL` | `99` / `100` / `Europe/Berlin` / `INFO` | |

Scheduled jobs: check at the interval, cleanup daily at 03:00, subscriptions every 30 minutes (depending on
each subscription's interval), log cleanup at 04:30 – all in the time zone `TZ`.

---

## Security

- mailguard does not run as root inside the container but as `PUID:PGID` (Unraid: `nobody:users`).
- Credentials, tokens, DNSBL keys and Apprise URLs are stored encrypted with Fernet; user passwords are hashed
  with Argon2id, API tokens with SHA-256. Passwords and tokens never appear in the logs.
- For access from the internet, put mailguard **behind a reverse proxy with HTTPS** (e.g. Nginx Proxy Manager)
  and set `BASE_URL` to the `https://` address.
- Only set `AUTH_PROXY_HEADER` if mailguard is reachable exclusively through the proxy – otherwise anyone could
  send the header themselves.
- Only the affected mails are ever deleted (`UID EXPUNGE`); if a server supports neither `MOVE` nor `UIDPLUS`,
  mailguard doesn't move anything there.

---

## Development and tests

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/pytest
```

Integration tests against a real IMAP server (GreenMail in a container) – the script starts GreenMail, runs the
tests and cleans up afterwards. By default via SSH on `root@unraid`, locally with `MG_DOCKER_SSH=`:

```bash
scripts/integration-test.sh
```

Run locally (without scheduler):

```bash
MAILGUARD_CONFIG_DIR=./config MAILGUARD_SECRET_KEY=dev ADMIN_USER=admin ADMIN_PASSWORD=dev-password-1 MAILGUARD_DISABLE_SCHEDULER=1 .venv/bin/uvicorn app.main:app --reload
```

Layout: `app/auth`, `app/providers` (gmail, outlook, icloud, generic), `app/imap`, `app/rules` (one module per
rule type), `app/dnsbl`, `app/lists`, `app/learning`, `app/jobs`, `app/events`, `app/services`, `app/web`,
`app/db`. New rule types are plugins with `evaluate(message, ctx) -> list[Hit]`; every rule has a weight,
and the engine returns all hits – the foundation for the scoring system planned for phase 2.

UI texts are marked as `_("…")` in the templates. To create a translation:

```bash
pybabel extract -F babel.cfg -o app/web/locale/messages.pot .
```

---

## License

[MIT](LICENSE)
