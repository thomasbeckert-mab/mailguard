# mailguard

Selbst gehostetes Werkzeug gegen Spam in IMAP-Postfächern – als Docker-Container für Unraid.

mailguard pflegt Whitelists und Blacklists, prüft neue Mails in Gmail, Outlook.com, iCloud und beliebigen
IMAP-Postfächern, verschiebt Treffer in den Spam-Ordner und entfernt sie dort nach einer Frist. Mehrere
Benutzer können mailguard nutzen; jeder sieht nur seine eigenen Postfächer.

- **Regeln:** exakte Adresse, Domain inkl. Subdomains, Wildcard (`*@*.xyz`), Regex, Betreff, beliebiger Header
- **Heuristiken:** DMARC/SPF des eigenen Anbieters, gefälschter Anzeigename („PayPal“ von fremder Domain),
  ähnliche Domains (`paypa1.de`, Punycode, Tippfehler), optional DKIM
- **Online-Listen:** DNSBL, RHSBL, URIBL und DNSWL nach RFC 5782 (z. B. Spamhaus, SpamCop, SURBL)
- **Externe Listen:** einmaliger Import (TXT, CSV, JSON) oder Abo per URL mit Schutz vor kaputten Updates
- **Lernen:** Empfänger aus dem Gesendet-Ordner, Steuerordner `mailguard/Blacklist` und `mailguard/Whitelist`,
  Vorschläge aus zurückgeholten und selbst einsortierten Mails
- **Sicher:** Mails werden nie als gelesen markiert (`BODY.PEEK`), Zugangsdaten verschlüsselt, Dry-Run,
  Sicherheitsgrenze beim Löschen, Regeltester ohne Wirkung aufs Postfach

Die Whitelist gewinnt immer. Reihenfolge: persönliche Whitelist › globale Whitelist › DNSWL ›
persönliche Blacklist › globale Blacklist und Abos › Heuristiken und DNSBL.

---

## Inhalt

1. [Installation auf Unraid](#installation-auf-unraid)
2. [Erster Start und Benutzer](#erster-start-und-benutzer)
3. [Postfächer einrichten](#postfächer-einrichten)
4. [Steuerordner](#steuerordner)
5. [Listen, Abos und DNSBL](#listen-abos-und-dnsbl)
6. [Unbound als eigener Resolver](#unbound-als-eigener-resolver)
7. [Benachrichtigungen](#benachrichtigungen)
8. [Backup](#backup)
9. [Updates](#updates)
10. [Alle Einstellungen](#alle-einstellungen)
11. [Sicherheit](#sicherheit)
12. [Entwicklung und Tests](#entwicklung-und-tests)

---

## Installation auf Unraid

### Mit dem Template (empfohlen)

1. Die Vorlage im Unraid-Terminal herunterladen:
   ```bash
   wget -O /boot/config/plugins/dockerMan/templates-user/my-mailguard.xml https://raw.githubusercontent.com/thomasbeckert-mab/mailguard/master/unraid/mailguard.xml
   ```
2. **Docker → Container hinzufügen → Vorlage: mailguard** wählen.
3. Pflichtfelder ausfüllen:
   - **MAILGUARD_SECRET_KEY** – einmal zufällig erzeugen und **nie wieder ändern**, sonst sind gespeicherte
     Zugangsdaten unlesbar. Zum Beispiel im Unraid-Terminal:
     ```bash
     openssl rand -base64 48 | tr -d '/+=\n' | cut -c1-48
     ```
   - **ADMIN_PASSWORD** – Passwort des ersten Admins (mindestens 10 Zeichen)
4. Ist Port 8080 schon belegt, beim **WebUI-Port** einen anderen Host-Port eintragen (z. B. 8095).
5. **Übernehmen**. Die Datenbank landet in `/mnt/user/appdata/mailguard`, die Migrationen laufen beim Start
   automatisch.

Das Image wird automatisch aus diesem Repository gebaut und unter `ghcr.io/thomasbeckert-mab/mailguard` veröffentlicht
(Tag `latest` für den aktuellen Stand, `1.2.3` für Versionen).

### Mit docker compose

```bash
cp .env.example .env    # MAILGUARD_SECRET_KEY und ADMIN_PASSWORD eintragen
docker compose up -d --build
```

Der Compose-Dienst enthält optional Unbound als eigenen Resolver, siehe [unten](#unbound-als-eigener-resolver).

### Aus dem Quellcode auf dem Server bauen

Wer kein Image aus der Registry verwenden möchte:

```bash
git clone https://github.com/thomasbeckert-mab/mailguard.git /mnt/user/appdata/mailguard-src
cd /mnt/user/appdata/mailguard-src && docker build -t mailguard:latest .
```

Im Template dann `Repository` auf `mailguard:latest` setzen.

---

## Erster Start und Benutzer

1. Weboberfläche öffnen (Unraid: Container-Symbol → **WebUI**) und mit `ADMIN_USER` / `ADMIN_PASSWORD` anmelden.
2. Unter **Profil** das Passwort ändern. `ADMIN_PASSWORD` im Template wirkt nur beim allerersten Start.
3. Weitere Benutzer legt der Admin unter **Administration → Benutzer** an. Dort lassen sich Benutzer auch
   sperren, Passwörter zurücksetzen und Rollen ändern.

Jeder Benutzer sieht nur seine eigenen Postfächer, Listen, Vorschläge und Protokolle – das wird bei jeder
Abfrage auf dem Server geprüft. Der Admin sieht Kennzahlen je Benutzer, aber keine Absender, Betreffs oder
Zugangsdaten fremder Postfächer.

Nach fünf falschen Passworteingaben wird ein Konto 15 Minuten gesperrt. Optional ist die Anmeldung per OIDC
(Authentik, Authelia) oder per Header hinter einem Reverse-Proxy möglich – siehe
[Einstellungen](#alle-einstellungen).

---

## Postfächer einrichten

Unter **Postfächer → Postfach hinzufügen** den Anbieter wählen; Server, Port und Spam-Ordner werden vorbelegt.
„Verbindung testen“ funktioniert schon vor dem Speichern und erkennt Spam-, Papierkorb- und Gesendet-Ordner.

> **Tipp:** Neue Postfächer starten standardmäßig im **Dry-Run** – mailguard protokolliert dann nur, was es tun
> würde. Erst im Protokoll prüfen, dann unter **Bearbeiten** den Dry-Run ausschalten.

Beim ersten Lauf setzt mailguard nur einen Startpunkt; vorhandene Mails bleiben unangetastet. Wer auch die
bestehenden Mails prüfen will, nutzt **Rückwirkend prüfen** (einmalig, z. B. die letzten 30 Tage).

### Gmail – App-Passwort

1. In deinem Google-Konto die **Bestätigung in zwei Schritten** einschalten.
2. Unter <https://myaccount.google.com/apppasswords> ein App-Passwort für „mailguard“ erzeugen.
3. In mailguard die Gmail-Adresse und das 16-stellige App-Passwort eintragen (Leerzeichen sind egal).

Gmail löscht Spam nach 30 Tagen auch selbst. mailguard verschiebt per MOVE – das entfernt das INBOX-Label.

### Gmail – OAuth2 (optional)

Nur nötig, wenn du keine App-Passwörter verwenden willst. Voraussetzung: mailguard ist über eine feste
Adresse erreichbar (`BASE_URL`).

1. In der [Google Cloud Console](https://console.cloud.google.com/) ein Projekt anlegen und die **Gmail API**
   aktivieren.
2. **OAuth-Zustimmungsbildschirm**: Typ „Extern“, App-Name eintragen, dich selbst als Testnutzer hinzufügen.
   Danach die App auf **„In Produktion“** stellen – im Testmodus laufen Refresh-Tokens nach 7 Tagen ab.
   Google zeigt für den Scope `https://mail.google.com/` einen Hinweis „nicht überprüfte App“; für die private
   Nutzung kann man ihn bestätigen.
3. **Anmeldedaten → OAuth-Client-ID → Webanwendung**, autorisierte Weiterleitungs-URI:
   `https://<deine-BASE_URL>/oauth/google/callback`
4. Client-ID und Client-Secret als `GOOGLE_CLIENT_ID` und `GOOGLE_CLIENT_SECRET` eintragen, Container neu
   starten. Beim Gmail-Postfach erscheint dann „Mit Google anmelden (OAuth2)“.

### Outlook.com / Hotmail / Live

Microsoft hat die Passwort-Anmeldung für private Konten abgeschaltet – es geht nur per OAuth2. mailguard nutzt
den **Gerätecode-Flow**; dafür braucht mailguard keine öffentliche Adresse.

App-Registrierung in **Microsoft Entra ID** (einmalig):

1. <https://entra.microsoft.com> → **App-Registrierungen → Neue Registrierung**.
2. Name: `mailguard`. Unterstützte Kontotypen: **Nur persönliche Microsoft-Konten** (oder „Konten in einem
   beliebigen Organisationsverzeichnis und persönliche Microsoft-Konten“). Keine Umleitungs-URI eintragen.
3. In der App unter **Authentifizierung** → **Öffentliche Clientflows zulassen: Ja** → Speichern.
4. Unter **API-Berechtigungen → Berechtigung hinzufügen → Von meiner Organisation verwendete APIs →
   Office 365 Exchange Online → Delegierte Berechtigungen → `IMAP.AccessAsUser.All`** hinzufügen
   (für persönliche Konten wird die Berechtigung bei der Anmeldung abgefragt; der Eintrag schadet nicht).
5. Die **Anwendungs-ID (Client)** als `MS_CLIENT_ID` eintragen, `MS_TENANT` bleibt `consumers`. Container neu
   starten.

In mailguard das Outlook-Postfach anlegen, **Gerätecode anfordern**, auf <https://microsoft.com/devicelogin>
den angezeigten Code eingeben und mit dem Outlook-Konto anmelden. Die Seite merkt die Bestätigung von selbst.

mailguard erneuert die Tokens automatisch und speichert sie verschlüsselt. Läuft ein Refresh-Token ab
(z. B. nach einer Passwortänderung bei Microsoft), steht das Postfach auf **„Neu anmelden“** und du wirst
benachrichtigt.

### iCloud

1. Unter <https://account.apple.com> → **Anmeldung und Sicherheit → App-spezifische Passwörter** ein Passwort für
   „mailguard“ erstellen (setzt die Zwei-Faktor-Authentifizierung voraus).
2. In mailguard die **vollständige iCloud-Adresse** und das app-spezifische Passwort eintragen.

### Andere IMAP-Server

Server, Port, Verschlüsselung (SSL/TLS oder STARTTLS), Benutzer und Passwort frei eintragen. Unter
**Bearbeiten → Erweitert** lassen sich die Hostnamen-Muster des eigenen Servers für `Received`-Header und
`Authentication-Results` einstellen; ohne Angabe leitet mailguard sie aus Adresse und Server ab.

### Optionen je Postfach

| Option | Bedeutung |
|---|---|
| Zu prüfende Ordner | Standard `INBOX`, mehrere durch Komma |
| Löschfrist | höchstens `SPAM_RETENTION_DAYS`, nur verkürzbar |
| Gesendet-Ordner als Whitelist lernen | Empfänger der letzten 24 Monate, danach neue (Standard an) |
| Steuerordner | siehe unten (Standard an) |
| IDLE | neue Mails in der INBOX sofort erkennen statt nur im Intervall |
| Dry-Run | nur protokollieren |

---

## Steuerordner

mailguard legt in jedem Postfach zwei Ordner an (Name anpassbar, abschaltbar):

| Ordner | Wirkung |
|---|---|
| `mailguard/Blacklist` | Absender kommt auf deine Blacklist, die Mail wandert in den Spam-Ordner |
| `mailguard/Whitelist` | Absender kommt auf deine Whitelist, die Mail wandert in die INBOX |

So pflegst du deine Listen bequem aus jedem Mailprogramm, auch am Handy: Mail einfach in den passenden Ordner
ziehen. Je Postfach lässt sich einstellen, ob die **Adresse** (Standard) oder die **ganze Domain** gelernt wird.
Legst du drei Adressen derselben Domain in den Blacklist-Ordner, schlägt mailguard vor, gleich die ganze Domain
zu sperren. Jede Aktion steht im Protokoll mit Quelle „Steuerordner“. Im Dry-Run sind die Steuerordner aus.

Außerdem lernt mailguard aus dem, was du selbst tust (unter **Vorschläge**, nie automatisch übernommen):

- Holst du eine von mailguard verschobene Mail zurück in die INBOX, wird der Absender als Whitelist-Kandidat
  vorgeschlagen – mit der Regel, die gegriffen hat, und der Möglichkeit, sie für dich abzuschalten. Die Mail wird
  nicht erneut verschoben.
- Schiebst du selbst Mails in den Spam-Ordner, wird der Absender als Blacklist-Kandidat vorgeschlagen.

---

## Listen, Abos und DNSBL

**Listen & Regeln:** Einträge per Schnelleingabe anlegen (Regeltyp, Wert, gilt für alle oder ein Postfach,
Kommentar). Globale Einträge des Admins und abonnierte Listen lassen sich mit **„Für mich aus“** für dich
abschalten, ebenso einzelne Heuristiken. Import und Export als TXT, CSV oder JSON.

**Regeltester:** Mail-Header einfügen oder eine Mail aus dem Postfach wählen. mailguard zeigt Schritt für
Schritt, welche Regeln greifen würden und warum – mit Absender-IP, Authentifizierung und DNSBL-Antworten.
Im Postfach passiert dabei nichts.

### Externe Listen abonnieren

Unter **Abos & DNSBL → Abo hinzufügen** eine Vorlage wählen (z. B. Wegwerf-E-Mail-Domains) oder eine eigene
HTTPS-Adresse eintragen. mailguard lädt die Liste im eingestellten Intervall (Standard täglich), beachtet
ETag/Last-Modified und ersetzt die Einträge vollständig. Ist eine neue Version **leer oder mehr als 50 %
kleiner**, wird sie verworfen und die alte bleibt aktiv. Formate: eine Zeile je Eintrag (`#` für Kommentare,
auch hosts-Format), CSV, JSON oder der Export von mailguard. Größenlimit 50 MB.

Der Admin legt globale Abos an; Benutzer eigene, wenn `ALLOW_USER_SUBSCRIPTIONS=true`.

### DNSBL (Online-Reputationslisten)

Unter **Abos & DNSBL → DNSBL hinzufügen** aus einer Vorlage wählen. Standardmäßig ist keine Liste aktiv.
Vor dem Einschalten **„Testeintrag prüfen“** und die verlinkten **Nutzungsbedingungen** beachten.

| Vorlage | Typ | Hinweis |
|---|---|---|
| Spamhaus ZEN | IP | kostenlos mit Fair-Use-Regel, braucht eigenen Resolver |
| Spamhaus DBL | Domain + Links | braucht eigenen Resolver |
| Spamhaus ZRD | Domain + Links | nur mit kostenlosem DQS-Schlüssel (`SPAMHAUS_DQS_KEY`) |
| SpamCop | IP | |
| Mailspike | IP | |
| Barracuda BRBL | IP | kostenlose Registrierung des Resolvers nötig |
| SURBL | Links | kostenlos für kleine Installationen |
| URIBL | Links | braucht eigenen Resolver |
| DNSWL.org | Whitelist | Treffer wirkt als Whitelist, braucht eigenen Resolver |

SORBS ist nicht dabei – die Liste wurde im Juni 2024 abgeschaltet. Fehlercodes der Listen (z. B.
`127.255.255.254` bei Spamhaus) zählen nie als Treffer; nach fünf Fehlern in Folge pausiert mailguard die Liste.
Die Absender-IP stammt aus dem ersten `Received`-Header deines eigenen Anbieters; lässt sie sich nicht sicher
bestimmen, wird die IP-Prüfung für diese Mail übersprungen statt zu raten.

---

## Unbound als eigener Resolver

Spamhaus, URIBL und DNSWL.org beantworten Anfragen über öffentliche Resolver (8.8.8.8, 1.1.1.1, oft auch den
Router des Providers) nicht oder nur mit Fehlercodes. Ein eigener, **rekursiver** Resolver löst das.

Wichtig: Das Image `mvance/unbound` leitet in der Standardeinstellung alle Anfragen an Cloudflare weiter. Für
DNSBL muss diese Weiterleitung aus sein – dafür liegt im Repository die leere Datei
[`docker/unbound/forward-records.conf`](docker/unbound/forward-records.conf).

### Auf Unraid

```bash
mkdir -p /mnt/user/appdata/unbound
wget -O /mnt/user/appdata/unbound/forward-records.conf https://raw.githubusercontent.com/thomasbeckert-mab/mailguard/master/docker/unbound/forward-records.conf
```

```bash
docker run -d --name unbound --restart unless-stopped -p 5335:53/udp -p 5335:53/tcp -v /mnt/user/appdata/unbound/forward-records.conf:/opt/unbound/etc/unbound/forward-records.conf:ro mvance/unbound:1.22.0
```

Dann bei mailguard `DNSBL_RESOLVER=<IP-des-Unraid-Servers>:5335` setzen (z. B. `192.168.1.10:5335`) und den
Container neu starten. Unter **Abos & DNSBL** steht danach „Eigener Resolver: …“, und „Testeintrag prüfen“
sollte bei Spamhaus ZEN `127.0.0.2` melden.

### Mit docker compose

```bash
docker compose --profile unbound up -d
```

und in `.env`: `DNSBL_RESOLVER=172.20.0.53`.

Direkt nach dem Start ist der Cache von Unbound leer; die ersten Abfragen einzelner Listen können dann
scheitern. mailguard macht in dem Fall ohne DNSBL-Ergebnis weiter. Nach wenigen Minuten antworten die Listen
in 10–50 ms.

---

## Benachrichtigungen

Unter **Profil → Benachrichtigungen** eine [Apprise-URL](https://github.com/caronc/apprise/wiki) eintragen,
z. B. `ntfys://ntfy.sh/mein-thema`, `gotifys://host/token`, `tgram://bot-token/chat-id` oder
`mailtos://user:pass@mail.example.org`, und mit „Testnachricht senden“ prüfen.

Benachrichtigt wird bei Anmeldefehlern eines Postfachs, abgelaufenen Tokens und wenn der Aufräumlauf die
Sicherheitsgrenze erreicht. Admins bekommen zusätzlich Fehler bei globalen Abos und pausierte globale DNSBLs.

---

## Backup

Alles Wichtige liegt in **`/mnt/user/appdata/mailguard`** (SQLite-Datenbank `mailguard.db` mit `-wal`/`-shm`).

- Mit dem Plugin **Appdata Backup** (Community Applications) sichern; es stoppt den Container währenddessen.
- Von Hand: Container stoppen, den Ordner kopieren, Container starten.
- **`MAILGUARD_SECRET_KEY` gehört zum Backup!** Ohne denselben Schlüssel sind gespeicherte Passwörter und
  Tokens nach einer Wiederherstellung unlesbar. Unraid speichert ihn im Template auf dem USB-Stick
  (`/boot/config/plugins/dockerMan/templates-user/my-mailguard.xml`) – den Stick also mitsichern
  oder den Schlüssel zusätzlich im Passwortmanager ablegen.

Wiederherstellen: Ordner zurückspielen, Container mit demselben Schlüssel starten.

---

## Updates

- **Unraid:** In der Docker-Übersicht bei mailguard **Update** wählen (bzw. „Nach Updates suchen“).
- **docker compose:** `docker compose pull && docker compose up -d` (bzw. `--build` beim Bauen aus dem Quellcode).
- **Aus dem Quellcode:** `git pull`, neu bauen, Container neu erstellen.

Datenbank-Migrationen laufen beim Start automatisch. Vor größeren Updates ein Backup machen. Beim Stoppen
beendet mailguard laufende Arbeiten sauber (SIGTERM, bis 30 Sekunden).

---

## Alle Einstellungen

| Variable | Standard | Bedeutung |
|---|---|---|
| `MAILGUARD_SECRET_KEY` | – | **Pflicht.** Schlüssel für Zugangsdaten und Tokens – nie ändern |
| `ADMIN_USER` / `ADMIN_PASSWORD` | – | Erster Admin, wird beim ersten Start angelegt |
| `SPAM_RETENTION_DAYS` | `30` | Tage bis zum Entfernen aus dem Spam-Ordner (je Postfach nur verkürzbar) |
| `SPAM_DELETE_SCOPE` | `mailguard` | `mailguard` = nur selbst verschobene Mails, `all` = alles im Spam-Ordner |
| `TRASH_BEFORE_DELETE` | `true` | erst in den Papierkorb statt sofort löschen |
| `DELETE_SAFETY_LIMIT` | `500` | Aufräumen bricht ab, wenn mehr Mails betroffen wären |
| `POLL_INTERVAL_MINUTES` | `5` | Prüfintervall |
| `DRY_RUN` | `false` | global nur simulieren |
| `LOG_RETENTION_DAYS` | `90` | Aufbewahrung des Protokolls |
| `ALLOW_REGISTRATION` | `false` | Selbstregistrierung erlauben |
| `ALLOW_USER_SUBSCRIPTIONS` | `true` | Benutzer dürfen eigene Abos und DNSBLs anlegen |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | – | optional, Gmail per OAuth2 |
| `MS_CLIENT_ID` / `MS_TENANT` | – / `consumers` | für Outlook.com |
| `BASE_URL` | – | öffentliche URL (für Google-OAuth, OIDC; mit `https://` sichere Cookies) |
| `OIDC_ISSUER` / `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | – | optional, Anmeldung per OIDC |
| `AUTH_PROXY_HEADER` | – | optional, Header-Anmeldung hinter Reverse-Proxy |
| `DNSBL_RESOLVER` | – | eigener Resolver, z. B. `192.168.1.10:5335` |
| `SPAMHAUS_DQS_KEY` | – | optionaler Spamhaus-DQS-Schlüssel |
| `PUID` / `PGID` / `TZ` / `LOG_LEVEL` | `99` / `100` / `Europe/Berlin` / `INFO` | |

Zeitgesteuerte Jobs: Prüfung im Intervall, Aufräumen täglich um 03:00, Abos alle 30 Minuten (je nach
Intervall des Abos), Protokollbereinigung um 04:30 – jeweils in der Zeitzone `TZ`.

---

## Sicherheit

- mailguard läuft im Container nicht als root, sondern als `PUID:PGID` (Unraid: `nobody:users`).
- Zugangsdaten, Tokens, DNSBL-Schlüssel und Apprise-URLs werden mit Fernet verschlüsselt gespeichert. Passwörter
  der Benutzer mit Argon2id. Passwörter und Tokens erscheinen nie in den Logs.
- Für den Zugriff aus dem Internet mailguard **hinter einen Reverse-Proxy mit HTTPS** stellen (z. B. Nginx
  Proxy Manager) und `BASE_URL` auf die `https://`-Adresse setzen.
- `AUTH_PROXY_HEADER` nur setzen, wenn mailguard ausschließlich über den Proxy erreichbar ist – sonst könnte
  jeder den Header selbst schicken.
- Gelöscht werden immer nur gezielt die betroffenen Mails (`UID EXPUNGE`); kann ein Server weder `MOVE` noch
  `UIDPLUS`, verschiebt mailguard dort nichts.

---

## Entwicklung und Tests

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/pytest
```

Integrationstests gegen einen echten IMAP-Server (GreenMail im Container) – das Skript startet GreenMail,
führt die Tests aus und räumt danach auf. Standardmäßig per SSH auf `root@unraid`, mit `MG_DOCKER_SSH=` lokal:

```bash
scripts/integration-test.sh
```

Lokal starten (ohne Scheduler):

```bash
MAILGUARD_CONFIG_DIR=./config MAILGUARD_SECRET_KEY=dev ADMIN_USER=admin ADMIN_PASSWORD=dev-passwort-1 MAILGUARD_DISABLE_SCHEDULER=1 .venv/bin/uvicorn app.main:app --reload
```

Aufbau: `app/auth`, `app/providers` (gmail, outlook, icloud, generic), `app/imap`, `app/rules` (ein Modul je
Regeltyp), `app/dnsbl`, `app/lists`, `app/learning`, `app/jobs`, `app/events`, `app/services`, `app/web`,
`app/db`. Neue Regeltypen sind Plugins mit `evaluate(message, ctx) -> list[Hit]`; jede Regel hat ein Gewicht,
und die Engine liefert alle Treffer – die Grundlage für das Punktesystem in Phase 2.

Texte der Oberfläche stehen als `_("…")` in den Vorlagen. Für eine Übersetzung:

```bash
pybabel extract -F babel.cfg -o app/web/locale/messages.pot .
```
