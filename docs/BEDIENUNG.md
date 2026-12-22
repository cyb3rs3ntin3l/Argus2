# Bedienung

Diese Anleitung führt durch einen vollständigen Beispielscan mit der
Oberfläche und zeigt danach Einstellungen, Vulnerability-Scan und
Kommandozeile. Als Beispiel dient `example.com`, die von der IANA für
Dokumentation und Tests bereitgestellte Domain. Für dieses Beispiel werden
keine Root-Rechte benötigt.

## Überblick über das Fenster

<p align="center">
  <img src="screenshots/main-window.png" alt="Startfenster von ARGUS 2.0" width="100%">
</p>

Das Fenster besteht aus fünf Bereichen:

- **Sidebar links**: Ziel, Scan-Bereiche, Wordlist, Parallelität, DNS-Typen,
  Schnelloptionen, Scan-Profil, Prüfmodule und Auth-Wortlisten. Darunter
  liegen **SCAN STARTEN**, **Pause** und **Stop**. Der Bereich ist scrollbar.
- **Kopfzeile**: Zielname, Statusanzeige (zum Beispiel `BEREIT` oder
  `FERTIG`), Root-Kennzeichnung, **Einstellungen** und **Export**.
- **Statuskarten**: Subdomains, Web live, DNS-Records, Dienste, Funde und
  Kritisch, jeweils mit Live-Zähler.
- **Ergebnisbereich**: Tabs für **Subdomains**, **DNS-Records**, **Dienste**,
  **Funde** und **Protokoll**, rechts oben das Filterfeld. Unter den Tabellen
  zeigt die Detailkarte die Werte der ausgewählten Zeile.
- **Statusleiste**: Zustand, aktuelle Tätigkeit, Zähler und Fortschrittsbalken.

## Beispiel: DNS-Recon für example.com

### 1. Ziel eingeben

Trage `example.com` oder `https://example.com` in das Feld **ZIEL-URL / HOST**
ein. Die Oberfläche erkennt die Basis-Domain automatisch und zeigt sie unter
dem Feld an (`Basis: example.com`). Mehrere Ziele nacheinander werden als
Verlauf im Auswahlfeld angeboten.

<p align="center">
  <img src="screenshots/target.png" alt="Ziel example.com im Startfenster" width="100%">
</p>

Unter **SCAN-BEREICHE** sind standardmäßig beide Bereiche aktiv. Für dieses
Beispiel deaktivierst du **Vulnerability-Scan (Nmap)**, damit nur der DNS- und
Subdomain-Recon läuft. Ohne diese Änderung erscheint beim Start ein Hinweis,
dass der Vulnerability-Scan Root-Rechte benötigt; dort kannst du **Nur
DNS-Recon starten** wählen.

Die übrigen Einstellungen bleiben auf den Standardwerten:

| Option | Wert im Beispiel | Bedeutung |
| --- | --- | --- |
| Wordlist | Top 1000 (Standard) | 1.000 häufige Subdomain-Namen |
| Parallelität | 150 | gleichzeitige DNS-Abfragen |
| DNS-Typen | Alle | A, AAAA, MX, NS, TXT, SOA, CNAME, CAA, SRV, PTR, DS, DNSKEY |
| Wildcard-Treffer filtern | an | erkennt Wildcard-DNS und blendet Treffer aus |
| HTTP-Status prüfen | an | Status, Server, Titel und finale URL pro Host |
| CT-Logs (crt.sh) | an | ergänzt Hostnamen aus Certificate Transparency |
| Service- & E-Mail-Records | an | DMARC, DKIM, MTA-STS, BIMI, TLS-RPT, SRV |

Eigene Wordlists lädst du über den Button **…** oder per Drag & Drop auf das
Fenster. Ein Name pro Zeile; Kommentarzeilen mit `#` werden ignoriert.

### 2. Scan starten

Klicke auf **SCAN STARTEN** oder drücke `Strg + Enter`. Der Button wechselt
auf **SCAN LÄUFT …**, die Statusanzeige auf `LÄUFT`, und Treffer erscheinen
während des Scans.

<p align="center">
  <img src="screenshots/scan-running.png" alt="Laufender DNS-Scan mit ersten Ergebnissen" width="100%">
</p>

- **Pause** hält den DNS-Recon an; laufende Abfragen werden noch beendet.
  Ein gleichzeitig laufender Vulnerability-Scan läuft weiter. Mit
  **FORTSETZEN** geht es weiter.
- **Stop** bzw. `Esc` bricht beide Teile ab. Laufende Abfragen und
  Nmap-Prozesse werden beendet.

Im Beispiel ist der Scan nach wenigen Sekunden abgeschlossen.

### 3. Subdomains ansehen

<p align="center">
  <img src="screenshots/results.png" alt="Ergebnisse im Tab Subdomains" width="100%">
</p>

Der Tab **Subdomains · 1** zeigt den gefundenen Host `www.example.com`.
Die Statuskarten fassen den Lauf zusammen: 1 Subdomain, 1 Web-Ziel live,
26 DNS-Records. Die Statusanzeige steht auf `FERTIG`.

- Jede Zeile zeigt Host, Status (`LIVE` oder `DNS`), IPv4, IPv6, CNAME,
  HTTP-Status, Titel bzw. Server und Quelle.
- Klicke eine Zeile an, um sie in der Detailkarte unten vollständig zu sehen.
- Klicke auf einen Spaltenkopf, um zu sortieren.
- Tippe in das **Filtern…**-Feld rechts oben, um alle Tabellen zu
  durchsuchen. Mehrere Begriffe werden UND-verknüpft.
- Rechtsklick auf eine Zeile bietet **Host kopieren**, **Adressen kopieren**
  und, wenn eine HTTP-URL vorliegt, **Im Browser öffnen**.
- `Strg + C` kopiert die aktuell markierte Zelle.

### 4. DNS-Records ansehen

Wechsle zum Tab **DNS-Records · 26**. Dort stehen alle abgefragten Records,
sortiert nach Typ und Name, mit TTL und Wert.

<p align="center">
  <img src="screenshots/dns-records.png" alt="DNS-Records im Tab DNS-Records" width="100%">
</p>

Im Beispiel enthält die Liste unter anderem A- und AAAA-Adressen, MX, NS,
SOA, SPF- und DMARC-Einträge, DKIM-Selektoren sowie DS und DNSKEY. Über das
Kontextmenü kopierst du Wert, Name oder die ganze Zeile.

### 5. Protokoll prüfen

Der Tab **Protokoll** zeigt jeden Schritt mit Zeitstempel und Ebene (`INFO`,
`OK`, `HINWEIS`, `FEHLER`, `NMAP`, `ROUTING`, `MODUL`).

<p align="center">
  <img src="screenshots/log.png" alt="Protokoll des Beispielscans" width="100%">
</p>

Hier stehen zum Beispiel die verwendeten Nameserver, die Zahl der
Wordlist-Kandidaten, gefundene Hosts und ob CT-Logs erreichbar waren. Ist
`crt.sh` gerade nicht erreichbar, erscheint ein Hinweis; der Scan läuft
weiter.

### 6. Ergebnisse exportieren

Der Button **Export** öffnet ein Menü mit diesen Formaten:

| Menüpunkt | Inhalt |
| --- | --- |
| Subdomains als CSV / JSON | Host, Adressen, CNAME, HTTP-Daten, Quelle, Wildcard, TTL |
| DNS-Records als CSV / JSON | Typ, Name, TTL, Wert |
| Dienste als CSV | Port, Protokoll, Status, Dienst, Produkt, Version, Extras, CPE, Banner, Skripte |
| Funde als CSV / JSON | Schweregrad, Score, Quelle, Kennung, Titel, Beschreibung, Nachweis, CPE, CVSS, Referenzen |
| Alles als JSON | Recon- und Vulnerability-Ergebnisse in einer Datei |
| TXT-Bericht / PDF-Bericht | vollständiger Schwachstellen-Bericht; nur nach einem Vulnerability-Scan |

Nach jedem Export erscheint eine kurze Bestätigung in der Statusleiste, und
das Protokoll nennt den gespeicherten Pfad. In den Einstellungen lässt sich
unter **Ausgabe** ein automatischer JSON-Bericht nach jedem Scan aktivieren.

## Einstellungen

Klicke auf **Einstellungen** oder drücke `Strg + ,`. Der Dialog hat fünf Tabs:

<p align="center">
  <img src="screenshots/settings.png" alt="Einstellungsdialog, Tab DNS" width="680">
</p>

- **DNS**: Resolver-Vorlage (System, Cloudflare, Google, Quad9, OpenDNS oder
  eigene Nameserver), Timeout, Wiederholungen, Record-Typen, Service-Records,
  AXFR.
- **Enumeration**: Parallelität, Rate-Limit, Wildcard-Erkennung und -Filter,
  CT-Logs und Timeout, Rekursionstiefe, Permutationen, Basis-Domain-Override,
  zusätzliche Namen und DKIM-Selektoren.
- **HTTP-Prüfung**: ein/aus, Timeout, Schemata, zusätzliche Ports,
  TLS-Zertifikatsprüfung, Redirects und Parallelität.
- **Schwachstellen**: Standard-Scanprofil, Standard-Prüfmodule, Cache-Pfade,
  Cache leeren und Status der API-Schlüssel.
- **Ausgabe**: Exportordner, automatischer JSON-Bericht, Protokoll beim Start
  leeren.

<p align="center">
  <img src="screenshots/settings-vulnerability.png" alt="Einstellungsdialog, Tab Schwachstellen" width="680">
</p>

Änderungen werden mit **Übernehmen** gespeichert und gelten für den nächsten
Scan. Die Datei liegt unter `~/.config/argus2/settings.json`. Beim ersten
Start übernimmt ARGUS 2.0 vorhandene Einstellungen aus
`~/.config/cs-recon/settings.json` oder `~/.config/crimson-recon/settings.json`.

## Vulnerability-Scan mit Root-Rechten

Der Vulnerability-Scan kombiniert Nmap mit den Prüfmodulen und benötigt
Root-Rechte. Starte die Oberfläche dafür mit:

```bash
sudo ./run.sh
```

Die Kennzeichnung in der Kopfzeile wechselt auf `ROOT · AKTIV`. Gehe dann so
vor:

1. Ziel eingeben: Domain, URL oder IP-Adresse (IP-Adressen sind nur für den
   Vulnerability-Scan möglich; deaktiviere dafür **DNS- & Subdomain-Recon**).
2. **Vulnerability-Scan (Nmap)** aktiviert lassen.
3. In der Sidebar unter **SCAN-PROFIL** ein Profil wählen.
4. Unter **PRÜFMODULE** die gewünschten Module aktivieren.
5. Optional unter **AUTH-WORTLISTEN** eigene Benutzer- oder Passwortlisten
   laden. Ohne eigene Listen gelten die integrierten Top-100-Listen.
6. **SCAN STARTEN**.

| Profil | Nmap-Aufruf (Kurzform) | Wofür |
| --- | --- | --- |
| Fast Scan | `-sV --version-intensity 2 -F -Pn` | schneller Überblick über die Top-100-Ports |
| Regular Scan | `-sV --version-intensity 5 -Pn` | Standardlauf mit Top-1000-Ports |
| Intensiv Scan | `-sV --version-intensity 9 -Pn -p-` | alle 65.535 TCP-Ports |
| Max Scan | `-sS -sU -p T:1-65535,U:1-100 -sV --version-intensity 7 -Pn` | TCP und Top-100-UDP mit SYN-Stealth und 300 s Host-Timeout |

| Modul | Aufgabe |
| --- | --- |
| NVD-Schwachstellen | gleicht erkannte CPEs gegen die NVD-API 2.0 ab (24-h-Cache) |
| GitHub Advisory | sucht Open-Source-Pakete und verknüpfte CVEs in der GitHub Advisory Database |
| Exploit-DB | prüft Produkte, Versionen und CVEs gegen den Exploit-DB-Index (24-h-Cache) |
| Heuristik & Auth | prüft HTTP-Header, TLS-Zertifikat, Cookies und Banner und testet Standard-Zugangsdaten für SSH, FTP, Telnet und HTTP Basic Auth |

Während des Scans erscheinen Dienste im Tab **Dienste** und Funde im Tab
**Funde**. Die Statuskarten zeigen zusätzlich die Zahl kritischer Funde. Im
Tab **Funde** filterst du über die Chips **Alle**, **Kritisch**, **Hoch**,
**Mittel**, **Niedrig** und **Info**. Ein Doppelklick auf einen Fund öffnet
die vollständigen Funddetails mit Beschreibung, Nachweis, CPE, CVSS-Vektor
und Referenzen. Nach Abschluss stehen im **Export**-Menü auch **TXT-Bericht**
und **PDF-Bericht** bereit.

Nur Systeme scannen, für die eine ausdrückliche Erlaubnis vorliegt.

## Kommandozeile

Ohne `--cli` startet `./run.sh` die Oberfläche. Mit `--cli` läuft derselbe
Funktionsumfang ohne Bildschirm:

<p align="center">
  <img src="screenshots/cli.png" alt="CLI-Recon-Scan für example.com" width="100%">
</p>

Der gezeigte Aufruf

```bash
./run.sh --cli example.com --no-service --no-ct --no-http \
  --json bericht.json --csv subdomains.csv
```

gibt den Fortschritt auf `stderr` aus, schreibt `bericht.json` und
`subdomains.csv` und fasst am Ende Subdomains und DNS-Records auf `stdout`
zusammen. `--no-service`, `--no-ct` und `--no-http` überspringen die
Service-Records, CT-Logs und HTTP-Prüfung; ohne diese Optionen gelten die
Einstellungen aus der Konfigurationsdatei.

Weitere Beispiele:

```bash
# Vollständiger Recon-Scan mit Standard-Wordlist
./run.sh --cli example.com --json bericht.json --csv subdomains.csv

# Eigene Wordlist, Cloudflare-Resolver, 250 parallele Abfragen
./run.sh --cli example.com --wordlist eigene.txt --resolver Cloudflare --concurrency 250

# Recon und Vulnerability-Scan (benötigt Root)
sudo ./run.sh --cli example.com --vuln --profile regular \
  --modules nvd,github,exploitdb,heuristics --txt bericht.txt --pdf bericht.pdf

# Nur Vulnerability-Scan auf eine IP, ohne Recon
sudo ./run.sh --cli 192.168.1.10 --no-recon --vuln --profile fast --txt ip_bericht.txt

# Weniger Ausgabe
./run.sh --cli example.com -q --json bericht.json
```

| Option | Bedeutung |
| --- | --- |
| `--cli` | Scan ohne Oberfläche ausführen (Ziel als Argument nötig) |
| `--wordlist`, `-w` | eigene Subdomain-Wordlist |
| `--concurrency` | parallele DNS-Abfragen |
| `--timeout` | Timeout pro DNS-Abfrage in Sekunden |
| `--base` | Basis-Domain überschreiben |
| `--resolver` | `System`, `Cloudflare`, `Google`, `Quad9`, `OpenDNS` oder `custom` |
| `--nameserver` | eigener Nameserver, mehrfach angebbar |
| `--no-http`, `--no-ct`, `--no-service` | HTTP-Prüfung, CT-Logs oder Service-Records überspringen |
| `--json`, `--csv` | Ergebnisse als JSON bzw. Subdomains als CSV speichern |
| `--vuln` | Vulnerability-Scan ausführen (benötigt Root) |
| `--no-recon` | nur Vulnerability-Scan (zusammen mit `--vuln`) |
| `--profile` | `fast`, `regular`, `intensive` oder `max` |
| `--modules` | kommagetrennte Liste aus `nvd`, `github`, `exploitdb`, `heuristics` oder `none` |
| `--username-wordlist`, `--password-wordlist` | eigene Listen für die Auth-Prüfung |
| `--txt`, `--pdf` | Schwachstellen-Bericht speichern (benötigt `--vuln`) |
| `--quiet`, `-q` | weniger Ausgabe |

`./run.sh --help` zeigt alle Optionen mit Kurzbeschreibung. Der Exit-Code ist
`0` bei Erfolg, `2` bei ungültigen Argumenten oder fehlenden Root-Rechten und
`1` bei einem Fehler im Vulnerability-Scan.

## Tastenkürzel

| Kürzel | Aktion |
| --- | --- |
| `Strg + Enter` | Scan starten |
| `Esc` | Scan abbrechen |
| `Strg + F` | Filterfeld fokussieren |
| `Strg + ,` | Einstellungen öffnen |
| `Strg + C` | aktuelle Tabellenzelle kopieren |

## Tipps

- **Wildcard-DNS**: Meldet das Protokoll `Wildcard-DNS erkannt`, werden
  Treffer mit denselben Adressen standardmäßig ausgeblendet. Für eine
  vollständige Liste den Filter in den Einstellungen unter **Enumeration**
  abwählen.
- **Geschwindigkeit**: Höhere Parallelität beschleunigt die
  Subdomain-Suche, belastet den Resolver aber stärker. Bei Rate-Limits hilft
  ein anderer Resolver oder ein Rate-Limit in den Einstellungen.
- **Lange Läufe**: Das **Intensiv**- und das **Max**-Profil können je nach
  Ziel mehrere Minuten dauern. Der Fortschritt und das Protokoll bleiben
  währenddessen sichtbar.
- **Zwischenstände**: Über **Export** lassen sich Ergebnisse auch während
  eines laufenden Scans als CSV oder JSON sichern.
- **Konfiguration zurücksetzen**: `~/.config/argus2/settings.json` löschen
  oder umbenennen; beim nächsten Start gelten wieder die Standardwerte.

## Rechtlicher Hinweis

Scanne nur Systeme und Domains, für die eine ausdrückliche Erlaubnis vorliegt.
DNS-Abfragen, Subdomain-Enumeration, Portscans, Vulnerability-Checks,
AXFR-Versuche und Tests von Standard-Zugangsdaten können bei fremden Systemen
unerwünscht oder unzulässig sein. Die Verantwortung für die Nutzung liegt
beim Anwender.
