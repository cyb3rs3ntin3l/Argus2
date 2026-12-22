# Changelog

Alle wichtigen Änderungen an ARGUS 2.0 werden in dieser Datei festgehalten.
Das Format orientiert sich an [Keep a Changelog](https://keepachangelog.com/de/1.1.0/),
die Versionen folgen [Semantic Versioning](https://semver.org/lang/de/).

## [2.0.0] – 2026-12-22

Erste Veröffentlichung von ARGUS 2.0. Das Werkzeug führt die Funktionen von
ARGUS (Vulnerability-Scan) und CS Recon (DNS- und Subdomain-Recon) in einer
gemeinsamen Anwendung zusammen.

### Hinzugefügt

- Gemeinsame PySide6-Oberfläche im hellen Weiß-Rot-Schwarz-Design mit Sidebar,
  Statuskarten, Tabs für Subdomains, DNS-Records, Dienste, Funde und Protokoll
  sowie Detailkarte für die ausgewählte Zeile.
- DNS- und Subdomain-Recon: Abfrage von A, AAAA, MX, NS, TXT, SOA, CNAME, CAA,
  SRV, PTR, DS und DNSKEY, Service- und E-Mail-Records (DMARC, DKIM, MTA-STS,
  BIMI, TLS-RPT, typische SRV-Dienste), Subdomain-Enumeration mit der
  mitgelieferten Top-1000-Liste oder eigenen Wordlists, Certificate
  Transparency über crt.sh, HTTP-Prüfung von Status, Titel und Server-Header,
  Wildcard-Erkennung, Rekursion, Permutationen, AXFR-Versuch und Reverse-PTR.
- Vulnerability-Scan: Nmap-Discovery in vier Profilen (Fast, Regular, Intensiv,
  Max), dynamisches Routing der erkannten Dienste auf die aktiven Module,
  NVD-Abgleich über CPEs, GitHub Advisory Database, Exploit-DB, Heuristik- und
  Authentifizierungsprüfungen (SSH, FTP, Telnet, HTTP Basic Auth).
- Funddetails mit Schweregrad, Score, Beschreibung, Nachweis, CPE, CVSS-Vektor
  und Referenzen per Doppelklick.
- Export als CSV, JSON, vollständiger JSON-Bericht sowie TXT- und PDF-Bericht
  für den Vulnerability-Scan; optional automatischer JSON-Bericht nach jedem
  Scan.
- Einstellungsdialog mit den Tabs DNS, Enumeration, HTTP-Prüfung,
  Schwachstellen und Ausgabe, inklusive Cache-Verwaltung und Status der
  optionalen API-Schlüssel `NVD_API_KEY` und `GITHUB_TOKEN`.
- Kommandozeilenmodus für Recon- und Vulnerability-Scans ohne Oberfläche.
- Automatisiertes Installationsskript (`install.sh`) mit Systemprüfung,
  Systempaketen, virtueller Umgebung, Verifikation und Eintrag im
  Anwendungsmenü.
- Deutsche Dokumentation mit Installationsanleitung, Bedienungsanleitung,
  Beispielablauf und Screenshots.
- Smoke-Tests und GitHub-Actions-Workflow für Linting, Kompilierung und Tests.

### Bekannt

- Der Vulnerability-Scan benötigt Root-Rechte, weil Nmap SYN- und UDP-Scans
  über geschützte Rohsockets ausführt.
- Die optionalen API-Schlüssel erhöhen nur die Abfragelimits von NVD und
  GitHub; ohne Schlüssel funktionieren beide Module mit niedrigeren Limits.
