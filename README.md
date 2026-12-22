<p align="center">
  <img src="assets/cs-mark.png" width="92" alt="ARGUS 2.0 Logo">
</p>

<h1 align="center">ARGUS 2.0</h1>

<p align="center">
  <strong>DNS- &amp; Subdomain-Recon und Vulnerability-Scan in einem Werkzeug.</strong><br>
  Für Ubuntu · PySide6-Oberfläche · Kommandozeile · von Cyber Sentinel's
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/Lizenz-MIT-e60012?style=flat-square" alt="Lizenz: MIT"></a>
  <img src="https://img.shields.io/badge/Python-3.10%2B-2a2e34?style=flat-square&logo=python&logoColor=white" alt="Python 3.10 oder neuer">
  <img src="https://img.shields.io/badge/PySide6-6.x-41cd52?style=flat-square&logo=qt&logoColor=white" alt="PySide6 6.x">
  <img src="https://img.shields.io/badge/Plattform-Ubuntu-e95420?style=flat-square&logo=ubuntu&logoColor=white" alt="Plattform: Ubuntu">
  <img src="https://img.shields.io/badge/Version-2.0.0-08090b?style=flat-square" alt="Version 2.0.0">
</p>

<p align="center">
  <img src="docs/screenshots/results.png" alt="ARGUS 2.0 – Hauptfenster mit den Ergebnissen eines DNS-Scans" width="100%">
</p>

ARGUS 2.0 combines DNS and subdomain detection with a vulnerability scanner.
You enter a target, select the scan areas, and start the scan. DNS records, subdomains,
HTTP status codes, open ports, services, and vulnerabilities are displayed during the scan.
For automation, the same set of features is available via the command line.

## Funktionen

### DNS- & Subdomain-Recon

- **DNS-Records**: A, AAAA, MX, NS, TXT, SOA, CNAME, CAA, SRV, PTR, DS und
  DNSKEY, einzeln wählbar.
- **Service- und E-Mail-Records**: DMARC, MTA-STS, BIMI, TLS-RPT, gängige
  DKIM-Selektoren und typische SRV-Dienste.
- **Subdomain-Enumeration** mit der mitgelieferten Top-1000-Wordlist oder einer
  eigenen TXT-Datei (Datei-Dialog oder Drag & Drop).
- **Certificate Transparency**: bekannte Hostnamen über crt.sh, optional.
- **HTTP-Prüfung**: Statuscode, Server-Header, Seitentitel und finale URL,
  optional auf zusätzlichen Ports.
- **Wildcard-Erkennung** mit optionalem Ausblenden von Wildcard-Treffern.
- **Erweiterte Optionen**: Rekursion, Permutationen, AXFR-Versuch und
  Reverse-PTR-Lookups.
- **Steuerung**: Start, Pause, Fortsetzen und Stop mit Live-Fortschritt.

### Vulnerability-Scan

- **Nmap-Discovery** in vier Profilen: Fast (Top 100), Regular (Top 1000),
  Intensiv (alle 65.535 TCP-Ports) und Max (TCP + UDP mit SYN-Stealth).
- **NVD-Schwachstellen**: CPE-Abgleich gegen die NVD-API 2.0 mit 24-h-Cache und
  optionalem `NVD_API_KEY`.
- **GitHub Advisory Database**: Paket- und Versionsabfragen sowie
  CVE-Verknüpfung, optional mit `GITHUB_TOKEN`.
- **Exploit-DB**: Abgleich gegen den offiziellen Exploit-DB-Index mit 24-h-Cache.
- **Heuristik & Auth**: HTTP-Header, TLS-Zertifikat, Cookies, Banner,
  Fehlkonfigurationen und Standard-Zugangsdaten für SSH, FTP, Telnet und
  HTTP Basic Auth mit eigenen oder integrierten Top-100-Wortlisten.
- **Dynamisches Routing**: erkannte Dienste werden den aktiven Modulen
  zugeordnet; die Entscheidungen stehen im Protokoll und im Bericht.
- **Funddetails** per Doppelklick: Schweregrad, Score, Beschreibung, Nachweis,
  CPE, CVSS-Vektor und Referenzen.
- **Berichte**: TXT- und PDF-Bericht (fpdf2) für den Vulnerability-Scan.


## Installation

Requirements: Ubuntu (or a related distribution) with Python 3.10
or later and Internet access for package installation. The
installation script requires `sudo` only if system packages are missing.

```bash
git clone https://github.com/cyb3rs3ntin3l/Argus2
cd Argus2
./install.sh
./run.sh
```


Detailed instructions, including screenshots, manual installation,
optional API keys, and troubleshooting, can be found in
INSTALLATION.md.

## Erste Schritte

1. Enter the target, for example, `example.com` or `https://example.com`.
2. Under **Scan Scopes**, select whether to run DNS & Subdomain Recon and/or
   a vulnerability scan.
3. Review the wordlist, parallelism, DNS types, and quick options.
4. For the vulnerability scan, select an Nmap profile and scan modules.
5. **Start the scan** and track the hits in the tabs.
6. Click a row to view the detail card, double-click a finding for full details,
   click a column header to sort, and use the filter field to search.
7. **Export** opens the format menu.

<p align="center">
  <img src="docs/screenshots/scan-running.png" alt="Laufender Scan in ARGUS 2.0" width="100%">
</p>

Step-by-step instructions, including a complete example
(`example.com`) and screenshots of each view, can be found in
USER-GUIDE.md.

### Kommandozeile

```bash
# DNS-/Subdomain-Recon
./run.sh --cli example.com --wordlist wordlists/top1000.txt \
  --json bericht.json --csv subdomains.csv

# Recon und Vulnerability-Scan (benötigt Root)
sudo ./run.sh --cli example.com --vuln --profile regular \
  --modules nvd,github,exploitdb,heuristics --txt bericht.txt --pdf bericht.pdf

# Nur Vulnerability-Scan auf eine IP
sudo ./run.sh --cli 192.168.1.10 --no-recon --vuln --profile fast --txt ip_bericht.txt
```

`./run.sh --help` listet alle Optionen auf. Ohne `--cli` startet die
Oberfläche.

### Tastenkürzel

| Kürzel | Aktion |
| --- | --- |
| `Strg + Enter` | Scan starten |
| `Esc` | Scan abbrechen |
| `Strg + F` | Filterfeld fokussieren |
| `Strg + ,` | Einstellungen öffnen |
| `Strg + C` | aktuelle Tabellenzelle kopieren |


## Network and Privacy

- DNS queries are sent to the selected resolver (default: system resolver).
- Optionally, HTTP/HTTPS requests are sent to discovered hosts and `crt.sh`
  is queried.
- Optionally, the vulnerability scan contacts `nvd.nist.gov`, `api.github.com`
  and the ExploitDB index files; results are cached locally in `~/.cache/argus`
  .
- There is no telemetry, no accounts, and no cloud storage.
- API keys are read only via environment variables and are not
  stored.

## Legal Notice

Only scan systems and domains for which you have explicit permission.
DNS queries, subdomain enumeration, port scans, vulnerability checks,
AXFR attempts, and tests of default credentials may be
unwanted or prohibited on third-party systems. Responsibility for use lies
with the user.
