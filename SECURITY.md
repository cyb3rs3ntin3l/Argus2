# Sicherheit

## Unterstützte Versionen

| Version | Unterstützt |
| --- | --- |
| 2.0.x | ja |
| < 2.0 | nein |

## Schwachstelle im Projekt melden

Melde Sicherheitslücken in ARGUS 2.0 bitte vertraulich, nicht als öffentliches
Issue. Nutze dafür auf GitHub den Bereich **Security → Advisories → Report a
vulnerability** des Repositorys. Falls das nicht möglich ist, kontaktiere die
Maintainer über GitHub und nenne nur die Art des Problems, noch keine
Ausnutzungsdetails.

Bitte gib an:

- betroffene Version und Betriebssystem,
- Datei oder Funktion, die das Problem enthält,
- Schritte zum Nachstellen oder einen kleinen Nachweis,
- mögliche Auswirkungen.

Wir bestätigen den Eingang in der Regel innerhalb von drei Tagen und halten
dich während der Behebung auf dem Laufenden. Nach einem Fix veröffentlichen
wir eine neue Version und, falls sinnvoll, einen Security Advisory mit
Danksagung.

## Geltungsbereich

Dieses Verfahren gilt für den Quellcode in diesem Repository, das
Installationsskript und die mitgelieferten Assets. Es gilt nicht für fremde
Systeme, die mit dem Werkzeug gescannt werden. Für Scans ist ausschließlich
die Erlaubnis des jeweiligen Betreibers maßgeblich.

Bekannte und gewünschte Eigenschaften:

- Der Vulnerability-Scan verlangt Root-Rechte und prüft dies selbst.
- Nmap und andere Programme werden mit einer Argumentliste und ohne Shell
  gestartet.
- API-Schlüssel werden nur aus Umgebungsvariablen gelesen.
- Es gibt keine Telemetrie und keine automatische Datenübertragung außer den
  in der README beschriebenen Abfragen an DNS-Resolver, Zielsysteme, crt.sh,
  NVD, GitHub und Exploit-DB.

## Abhängigkeiten

Abhängigkeiten werden über `requirements.txt` mit Versionsbereichen gepflegt.
Dependabot hält die Pakete und GitHub Actions aktuell. Sicherheitsupdates
werden zeitnah in `main` übernommen.
