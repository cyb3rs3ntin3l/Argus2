# Mitwirken

Danke, dass du ARGUS 2.0 verbessern möchtest. Fehlerberichte, Ideen und Pull
Requests sind willkommen.

## Fehler melden

- Prüfe zuerst, ob es bereits ein passendes Issue gibt.
- Nutze die Vorlage **Fehler melden** und fülle Version, Umgebung und
  Schritte zum Nachstellen aus.
- Hänge Ausgaben aus dem Tab **Protokoll** oder von der Kommandozeile an.
- Entferne API-Schlüssel, Zugangsdaten, private Hostnamen und andere
  sensible Daten aus Logs und Screenshots.
- Sicherheitslücken im Projekt selbst meldest du bitte vertraulich, siehe
  [SECURITY.md](SECURITY.md).

## Entwicklungsumgebung

```bash
git clone https://github.com/<DEIN-NAME>/argus2.git
cd argus2
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt ruff
```

Zum Starten der Oberfläche:

```bash
./run.sh
```

Die Oberfläche lässt sich ohne Bildschirm testen:

```bash
QT_QPA_PLATFORM=offscreen .venv/bin/python -m unittest discover -s tests -v
```

## Prüfungen vor einem Pull Request

```bash
.venv/bin/ruff check .
.venv/bin/python -m compileall -q argus2 argus2.py tests
bash -n install.sh run.sh
QT_QPA_PLATFORM=offscreen .venv/bin/python -m unittest discover -s tests -v
```

Die GitHub-Actions-Pipeline führt Linting, Kompilierung und Smoke-Tests
automatisch aus.

## Stil

- Oberflächentexte, Protokollmeldungen und Dokumentation sind auf Deutsch.
  Bezeichner, Kommentare und Modul-Docstrings im Backend dürfen auf Englisch
  sein, wie in `argus2/core/` üblich.
- Python-Code folgt PEP 8 mit 4 Leerzeichen Einrückung und einer Zeilenlänge
  bis 120 Zeichen. Die Ruff-Konfiguration steht in `pyproject.toml`.
- Keine neuen Abhängigkeiten ohne klaren Grund. Wenn es nicht anders geht,
  ergänze sie in `requirements.txt` und in `install.sh` (Importprüfung).
- Netzwerkaufrufe brauchen Timeouts; laufende Scans müssen sich über
  `cancel_event` bzw. `ScanControl` sauber abbrechen lassen.
- Benutzertexte werden nie als Shell-Befehl zusammengesetzt. Nmap und andere
  Programme immer mit einer Argumentliste ohne `shell=True` starten.

## Pull Requests

1. Einen Branch von `main` anlegen, zum Beispiel `fix/wildcard-filter`.
2. Die Änderung klein und auf ein Thema begrenzt halten.
3. Prüfungen lokal ausführen und im Pull Request beschreiben, was getestet
   wurde.
4. Bei Oberflächenänderungen einen Screenshot anhängen.
5. Keine Überschriften oder Dateien ändern, die nicht zum Thema gehören.

Für Commits sind kurze, aussagekräftige Nachrichten im Imperativ üblich, zum
Beispiel `Wildcard-Filter bei leerer Antwort korrigieren` oder
`PDF-Bericht um Routing-Entscheidungen ergänzen`.

## Tests

Die Smoke-Tests liegen in `tests/test_smoke.py` und decken ab:

- Ziel- und Domainprüfung,
- Laden und Speichern der Konfiguration,
- Aufbau des Hauptfensters und der Tabellenmodelle,
- Export als JSON, TXT und PDF,
- Kommandozeilenoptionen.

Neue Funktionen sollten mindestens einen Smoke-Test oder einen gezielten
Test im selben Stil erhalten. Tests dürfen keine echten Scans gegen fremde
Systeme ausführen und keine Dateien im Benutzerprofil verändern.

## Verhalten

Für das Miteinander gilt der [Verhaltenskodex](CODE_OF_CONDUCT.md).
