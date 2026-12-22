# Installation

ARGUS 2.0 läuft auf Ubuntu und verwandten Distributionen mit Python 3.10 oder
neuer. Das Installationsskript richtet alles Nötige ein: Systempakete,
virtuelle Umgebung, Python-Pakete, Prüfung und Menüeintrag.

## Voraussetzungen

| Anforderung | Details |
| --- | --- |
| Betriebssystem | Ubuntu 22.04 LTS oder neuer (andere Debian-Derivate funktionieren in der Regel ebenfalls) |
| Python | 3.10 oder neuer (`python3 --version`) |
| Internetzugang | Für `pip`, fehlende Systempakete und optionale Online-Abfragen |
| Rechte | Normales Benutzerkonto; `sudo` nur für fehlende Systempakete und den Vulnerability-Scan |
| Speicher | Rund 500 MB für die virtuelle Umgebung mit PySide6 |

## Schnellinstallation

```bash
git clone https://github.com/<DEIN-NAME>/argus2.git
cd argus2
./install.sh
./run.sh
```

Ersetze `<DEIN-NAME>` durch das GitHub-Konto, unter dem das Repository liegt.
Alternativ lädst du auf der GitHub-Seite über **Code → Download ZIP** das
Archiv herunter, entpackst es und rufst im Ordner `./install.sh` auf.

<p align="center">
  <img src="screenshots/installation.png" alt="Ausgabe von ./install.sh nach erfolgreicher Installation" width="620">
</p>

Der Installer führt sechs Schritte aus:

1. **System & Python prüfen** – Python-Version und Paketmanager.
2. **Systempakete** – `nmap`, `python3-venv`, `libxcb-cursor0` und
   `libxkbcommon-x11-0` werden nur installiert, wenn sie fehlen. Ein
   `apt upgrade` findet nicht statt.
3. **Virtuelle Umgebung** – `.venv` im Projektordner wird angelegt oder
   wiederverwendet, `pip` wird aktualisiert.
4. **Python-Pakete** – PySide6, dnspython, aiohttp, requests, paramiko und
   fpdf2 aus `requirements.txt`.
5. **Prüfung** – alle Importe und `compileall` über den Quellcode.
6. **Anwendungsmenü** – Eintrag „ARGUS 2.0“ unter
   `~/.local/share/applications/argus2.desktop`.

Der Installer kann gefahrlos erneut ausgeführt werden.

## Starten

| Befehl | Funktion |
| --- | --- |
| `./run.sh` | Oberfläche starten; DNS- & Subdomain-Recon ohne Root |
| `sudo ./run.sh` | Oberfläche mit Root-Rechten; zusätzlich Vulnerability-Scan |
| `./run.sh --cli example.com` | Recon-Scan auf der Kommandozeile |
| `sudo ./run.sh --cli 192.168.1.10 --no-recon --vuln` | Vulnerability-Scan auf der Kommandozeile |

Ohne `--cli` startet immer die Oberfläche. Nach der Installation findest du
ARGUS 2.0 außerdem im Anwendungsmenü. Der Menüeintrag startet die Oberfläche
ohne Root-Rechte; für den Vulnerability-Scan startest du das Programm aus
einem Terminal mit `sudo`.

Wird ARGUS 2.0 ohne Root gestartet und der Vulnerability-Scan ist aktiv,
fragt die Oberfläche nach dem Start und bietet an, nur den DNS-Recon
auszuführen. Die Kommandozeile bricht in diesem Fall mit einer Fehlermeldung
ab.

## Optionale API-Schlüssel

Die Module NVD und GitHub Advisory funktionieren auch ohne Schlüssel. Mit
Schlüsseln gelten höhere Abfragelimits. Die Schlüssel werden nur aus der
Umgebung gelesen und nicht in Dateien gespeichert.

```bash
# Oberfläche mit Schlüsseln starten
sudo -E env NVD_API_KEY="dein-nvd-key" GITHUB_TOKEN="dein-github-token" ./run.sh

# Kommandozeile
NVD_API_KEY="dein-nvd-key" ./run.sh --cli example.com --no-http --no-ct
```

- `NVD_API_KEY`: kostenlos über <https://nvd.nist.gov/developers/request-an-api-key>
- `GITHUB_TOKEN`: Personal Access Token für die GitHub API; ein Token ohne
  zusätzliche Berechtigungen genügt.

Ob Schlüssel erkannt wurden, zeigt der Einstellungsdialog im Tab
**Schwachstellen** unter **Cache & API-Zugänge**.

## Manuelle Installation

Falls du den Installer nicht verwenden möchtest:

```bash
sudo apt update
sudo apt install -y nmap python3-venv libxcb-cursor0 libxkbcommon-x11-0

python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt

./run.sh
```

`./run.sh` und `argus2.py` nutzen automatisch die `.venv` im Projektordner,
falls sie vorhanden ist.

## Installation prüfen

```bash
./run.sh --version      # gibt ARGUS 2.0 2.0.0 · Cyber Sentinel's aus
./run.sh --help         # zeigt alle Kommandozeilenoptionen
nmap --version          # wird für den Vulnerability-Scan benötigt
```

## Deinstallation

```bash
rm -rf ~/.config/argus2 ~/.cache/argus
rm -f ~/.local/share/applications/argus2.desktop
```

Danach den Projektordner löschen. Die Konfiguration liegt in
`~/.config/argus2/settings.json`, die Caches in `~/.cache/argus`.

## Fehlerbehebung

| Symptom | Ursache und Lösung |
| --- | --- |
| `Qt platform plugin "xcb" could not be loaded` | Es fehlen Qt-Bibliotheken. `sudo apt install libxcb-cursor0 libxkbcommon-x11-0` und danach `./install.sh` erneut ausführen. |
| `python3-venv` fehlt beim Anlegen der Umgebung | `sudo apt install python3-venv` |
| „Vulnerability-Scan benötigt Root-Rechte“ | Oberfläche mit `sudo ./run.sh` starten oder in der Oberfläche nur den DNS-Recon ausführen. |
| Oberfläche startet mit `sudo` nicht (X11) | Der X-Server erlaubt dem Root-Konto keinen Zugriff. Einmalig `xhost +si:localuser:root` ausführen, danach `sudo ./run.sh`. Zum Aufheben: `xhost -si:localuser:root`. |
| `nmap: Kommando nicht gefunden` | `sudo apt install nmap` oder `./install.sh` erneut ausführen. |
| NVD- oder GitHub-Modul meldet Ratelimits | Optional `NVD_API_KEY` bzw. `GITHUB_TOKEN` setzen (siehe oben) oder den Lauf später wiederholen. Die Caches werden 24 Stunden genutzt. |
| CT-Logs nicht erreichbar | `crt.sh` ist zeitweise überlastet. Der Scan läuft weiter; die Option **CT-Logs** lässt sich in der Sidebar abwählen. |
| Oberfläche auf einem Server ohne Bildschirm | `--cli` verwenden oder die Oberfläche über eine X11-Weiterleitung starten. |
| Wordlist fehlt | `wordlists/top1000.txt` muss im Projektordner liegen; bei eigenen Dateien prüfen, ob die Datei lesbar ist und gültige Namen enthält. |
