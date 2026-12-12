# Softwaredeck – Anleitung (Deutsch)

Softwaredeck zeigt im GLPI jede Software mit ihren installierten Versionen und sagt dir, was veraltet oder unsicher ist.
Das Plugin **liest nur**: Es schreibt nichts in die GLPI-Datenbank und schickt nichts aus deinem Inventar ins Internet.
Es lädt öffentliche Daten (Support-Enden, Sicherheitslücken, Versionslisten der Hersteller, Paketlisten der
Distributionen) und vergleicht auf deinem Server.

Version 1.6.0 · Autor: Husisusi · <https://github.com/husisusi/softwaredeck> · Lizenz: GPL-3.0-or-later

---

## 1. Installation und Update

1. Release-ZIP `softwaredeck-<version>.zip` herunterladen (enthält nur das Plugin).
2. Entpacken nach `glpi/plugins/softwaredeck` (Ordnername genau `softwaredeck`). Beim Update den alten Ordner ersetzen.
   **Nicht** das ganze Git-Repository nach GLPI kopieren: dort liegen auch Tests (`dev/`) und Doku.
3. Dateirechte: Der Webserver-Benutzer muss das Plugin lesen und in `files/_plugins/` schreiben dürfen
   (z. B. `chown -R www-data:www-data glpi/plugins/softwaredeck`).
4. *Einrichtung → Plugins*: *Softwaredeck* installieren und aktivieren.
5. Ab- und wieder anmelden (GLPI merkt sich das Menü in der Sitzung).
6. *Werkzeuge → Softwareversionen* öffnen. Beim ersten Mal lädt das Plugin die Daten im Hintergrund
   (Banner oben). **Seite offen lassen**: ca. 20–30 Minuten, danach täglich nur die Änderungen.
   Oder den Konsolenbefehl nutzen (Abschnitt 7).

Voraussetzungen: GLPI 11.0 bis 12.0.x, PHP 8.2 oder neuer mit `curl`.

**Intranet / Proxy:** Diese Hosts müssen über den GLPI-Proxy erreichbar sein (oder die Downloads in den Einstellungen abschalten):
`endoflife.date`, `www.cisa.gov`, `raw.githubusercontent.com`, `services.nvd.nist.gov`, `epss.empiricalsecurity.com`
(Ersatz `epss.cyentia.com`), `versionhistory.googleapis.com`, `edgeupdates.microsoft.com`, `api.osv.dev`,
für die Paketlisten `archive.ubuntu.com`, `security.ubuntu.com`, `deb.debian.org`, `security.debian.org`,
`packages.sury.org`, `ppa.launchpadcontent.net`.

## 2. Rechte

| Recht in GLPI | Was man sieht |
|---|---|
| *Software → Lesen* | Übersicht, Berichte, CVE-Ansicht, Reiter auf der Software, CSV, PDF |
| zusätzlich *Computer → Lesen* | Rechnernamen, Benutzer, IP-Adresse, Rechner-Sicht, betroffene Computer in der CVE-Ansicht, Reiter auf dem Computer, Ansible-Inventar |
| *Einrichtung → Ändern* | Einstellungen, Fehlermeldungen der Downloads, Ausnahmen (Risiko akzeptieren) |

Alle Daten nur aus den Entitäten, die der Benutzer gerade aktiv hat.

## 3. Die Farben

| Farbe | Bedeutung |
|---|---|
| grün | aktuell |
| gelb | neuere Version vorhanden, Linie noch unterstützt; oder noch in der Karenzzeit („wird verteilt“); oder nur mit der neuesten Version im GLPI verglichen (`*`) |
| orange | aktuell, aber eine ernste Lücke (CVSS ab 7,0 oder aktiv ausgenutzt) ist für genau diese Version noch offen |
| rot | **Handlungsbedarf, nur mit Beleg**: Support-Ende, unter Mindestversion, Sicherheitsupdate fehlt, bekannte ernste Lücke |
| blau | Risiko von einem Admin befristet akzeptiert |
| grau | keine Bewertung möglich (Grund im „?“) |

Wichtig: **Rot nur mit Beleg.** Ohne verlässliche Quelle (`*` = neueste Version in deinem GLPI) wird nie rot.
Die **Karenzzeit** (Standard 7 Tage) gibt Updates Zeit, alle Rechner zu erreichen. Eine bekannte Lücke dieser Version
macht trotzdem sofort rot.

**CVSS** (Schwere einer Lücke): kritisch 9,0–10 (dunkel, blinkt sanft), hoch 7,0–8,9 (rot), mittel 4,0–6,9 (orange),
niedrig (grau). Die Flamme heißt: wird aktiv ausgenutzt (CISA KEV).

Die Balken sind eckig mit dunklem Rahmen: gefüllt in den Statusfarben, dunkel = Rest. „Handlungsbedarf (kritisch)“
ist im Balken dunkelrot.

## 4. Die Seiten

### Übersicht (*Werkzeuge → Softwareversionen*)
Kennzahlen (Erklärung hinter dem „i“ oben rechts in jeder Kachel), Gesamtstand, „Was zuerst tun?“ (die 5 dringendsten
Updates), eine Zeile je Software, Verlauf (Diagramme). Die Liste hat Seiten wie GLPI: 50 pro Seite, unten „1 2 3 … 12“
und „Pro Seite“. Ein Klick auf eine Spaltenüberschrift sortiert die ganze Liste.
Links neben dem Balken stehen drei Zahlen, z. B. **88 / 44 / 4**: Installationen *Up-to-date* (grün) /
*Update verfügbar oder Lücke offen* (orange) / *Handlungsbedarf* (rot: End of Life, Sicherheitsupdate fehlt, unter
Mindestversion). Nicht bewertete und akzeptierte stehen im Tooltip. Die Spalte ist sortierbar (zuerst die meisten roten).
**Up-to-date %** rechts ist grün ab 75 %, orange ab 50 %, darunter rot; die Grenzen lassen sich in den Einstellungen
(„Bewertungsregeln“) ändern. Dieselben Zahlen und Farben zeigen die Kachel „Up-to-date“ und der Bericht einer Software.
Der Verlauf zeichnet einen Wert pro Tag auf, wenn die Übersicht **ohne Filter** geöffnet wird (sonst würde die Kurve springen).
Die Inventar-Summen werden 5 Minuten aufgehoben; dann steht „Inventar-Summen vom HH:MM · neu lesen“.

**PDF-Bericht:** Der Knopf **PDF-Bericht** oben rechts öffnet einen Bericht für die Leitung in einem neuen Tab; im
Druckdialog „Als PDF speichern“ wählen. Seite 1: große Zahl „Up-to-date %“ (in der Grad-Farbe), ein Satz zum Stand,
Gesamtbalken, Kacheln, Verlauf (nur ohne Filter) und „Was zuerst tun?“ (Top 10). Ab Seite 2: die 10 schwersten
Sicherheitslücken (ausgenutzte zuerst, mit CISA-Frist) und die **Software mit Handlungsbedarf** (zuerst die meisten roten).
Oben in der Leiste „Mit aller Software“ schaltet auf die ganze Liste um (höchstens 1500 Zeilen; alles steht im CSV).
Dieselben Filter wie auf der Seite; gesetzte Filter stehen oben im Bericht. Seitenzahlen unten rechts.

**Suche und Filter:** Oben steht immer das Suchfeld (Wörter müssen alle passen, `-wort` schließt aus, `"zwei Wörter"`
genau so, `*` beliebig, eine CVE-Nummer zeigt die Software mit dieser CVE). Das **×** im Feld nimmt die Suche wieder
heraus. Die Suche wählt nur aus, welche Software gezeigt wird (immer mit allen ihren Versionen); die Bewertung
ändert sie nie. Daneben **Erweiterte Suche**: Entität, Status, Typ, Betriebssystem, Mindestversion und „Anzeigen“ klappen auf;
die Zahl am Knopf zeigt, wie viele davon gerade gesetzt sind. Nach jeder Suche ist der Bereich wieder zugeklappt, **Esc**
klappt ihn ebenfalls zu. Gesetzte Filter stehen
als kleine Schilder unter der Suche, jedes mit **×** zum Entfernen; **Alles zurücksetzen** löscht alle. Die Filter
werden pro Benutzer gemerkt, bis man sie zurücksetzt. Ohne JavaScript sind alle Felder sichtbar.

### Bericht einer Software
Klick auf eine Software: Versionen mit Bewertung („Warum?“ im Tooltip), Sicherheitslücken (CVE-Liste mit CVSS, EPSS,
„Behoben in“, CISA-Frist „beheben bis …“, Tag „CNA“/„CISA“ bei Versionen aus dem CVE-Eintrag), bei Debian/Ubuntu die
Fixes der Distribution je Release, unten die Rechnerliste mit **Architektur** (wie das Inventar sie meldet, z. B. `x86_64`, `amd64`), Benutzer und
**IP-Adresse** (die „Öffentliche
Kontaktadresse“ des GLPI-Agenten aus der Computer-Ansicht; bei mehreren Agenten die des letzten Kontakts, immer nur eine
Adresse). Knöpfe: **CSV** und **PDF/Drucken**.
Über der Rechnerliste stehen Knöpfe zum Filtern: **Alle**, **Nicht aktuell** (Update verfügbar, Lücke offen oder
Handlungsbedarf), **Handlungsbedarf**, **Ausgenutzt**, **Kritisch**, **Mit CVE**, **Up-to-date**, **Inventar zu alt**
(nur die mit Treffern). Sie wirken zusammen mit dem Schnellfilter (der auch IP-Adressen findet); die Wahl wird im Browser
gemerkt. **Rechnernamen kopieren** und **IP-Adressen kopieren** kopieren genau die **angezeigten** Zeilen in die
Zwischenablage, eine pro Zeile (Rechner ohne Adresse fallen bei den IPs weg) – z. B. für Ansible, Rundeck oder ein Ticket.

### CVE-Ansicht
Knopf „CVE-Ansicht“: alle CVEs im Bestand, die schlimmsten zuerst, 50 pro Seite. Suche nach CVE-Nummer, Wörtern der
Beschreibung oder Softwarenamen; Filter nach Schweregrad und „nur aktiv ausgenutzt“. Eine CVE-Nummer zeigt die Details:
betroffene Software, Versionen, Fix-Version je Release, CISA-Frist, Links zu NVD/Ubuntu/Debian und am Ende **alle
betroffenen Computer** (mit Link, Software, Betriebssystem, Benutzer, Entität; nur mit *Computer → Lesen*, höchstens 500).
Jeder Computer zählt je CVE einmal, egal wie viele betroffene Pakete er hat. „möglicherweise betroffen“ heißt: CISA KEV
nennt nur den Softwarenamen, keine Versionen. Findet die Suche keine betroffene Software, sagt die Seite, was das Plugin
über die CVE weiß: **grün** „nicht betroffen“ nur, wenn es Versionsdaten zu der CVE hat; **orange** „kennt die CVE, aber
noch ohne Versionen“ (meist eine neue CVE, Daten kommen mit dem nächsten Hintergrundlauf) oder „nicht in den Daten des
Plugins“ – beides ist keine Entwarnung.

### Rechner-Sicht
Knopf „Rechner-Sicht“: Rechner mit den dringendsten Updates zuerst, mit Benutzer, **IP-Adresse** und Schnellfilter.
Darüber dieselben Knöpfe wie im Bericht (Handlungsbedarf, Ausgenutzt, Kritisch, Lücke offen, Update verfügbar, Inventar
zu alt) und **Rechnernamen kopieren** / **IP-Adressen kopieren** für die angezeigten Rechner. Sortiert wird nach
Punkten je Rechner: aktiv ausgenutzte Lücke 1000, kritische Lücke 100, hohe Lücke 20, rot 10, orange 5, gelb 1 (je
betroffener Software; Ausnahmen und Karenzzeit zählen nicht).
Knopf **„Ansible-Inventar“**: INI-Datei mit Gruppen `sd_kev` (aktiv ausgenutzt), `sd_critical`, `sd_red`, `sd_open`,
`sd_outdated` und je Software `sd_sw_<name>` (z. B. `sd_sw_google_chrome`). Nutzbar mit Ansible, AWX oder als
Knotenquelle in Rundeck. Es stehen nur Rechnernamen drin, die gültige Hostnamen sind. **Vor dem Ausführen prüfen.**

### Reiter „Softwaredeck“ in GLPI
Bei jeder Software und jedem Computer gibt es den Reiter „Softwaredeck“ (nur lesen):
- **Software:** Bewertung der Versionen dieses Eintrags, Lücken, Rechner mit Handlungsbedarf (max. 200), Link zum ganzen Bericht.
- **Computer:** seine Programme mit Handlungsbedarf zuerst, aktuelle und nicht bewertbare zugeklappt. Oben eine **Filterleiste**: Suchfeld (Name, Version, Status, Quelle; Taste `/` springt hinein, `Esc` oder das kleine **×** leert es, Treffer werden gelb markiert) und Knöpfe *Alle*, *Zu aktualisieren*, *Handlungsbedarf*, *Ausgenutzt*, *Kritisch*, *Mit CVE*, *Up-to-date*, *Quelle nicht geprüft*, *Nicht bewertet*. Der zuletzt gewählte Knopf bleibt für den nächsten Computer aktiv (nur im eigenen Browser gespeichert). Zugeklappte Gruppen mit Treffern gehen auf, Gruppen ohne Treffer verschwinden, „x von y Programmen“ zeigt die Anzahl. **Filter zurücksetzen** leert alles auf einmal, **Namen kopieren** kopiert die Namen der angezeigten Programme (einer je Zeile, z. B. für `apt` oder ein Ticket).
  - Oben steht das **letzte Inventar** des Computers; gelb mit Hinweis, wenn es älter ist als „Inventar zu alt“ in den Einstellungen (Standard 30 Tage) (neuere Updates kennt GLPI dann noch nicht).
  - Spalte **Quelle**: woher die Bewertung kommt (Sicherheitsdaten, Paketliste, Sury, Herstellerliste, endoflife.date, Release-Support, GLPI-Vergleich).
  - **Quelle nicht geprüft** (nur Debian/Ubuntu): Pakete, für die nur die neueste Version im GLPI spricht, weil Softwaredeck die Paketlisten ihrer Quelle nicht lädt (Docker, Mozilla, Zentyal, Backports, von Hand installiert). Sie zählen **nicht** als „Up-to-date“. Auf dem Computer mit `apt list --upgradable` prüfen.

Lange Listen (Reiter, Rechner-Sicht, Rechnerliste im Bericht, CVE-Ansicht) sind **zweifarbig** (jede zweite Zeile leicht abgesetzt), auch nach Filtern und Sortieren. Jedes Suchfeld des Plugins hat ein **×** zum Leeren und markiert die Treffer.

**Ladeanzeige:** Beim Öffnen einer Plugin-Seite (auch aus dem GLPI-Menü), beim Filtern, Blättern und Sortieren erscheint
nach einem kurzen Moment ein drehender Kreis in der Mitte, bis die Seite da ist – ohne Text, mit durchsichtigem
Hintergrund (wie in GLPI).
Downloads (CSV, Ansible) und der PDF-Bericht (neuer Tab) zeigen ihn nicht.

Der Reiter startet keinen Download. Abschaltbar in den Einstellungen („Reiter und Geschwindigkeit“).

### Ausnahmen (Risiko akzeptieren)
Admins können bei einer Version „Risiko akzeptieren“ mit Grund und Enddatum (max. 180 Tage). Nie bei aktiv
ausgenutzten Lücken; die Ausnahme erlischt, wenn eine ernstere Lücke dazukommt.

### Suchen
- *Betriebssystem*: `linux` findet alle Linux-Rechner (Ubuntu, Debian, Rocky …), `windows 11`, `ubuntu 22.04`,
  `macos`; `-mint` schließt aus. Oder die Knöpfe Linux / Windows / macOS neben dem Feld.
- *Software suchen*: mehrere Wörter = alle müssen passen, `-wort` schließt aus, `"zwei wörter"` = genau so, `*` =
  beliebig (`php*-fpm`). Eine CVE-Nummer (`CVE-2026-1234`) zeigt, welche Software diese Lücke hat.
- Taste `/` springt ins Suchfeld.

## 5. Woher kommen die Daten?

| Quelle | Wofür | Lizenz / Bedingungen |
|---|---|---|
| endoflife.date | Release-Linien, neueste Versionen, Support-Enden | MIT-Lizenz |
| NVD (NIST) | Sicherheitslücken mit CVSS und betroffenen Versionen | Nutzungsbedingungen der NVD-API (Hinweis unten) |
| CISA KEV | aktiv ausgenutzte Lücken, Fristen | CC0 1.0 (gemeinfrei) |
| EPSS (FIRST) | Wahrscheinlichkeit einer Ausnutzung | frei nutzbar, Quellenangabe erbeten |
| CVE-Programm (cvelistV5) | betroffene Versionen aus dem CVE-Eintrag, wenn die NVD keine hat (z. B. Notepad++, 7-Zip, VLC, PuTTY) | CVE Terms of Use (MITRE) |
| OSV (Ubuntu CVE Tracker, Debian Security Tracker) | Fix-Versionen von Debian und Ubuntu je Release | Bedingungen von osv.dev und der Herausgeber |
| Paketlisten von Debian, Ubuntu und PHP von Ondřej Surý | was im Archiv des Releases wirklich verfügbar ist | Bedingungen der Archive |
| Google / Microsoft | genaue Chrome- und Edge-Versionen | Bedingungen der Dienste |

Alle Daten werden zur Laufzeit auf deinem Server geladen; das Plugin selbst enthält keine fremden Daten. Details:
`THIRD-PARTY-NOTICES.md` im Plugin-Ordner.

*This product uses the NVD API but is not endorsed or certified by the NVD.* · EPSS: siehe <https://www.first.org/epss> ·
CVE® ist eine eingetragene Marke der MITRE Corporation.

**Besonderheiten:**
- **Chrome** wird mit der Version verglichen, die **alle** Nutzer bekommen haben (wie das Chrome-Enterprise-MSI),
  nicht mit „Early Stable“. Ein Rechner mit Early Stable ist grün.
- **Debian/Ubuntu-Pakete** (z. B. `openssh-client 1:8.9p1-3ubuntu0.18`) werden nur mit den Fixes der Distribution bewertet,
  je Release des Rechners – nie mit der Upstream-Version, weil Distributionen Fixes zurückportieren.
- **Altpakete**: Ein Paket, das nicht zum Release des Rechners gehört (z. B. `libssl1.1 1.1.1n-0+deb11u5`
  auf Debian 12, übrig nach dem Upgrade), wird **nicht** mit den Fixes von Debian 12 verglichen. Es wird gelb
  („stammt aus Debian 11“), nie rot, und es wird keine CVE behauptet.
- **Nur-Handy-Lücken**: NVD-Bereiche, die nur auf Android/iOS gelten („Chrome … running on Android“), werden nicht verwendet.
- **„0 CVE“ heißt nicht „sicher“**, sondern „keine Lücke mit Versionsdaten bekannt“. Seit 2026 hat die NVD zu vielen
  neuen CVEs keine Versionsdaten.

Datenschutz: Jede Anfrage enthält nur feste Werte des Plugins (Produktnamen, CVE-Nummern, Paket- und Release-Namen).
Nie Rechnernamen, Benutzer oder deine Versionen.

## 6. Einstellungen (*Einrichtung → Plugins → Softwaredeck*)

| Bereich | Wichtig |
|---|---|
| NVD | an/aus, Zeitfenster („nur Lücken der letzten … Tage“, Standard 1095), eigene Produkte, „Versionen aus dem CVE-Eintrag“ |
| Eigene NVD-Produkte | eine Zeile je Produkt: `Regex => hersteller:produkt`, z. B. `^XAMPP\b => apachefriends:xampp` |
| EPSS, CISA KEV | an/aus, Zeitfenster für KEV-Namenshinweise |
| Herstellerlisten | Chrome/Edge an/aus, **Karenzzeit** (0–60 Tage) |
| Debian / Ubuntu | Distributionsdaten an/aus, Paketlisten an/aus, Stand je Release |
| Reiter und Geschwindigkeit | Reiter an/aus, Inventar-Summen 5 Minuten an/aus |
| Rauschfilter | Muster für Windows-Updates, KBs usw. (werden ausgeblendet) |
| Produkt-Zuordnungen | GLPI-Name → endoflife.date-Produkt |
| Sicherheitsrelevante Produkte | Muster für Produkte, bei denen jede neuere Version Sicherheitsfixes hat (rot nach der Karenzzeit) |

Jede Quelle zeigt ihren Stand und den letzten Fehler. Knöpfe „jetzt laden“ für jede Quelle.

## 7. Downloads ohne offene Seite (crontab)

Ohne offene Plugin-Seite lädt das Plugin nur über den Konsolenbefehl. In die crontab des Webserver-Benutzers
(`crontab -u www-data -e`), z. B. alle 4 Stunden:

`0 */4 * * * /usr/bin/php /pfad/zu/glpi/bin/console plugins:softwaredeck:update --quiet`

Dieselbe PHP-Version wie der Webserver verwenden (mit `mysqli`; `php -m | grep mysqli` zeigt es). Einmal von Hand
testen: im GLPI-Ordner `sudo -u www-data php bin/console plugins:softwaredeck:update`. Nie als root (der Befehl
verweigert das). Das Plugin schreibt dabei nichts in die GLPI-Datenbank (deshalb bewusst keine GLPI-Automatikaktion).

## 8. Häufige Fragen

**Eine CVE von gestern fehlt noch?** Neue CVEs ohne NVD-Auswertung kommen über den CVE-Eintrag des Herstellers (für die
Produkte im Katalog, z. B. TeamViewer, 7-Zip, Notepad++). Die Suche danach läuft einmal am Tag, neue Einträge werden
danach sofort geladen, die neuesten zuerst. Sofort anstoßen: den crontab-Befehl einmal von Hand ausführen (Abschnitt 7).

**Warum ist eine uralte Version grün?** Wahrscheinlich gibt es keine verlässliche Vergleichsquelle, und die Version ist
die neueste in deinem GLPI (`*`). Lösung: im Bericht eine **Mindestversion** setzen (alles darunter wird rot) oder das
Produkt einer Quelle zuordnen. Bei alten Lücken das NVD-Zeitfenster vergrößern (z. B. 3650 Tage).

**Warum zeigt `libssl1.1` keine CVE, sondern „stammt aus Debian 11“?** Das Paket ist ein Rest vom alten Release.
Debian 12 baut nur noch `libssl3` (OpenSSL 3) und liefert für `libssl1.1` keine Updates. Die Fixes von Debian 12 sind
OpenSSL-3-Versionen und gelten für `libssl1.1` nicht. Prüfe, ob das Paket noch gebraucht wird (`apt autoremove`,
`apt purge libssl1.1`). Ein alter `docker.io` bleibt dagegen „Sicherheitsupdate fehlt“: Ubuntu liefert dort neue
Hauptversionen im selben Release.

**PHP-Erweiterungen und Sury?** Erweiterungen wie APCu, redis oder imagick sind eigene Projekte mit eigener Version und
bekommen nie die Fixes von PHP. Pakete von Ondřej Surý tragen das Schild „Sury“ und werden mit der neuesten Sury-Version
bzw. den offiziellen PHP-Versionen verglichen. Im „?“ steht, mit welchem Quellpaket verglichen wurde.
Welche Server PHP von Sury haben, zeigt z. B.:
`dpkg-query -W -f='${Package} ${Version}\n' 'php*' | grep -E 'debsuryorg|deb\.sury\.org|\+debian[0-9]+~'`

**Warum zeigt ein Produkt „End of Life → neue Release-Linie“?** Die installierte Linie bekommt keine Updates mehr; ein
Update heißt Wechsel auf eine neuere Linie. „Update auf“ nennt die neueste Version des Produkts.

**Woher weiß das Plugin, ob es auf dem Server wirklich ein Update gibt?** Es lädt dieselben Paketlisten wie
`apt update` (Ubuntu 22.04/24.04/26.04 main + universe, Debian 12/13 main, je Release, Updates und Security, nur amd64,
dazu PHP von Sury). „Sicherheitsupdate fehlt“ kommt nur, wenn das Archiv des Releases den Fix wirklich hat. Hat die
Distribution den Fix nur angekündigt, steht er unter „offen“ mit dem Schild **„Fix angekündigt“**. Gegenprobe auf dem
Server: `apt-get update && apt-cache policy <paket>` – „Candidate“ ist die neueste Version, die das Plugin auch kennt
(nach max. 6 Stunden).

**Was bedeutet grün/gelb bei Paketen ohne Sicherheitsdaten?** Grün = neueste Version im Archiv des eigenen Releases,
gelb = es gibt eine neuere (Hinweis, wenn sie aus `-security` kommt). Nie rot, weil keine Sicherheitsdaten vorliegen.
Pakete, die gar nicht in den Listen des Releases stehen, sind Altpakete (gelb, wenn eine ältere Release-Marke in der
Version steht) oder kommen aus einer anderen Quelle (grau, z. B. restricted/multiverse, eigene Pakete).

**Von Hand installierte Pakete (z. B. ein .deb von GitHub)?** Steht die installierte Version nicht in den Paketlisten
des Releases (oder ist neuer als das Archiv), vergleicht das Plugin sie wie andere Software mit der neuesten Version in
GLPI (gelb, nie rot nur deswegen). Das „?“ sagt es.

**Sind die Paketlisten sicher?** Jede Liste wird gegen Größe und SHA-256 aus der `InRelease`-Datei geprüft (HTTPS, feste
Server). Die PGP-Signatur selbst prüft das Plugin **nicht** (geht in reinem PHP nicht). Es wird nichts aus GLPI gesendet;
die Softwarenamen aus GLPI filtern nur lokal, was gespeichert wird. Platz: einige MB je Liste (`apt-*.tsv` im Datenordner),
die Deinstallation löscht sie.

**Windows-Komponenten mit Versionen wie `1000.26100…`, `44.22621…`, `10.0.26100…` oder `8000.800…`?** Windows liefert manche Store-Apps und
Frameworks (MSIX/AppX) als Systemkomponente mit, die nach dem Windows-Build zählt. Die Store-Kopie desselben Pakets zählt
anders (`16.0…`, `2.8`). Solche Versionen werden nicht miteinander verglichen (Build-Versionen nur mit demselben Windows-Build), ebenso wenig Frameworks mit eigener Linie
im Namen (`Microsoft UI Xaml 2.5` neben `2.8`).

**Warum ist „Microsoft UI Xaml“ grau?** Frameworks wie UI Xaml, VCLibs (Visual C++ UWP Runtime), .NET Native und die
Windows App Runtime installieren Apps nebeneinander; eine alte Version bleibt absichtlich, solange eine App sie braucht.
GLPI legt zudem oft mehrere solche Pakete unter einem Namen ab (z. B. Xaml 2.5, Xaml 2.6 und VCLibs unter „Microsoft UI
Xaml 2.5“). Darum gibt es dort keine Bewertung. Das Win32-„Visual C++ Redistributable“ wird weiter bewertet.

**Kann der Verlauf auch gefilterte Ansichten zeigen?** Nein, nur die Ansicht ohne Filter (je Gruppe aktiver Entitäten).

**Was wird gespeichert?** Nur Dateien in `files/_plugins/softwaredeck/` (Einstellungen, öffentliche Daten, Inventar-Summen
für 5 Minuten, Verlauf als Zahlen, Ausnahmen). Die Deinstallation löscht sie.

## 9. Sicherheit kurz

- Datenbank nur lesend (`SELECT`), keine eigenen Tabellen, keine eigenen Rechte.
- Feste Liste erlaubter Server, nur HTTPS, Zertifikatsprüfung, Größen- und Zeitlimits, Weiterleitungen geprüft.
- Alle Daten aus dem Internet werden geprüft, bevor sie angezeigt werden; Ausgaben sind maskiert.
- Seitenzahl, Seitengröße und Sortierung nur aus festen erlaubten Werten.
- Datenordner mit Zugriffssperre, Dateien mit eingeschränkten Rechten.
- Empfehlung: GLPI-Webroot auf `glpi/public` stellen (neue Struktur).
