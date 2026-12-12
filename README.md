# Softwaredeck

**Software versions, end-of-life and vulnerabilities for GLPI 11 / 12 – read-only, nothing leaves your server.**

Version **1.6.0** · Author: **Husisusi** · <https://github.com/husisusi/softwaredeck> · License: **GPL-3.0-or-later** ·
Requires GLPI 11.0 – 12.0.x, PHP 8.2+ with curl

Softwaredeck shows every software product in GLPI with its installed versions and marks what is outdated or
vulnerable, in the native GLPI look (light and dark palettes). It never writes to the GLPI database and never sends
anything from your inventory to the internet: it downloads public data (lifecycle dates, vulnerabilities, vendor
version lists, package lists of the distributions) and compares locally.

German user guide: [docs/ANLEITUNG.md](docs/ANLEITUNG.md) · Changes: [CHANGELOG.md](CHANGELOG.md) ·
Data sources and licences: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)

![Softwaredeck overview (demo data)](docs/screenshot-overview.png)

*Overview with demo data.*

## Features at a glance

| | |
|---|---|
| **Overview** | *Tools → Software versions*: KPI tiles, overall status bar, one row per software with the counts "up to date / update / action required" (e.g. 88 / 44 / 4), a green / yellow / orange / red bar, its highest CVSS score and "up to date %" coloured by thresholds (green from 75 %, amber from 50 %, settings), "What to do first?" (top 5), history charts, pages of 50 rows like GLPI, **PDF report** for management (summary, what to do first, worst vulnerabilities, software with something to do) and CSV |
| **Report per software** | versions with rating and "why", vulnerabilities (NVD, CISA KEV, EPSS, CVE records, CISA due dates), Debian / Ubuntu fixes per release, computer list with architecture, user and IP address (the agent's public contact address), status buttons (e.g. "not up to date") and **copy computer names / IP addresses** of the rows shown, PDF and CSV |
| **CVE view** | every CVE found in the inventory, worst first; search a CVE number, words or a software name; per CVE the affected software, versions, fix versions and every affected computer |
| **Computer view** | computers with the most urgent updates first, user and IP address columns, status buttons, **copy computer names / IP addresses** of the rows shown, **Ansible inventory** download (also usable as a Rundeck node source) |
| **Tabs in GLPI** | tab "Softwaredeck" on every software and computer (read only); the computer tab has a filter bar (text with highlighting, status buttons, reset, copy names), a source column, the age of the last inventory and a group "source not checked" for Debian/Ubuntu packages from sources whose package lists are not loaded |
| **Rating without guessing** | red only with evidence (end of life, missing security update, known vulnerability); grace period for rollouts; Chrome compared with the fully rolled out (Enterprise) version; Debian / Ubuntu packages rated with the distribution's own fix data and package lists |
| **Accepted risks** | time-limited exceptions by administrators (never for actively exploited vulnerabilities) |
| **Search** | search field always visible (with ×), other filters under "Advanced search" (folded after every search, Esc folds it), active filters as removable chips; words, `-word`, `"phrase"`, `*`, CVE numbers; operating system as text (`linux` finds every distribution) |
| **Security** | read-only SELECTs, GLPI rights and entities, fixed host allowlist, hardened downloads, no inventory data in any request |

## Quick start

1. Download the release ZIP `softwaredeck-<version>.zip` (it contains only the plugin) and unpack it to
   `glpi/plugins/softwaredeck` (the folder name must be `softwaredeck`; when updating, replace the old folder).
   Do not install the repository itself into GLPI: it also holds the developer tests (`dev/`) and docs.
2. *Setup → Plugins*: install and enable *Softwaredeck*.
3. Log out and in again (GLPI caches the menu in the session).
4. Open *Tools → Software versions*. On first use the banner "Vulnerability data is being downloaded…" appears; keep the
   page open (first download about 20–30 minutes, then daily only the changes) – or use the console command below.
5. *Setup → Plugins → Softwaredeck* shows the state of every source. Intranet: allow the hosts listed under
   "Hosts the plugin contacts" in the GLPI proxy, or switch the downloads off.

Rights: *Software → Read* for everything, *Computers → Read* for computer names and users, *Setup → Update* for the
settings and exceptions.

### Downloads without an open page (crontab)

Downloads run step by step while a plugin page is open. To keep the data fresh without an open page, run the console
command in the crontab of the web server user (`crontab -u www-data -e`), e.g. every 4 hours:

```
0 */4 * * * /usr/bin/php /path/to/glpi/bin/console plugins:softwaredeck:update --quiet
```

Use the PHP binary of the web server (it needs `mysqli`; `php -m | grep mysqli` shows whether a binary has it).
Test it once by hand from the GLPI folder: `sudo -u www-data php bin/console plugins:softwaredeck:update`. The command
refuses to run as root (the data files would belong to root) and writes nothing to the GLPI database – there is
deliberately no GLPI automatic action, because that would write to the database.

## Status colours

| Colour | Meaning |
|---|---|
| green | up to date: newest known version (or newest patch of a supported LTS/ESR line) |
| yellow | newer version exists, but the release line is still supported; or still within the grace period ("rollout"); or the reference is only the newest version found in GLPI (`*`) |
| orange | up to date, but a serious vulnerability (CVSS ≥ 7.0 or actively exploited) is still open for this exact version; Debian/Ubuntu: an actively exploited CVE without a fix of the distribution |
| red | action required, **only with evidence**: release line is end-of-life, older than every tracked line, below the chosen minimum version, or **security update missing** (an outdated version with a CVSS ≥ 7.0 or actively exploited vulnerability – at once; or an outdated version of a security relevant product such as Java/OpenJDK, browsers, PDF readers, remote access and VPN clients – list editable in the settings – when the newer version comes from a reliable source and the grace period is over) |
| blue | accepted risk (exception by an administrator, with reason and end date) |
| grey | no verdict possible: version cannot be read or is not precise enough, or a Debian/Ubuntu package without distribution data (reason in the "?") |

## Rating rules: no verdict without evidence

* **Reference version, best source first:** the vendor's own version list (Chrome, Edge) > endoflife.date with an exact
  version > the newest version found in GLPI. The last one is a **weak reference** (marked `*`): it can make a version
  yellow, never red. The source is shown in the overview ("Google" / "Microsoft" tag, info icon = endoflife.date with date,
  `*` = GLPI) and in every version badge (tooltip "why").
* **A release line without an exact version** (e.g. Chrome on endoflife.date) is never "outdated" by itself.
* **Red only with evidence:** end of life of the line, below the chosen minimum version, a known serious (CVSS ≥ 7.0) or
  actively exploited vulnerability of exactly this version (red at once), or – for security relevant products – a newer
  version from a reliable source that has been available for at least the **grace period** (default 7 days, 0–60).
  Without a release date in the source the version counts as old (safe side).
* **Grace period:** updates need some days to reach every computer. During that time an outdated version stays yellow with
  "rollout n/7 days" (overview: refresh icon = installations in the grace period).
* **End of life:** "update to" shows the newest version of the product, marked "new release line".
* **A released fix beats the inventory:** when the newest version in GLPI has a serious or actively exploited
  vulnerability and the vulnerability data names a fixed (newer) version, it is "security update missing", not
  "up to date". Orange ("up to date, vulnerability open") is left for the newest version without a proven newer release.
* **Comparable versions only:** the newest version found in GLPI is a reference only for versions of the same
  numbering (Windows system components count from the build, e.g. `1000.26100.x`, `44.22621.x`, `10.0.26100.x`, beside the
  Store numbering; such versions are compared only with the same build)
* **Windows app frameworks** installed side by side by apps (UI Xaml, VCLibs, .NET Native, Windows App Runtime) get no
  verdict: an older version stays while an app needs it, and GLPI often files several of these packages under one name. and of
  the same line when the name carries one (`Microsoft UI Xaml 2.5` / `2.8`).

### Google Chrome and Microsoft Edge

* Chrome is compared with the newest **fully rolled out** version of Google's VersionHistory API (what the Chrome
  Enterprise MSI also has); Early Stable and staged security updates never make anything outdated. Edge is compared with
  Microsoft's update list.
* Parallel builds of one release (e.g. `.88` / `.89`) count as the same release; a quick security respin does not.
* Linux packages (`google-chrome-stable`, `microsoft-edge-stable`) are compared with the Linux list, everything else with
  Windows; a build that only exists for Mac with the Mac list. Extended Stable is recognised.
* Answers are validated strictly; an unexpected answer is rejected as a whole and shown on the settings page; lists whose
  newest release is older than 45 days are not used. Microsoft Edge WebView2 is not mapped (its build numbers differ).

## Vulnerabilities

| Source | What it gives | Used for |
|---|---|---|
| **NVD** (NIST, API 2.0) | CVEs with affected version ranges and the CVSS base score | the *version-exact* check |
| **CVE records** (CVE Program, cvelistV5) | affected versions from the record of the CNA or CISA ADP | CVEs without NVD version data, for a fixed list of products (Notepad++, 7-Zip, WinRAR, VLC, OBS Studio, PuTTY, FileZilla, WinSCP, Wireshark, OpenVPN, TeamViewer, AnyDesk, curl) |
| **CISA KEV** | CVEs that are actively exploited (and used by ransomware), due dates | flame icon, sorting, name hint for all other software |
| **EPSS** (FIRST) | probability that a CVE is exploited in the next 30 days (values of 1 % or more) | extra column |
| **OSV** (Ubuntu CVE Tracker, Debian Security Tracker) | fix versions per Debian / Ubuntu release | Debian / Ubuntu packages |

**All matching happens on your server.**

### Version-exact check

For the products of the built-in list (PHP, Java/OpenJDK, Python, Node.js, OpenSSL, OpenSSH, Apache httpd, nginx, Tomcat,
7-Zip, WinRAR, VLC, Git, curl, PuTTY, FileZilla, WinSCP, Wireshark, OpenVPN, MariaDB, PostgreSQL, Ruby, Chrome, Edge,
TeamViewer, AnyDesk, Notepad++, OBS Studio) each installed version is compared with the NVD version ranges. Package
names of Linux distributions (`php8.2-cli`, `openjdk-17-jre-headless`, `libssl3`) and Windows names
(`Java 8 Update 391 (64-bit)`) are recognised; epochs (`2:8.2.7-1`), distribution suffixes, OpenSSL letter versions
(`1.1.1w`) and the Oracle/Python MSI numbering are handled. Own products can be added in the settings
(`regular expression => vendor:product`, e.g. `^Mozilla Firefox => mozilla:firefox`).

* "No known vulnerability" is only said when the complete NVD data of the product has been downloaded; until then (and
  for products the NVD does not know) the report says "not checked".
* Meta packages without a version (`php`, `postgresql`, `ruby`), look-alikes (`Java Updater`, `phpmyadmin`) and versions
  that are too imprecise (`17`, `8.2`) are not rated, instead of guessing.
* A package name with a version line (`php8.4-…`, `python3.11-…`, `openjdk-17-…`, `postgresql-15`) must fit the installed
  version before any CVE check.
* NVD or CVE-record ranges that apply **only** to mobile platforms (Android, iOS, …) are ignored.
* CVE records that list one product per edition ("TeamViewer" + "Full Client", "Host", "Quick Support") are read with the
  vendor name. When a record also has Windows rows (or rows without platform), rows only for macOS/Linux are left out;
  of several fixes in the same version line the lowest counts; maintenance lines with their own fix (e.g. 15.64.12) are
  not "affected" by the main fix (15.84.7).
* Java "Fixed in" shows the next update ("≥ 21.0.14"), because the NVD lists the last affected one.
* **Safety net:** an actively exploited CVE (CISA KEV) that matches the product by name but has no version data of this
  product stays visible as a hint: installations that are not on the newest version count as "possibly affected".
* **"0 CVE" is not "safe"**: since 2026 the NVD adds version data to only part of the new CVEs. "0 CVE" means "none
  with version data known".

### CVSS display

| Score | Severity | Colour |
|---|---|---|
| 9.0 – 10.0 | **Critical** | **black** badge with white text, **pulses slowly** |
| 7.0 – 8.9 | High | red |
| 4.0 – 6.9 | Medium | orange |
| 0.1 – 3.9 | Low | grey |

The severity is always written as a word next to the score, so colour is never the only information. CVSS v2 scores are
capped at "High". The pulse is slow (about 0.6 Hz), stops when the system asks to reduce motion, never appears in
print/PDF and can be switched off in the settings.

### CVE view

Button "CVE view": every CVE in the inventory, worst first, 50 per page. Search a CVE number (`CVE-2026-1234`), words of
the description or a software name; filter by severity or "actively exploited". The details of one CVE list the affected
software with source, versions and fix versions per release, and at the end **every affected computer** (with
*Computers → Read*, at most 500). Computers are counted once per CVE, however many affected packages they have.

## Debian and Ubuntu

Distributions fix security problems by back-porting the patch into the old version (`1:8.9p1-3ubuntu0.18` is OpenSSH
8.9p1 with all fixes). Comparing such packages with upstream versions gives wrong results, so Softwaredeck rates them
differently:

* **Fix data of the distribution, per release of the computer** (Ubuntu 22.04 / 24.04 / 26.04, Debian 12 / 13; Linux Mint
  and LMDE through their base) for a built-in list of about 140 source packages – never upstream versions, endoflife.date,
  NVD ranges or KEV name hints.
* **Package lists of the releases**, like `apt update` (main + universe for Ubuntu, main for Debian; release, updates and
  security; amd64; plus PHP by Ondřej Surý): "security update missing" only when the archive of the release really has the
  fix ("fix announced" otherwise); packages without security data are green when they are the newest version of their
  release and yellow when the archive has a newer one – never red.
* **Left-over packages** of another release (e.g. `libssl1.1` from Debian 11 on Debian 12) are recognised by release
  marks, the binary lists of the release and – for names with a version – the version line. They are yellow ("comes
  from Debian 11 … check whether it is still needed"), never red, and get no CVE of this release.
* **Packages installed by hand** or from another source (not in the lists, or newer than the archive) are compared like
  other software.
* **Third-party repositories** (Sury, Docker, NodeSource, PGDG, MariaDB, nginx.org, Zabbix, MySQL) are recognised by their
  version format and compared like upstream software; Sury packages are compared with the newest Sury version.
* PHP extensions of other projects (`php8.2-apcu`, `-redis`, `-imagick`, …) never get PHP's fixes.
* The operating system entry ("Ubuntu LTS" 22.04.5) is rated by the support end of its release.

## How the download works (and why pages never wait)

A page view **never waits for a download**. While a plugin page is open, the browser asks
`/plugins/softwaredeck/Feed/Step` in the background; each call does at most one small step (one NVD request with a 6 s
pace, one package list, …) and returns. A small banner shows the progress. The console command runs the same steps.

* First download: about 20–30 minutes (the NVD allows only about 5 requests per 30 seconds without an API key).
  Until then the report works with the KEV name hints.
* After that: daily only the changes. After 30 days everything is rebuilt beside the old data and swapped in when
  finished; a failed download never destroys the old data (back-off 1/2/4 minutes, pause of one hour after 4 failures).
* Package lists are checked every 6 hours; only changed lists are downloaded.
* The step endpoint needs the *Software → Read* right and a custom header (CSRF protection); error texts only for
  administrators. Every download can be switched off in the settings.

## Security

* **Read-only towards GLPI.** The plugin only runs `SELECT` queries through GLPI's query builder (`$DB->request()`), all
  in `src/SoftwareRepository.php`. It creates no tables, no profile rights and writes nothing to the database, also not on
  install.
* **Rights.** GLPI's *Software → Read* right on every route; data only from the user's active entities. Computer names
  and users only with *Computers → Read* (removed on the server). Settings and exceptions need *Setup → Update*.
* **No inventory data leaves the server.** Product names, host names, users and versions are never sent anywhere. Every
  request is built from fixed values of the plugin: complete public files (endoflife.date, KEV, EPSS, package lists),
  product names from the plugin's catalogue (NVD), CVE ids from public answers (CVE records), fixed package and release
  names (OSV).
* **Download hardening** (`HttpFetcher`): fixed allowlist of hosts (below), HTTPS on port 443 only, no user info in URLs,
  TLS 1.2 or newer, certificate checks on, timeouts, size limits, GLPI proxy settings. Redirects are never followed by cURL
  itself: at most 3, followed by hand, every target checked again. Package lists are checked against size and SHA-256 of
  the `InRelease` file; **the PGP signature is not verified** (no OpenPGP in pure PHP).
* **Everything from a feed is untrusted:** ids, dates, scores and versions are validated, texts are length-limited and
  stripped of control characters; no links or markup from a feed are kept. State and cache files are validated on every
  read.
* **Input.** Filter values, page numbers, page sizes and sort keys are validated against whitelists and passed as bound
  values. Twig auto-escaping is on; the JavaScript writes text with `textContent` only. Own patterns are checked for
  catastrophic backtracking (ReDoS) when saved.
* **CSRF.** Forms carry GLPI's CSRF token; the background step checks a custom header and `Sec-Fetch-Site`.
* **CSV.** Cells that start with `=`, `+`, `-`, `@`, `|`, `%` or a tab are prefixed with `'` (CSV injection).
* **Direct access.** Every PHP file stops when it is not loaded by GLPI. The data folder gets a `.htaccess`
  (`Require all denied`) and an `index.html`; files are written atomically with restrictive permissions. The print page
  sends a Content-Security-Policy and `X-Frame-Options`.
* **Files.** Settings, caches, exceptions and history live in `files/_plugins/softwaredeck/`; uninstall removes them.

### Hosts the plugin contacts (firewall / proxy)

| Host | Purpose |
|---|---|
| `endoflife.date` | end-of-life dates |
| `www.cisa.gov` (fallback `raw.githubusercontent.com`) | CISA KEV catalogue |
| `raw.githubusercontent.com` | CVE records of the CVE Program (`CVEProject/cvelistV5`), by CVE id |
| `services.nvd.nist.gov` | NVD vulnerabilities and CVSS scores; keyword search with fixed product words |
| `epss.empiricalsecurity.com` (fallback `epss.cyentia.com`) | EPSS exploit probability (answers with a redirect) |
| `versionhistory.googleapis.com` | Google Chrome: official version list |
| `edgeupdates.microsoft.com` | Microsoft Edge: official version list |
| `api.osv.dev` | Debian / Ubuntu fix versions (POST queries with fixed package and release names only) |
| `archive.ubuntu.com`, `security.ubuntu.com` | Ubuntu package lists (`InRelease` + `binary-amd64/Packages.*`) |
| `deb.debian.org`, `security.debian.org` | Debian package lists (`InRelease` + `binary-amd64/Packages.*`) |
| `packages.sury.org`, `ppa.launchpadcontent.net` | package lists of PHP by Ondřej Surý for Debian / Ubuntu |

A redirect to any other host is refused, and the host name is shown in the error text on the settings page.

## Honest limits

* Debian / Ubuntu: only the built-in source packages and the releases named above; no Linux kernel, no Ubuntu Pro (ESM)
  fixes, no restricted/multiverse/contrib/non-free lists, amd64 only. Package lists can be up to 6 hours behind `apt update`.
* RPM based distributions are compared by upstream version; findings for them are marked "Distro" and never turn a status
  red on their own.
* NVD ranges for one desktop platform only (e.g. macOS) are used for all platforms: a version is rated once for all
  computers. In CVE records with Windows rows, rows only for macOS/Linux are left out instead (no false finding on
  Windows; a macOS/Linux-only build fix can be missed there).
* Only CVEs published in the last *N* days are considered (default 1095 = 3 years, 30–3650).
* Many packages of one product (`php8.2-cli`, `php8.2-fpm`, …) count as separate installations.
* The answers of the external services were modelled on their documentation in the tests; check the settings page after
  the first download (state, counts and errors of every source).

## Development

The release ZIP contains only the plugin. The tests and checks are in `dev/` (see [dev/README.md](dev/README.md)).
From the repository root:

```sh
dev/tools/build_release.sh                                   # release/softwaredeck/ and release/softwaredeck-<version>.zip
php dev/tests/run.php .                                      # unit tests of the PHP logic (no GLPI needed)
python3 -I dev/tools/security_gate.py release/softwaredeck   # forbidden functions, DB writes, URLs, raw output, package content
python3 -I dev/tools/twig_check.py .                         # structure of the Twig templates, variables vs. controllers
python3 -I dev/tools/i18n_check.py .                         # every text has a German translation
python3 -I dev/tools/build_locales.py .                      # regenerates .pot, de_DE.po and de_DE.mo (no gettext needed)
dev/tools/local_tls_check.sh .                               # real cURL against a local HTTPS server (openssl + python3)
python3 -I dev/tools/browser_check.py .                      # real Chrome via playwright (optional)
```

Code layout:

| Path | Purpose |
|---|---|
| `setup.php`, `hook.php` | GLPI plugin entry points |
| `src/Controller/` | Symfony routes (`/Overview`, `/Report`, `/Cves`, `/Computers`, `/Config`, `/Feed/Step`, CSV, print, exceptions) |
| `src/Command/UpdateCommand.php`, `src/BackgroundRunner.php` | console command `plugins:softwaredeck:update`; one download step for browser and console |
| `src/SoftwareRepository.php` | all database reads |
| `src/ReportBuilder.php` | aggregation, KPIs, ratings, overview, report, computer view |
| `src/VersionEvaluator.php`, `src/VersionUtil.php` | green/yellow/red logic; version parsing and comparing |
| `src/NvdCatalog.php`, `src/NvdFeed.php`, `src/NvdParser.php`, `src/VulnMatcher.php`, `src/Cvss.php` | NVD catalogue, step-wise download, matching, severity |
| `src/CnaCatalog.php`, `src/CnaParser.php`, `src/CnaFeed.php` | versions from CVE records (CNA / CISA ADP) |
| `src/KevClient.php`, `src/KevMatcher.php`, `src/EpssClient.php`, `src/EolClient.php` | CISA KEV, EPSS, endoflife.date |
| `src/VendorFeed.php`, `src/VendorRating.php` | Chrome / Edge vendor lists, rollout-aware rating |
| `src/DistroCatalog.php`, `src/DpkgVersion.php`, `src/OsvFeed.php`, `src/DistroRating.php` | Debian / Ubuntu: catalogue, dpkg comparison, OSV download, rating per release |
| `src/AptCatalog.php`, `src/AptFeed.php`, `src/AptListParser.php`, `src/XzDecoder.php` | package lists of the releases |
| `src/CveIndex.php`, `src/Pager.php`, `src/SearchTerms.php` | CVE view, pages and sorting, search terms |
| `src/ItemTab.php`, `src/AnsibleInventory.php` | tabs on software and computers; Ansible inventory |
| `src/Exceptions.php`, `src/History.php`, `src/InventoryCache.php` | accepted risks, history, inventory totals for 5 minutes |
| `src/ProductMatcher.php`, `src/NoiseFilter.php`, `src/Settings.php` | name → endoflife.date product, exclusion patterns, settings |
| `src/CachedFeed.php`, `src/HttpFetcher.php`, `src/DataDir.php` | cached downloads, hardened HTTP, protected data folder |
| `src/FilterState.php`, `src/ReportFilters.php`, `src/CsvExport.php` | filters (session, validation), CSV |
| `templates/`, `public/`, `locales/` | Twig templates, CSS, JS, translations (German) |

## Repository layout

| Path | Content |
|---|---|
| `/` (`setup.php`, `hook.php`, `src/`, `templates/`, `public/`, `locales/`) | the plugin = content of the release ZIP |
| `dev/` | tests and checks (not part of the release ZIP, not for GLPI) |
| `docs/` | user guide (German) |
| `LICENSE`, `THIRD-PARTY-NOTICES.md`, `CHANGELOG.md` | license text, data sources and notices, changes |

## Production notes

* GLPI recommends the web server document root to point to `glpi/public`. With the old layout (document root = GLPI
  folder) plugin files can be reached by URL; the PHP files refuse direct access and the data folder has a `.htaccess`
  (nginx ignores it: make sure `files/` is not served).
* The overview aggregates all installations at most every 5 minutes per entity scope. Not measured on very large
  inventories (> 50 000 installations); a PHP `memory_limit` of 128 MB or more is recommended.

## Data sources and attribution

Softwaredeck uses public data; it is downloaded at runtime and stays on your server. Details, licences and terms:
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

**This product uses the NVD API but is not endorsed or certified by the NVD.** EPSS: see <https://www.first.org/epss>.
CVE® is a registered trademark of The MITRE Corporation. CISA KEV data: CC0 1.0. endoflife.date data: MIT License.

## License

Copyright (C) 2026 Husisusi

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public
License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later
version. It is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied
warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See [LICENSE](LICENSE) for the full text.

GLPI is a trademark of Teclib'. Softwaredeck is an independent plugin and not affiliated with Teclib', NIST, CISA, FIRST,
MITRE, Google, Microsoft, Canonical or Debian.
