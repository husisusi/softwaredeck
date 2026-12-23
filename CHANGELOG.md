# Changelog

All notable changes of Softwaredeck. Versions follow `setup.php` (`PLUGIN_SOFTWAREDECK_VERSION`).

## 1.6.1

* **Fix: Java patch releases.** A fourth version number of Java 9 and newer is a patch release (JEP 322):
  "17.0.21.1+2" is 17.0.21 patch 1, newer than 17.0.21. Softwaredeck cut Java versions after the third number, so
  Microsoft Build of OpenJDK 17.0.21.1+2 was reported with a vulnerability whose last affected version is 17.0.21, and
  a fix published as "17.0.21.1" was read as 17.0.21 (an unpatched 17.0.21 could have passed as fixed).
  * Versions from the vulnerability data and from the vendor lists keep the fourth number.
  * An installed version keeps it when a "+" follows ("17.0.21.1+2", also Debian/Ubuntu packages). Without "+"
    ("17.0.9.9") it stays an installer build number as before (Temurin MSI), which errs on the safe side.
  * Windows installers that write "17.0.21.1" or "17.0.21.12" as version: the patch release is taken from the
    software name ("Microsoft Build of OpenJDK 17.0.21.1+2 (x64)") when the first three numbers are the same. The
    version is still shown as GLPI has it.
  * "Fixed in" for Java 9 and newer now names the next possible version "≥ 17.0.21.1" (a patch release can fix
    it) instead of "≥ 17.0.22"; Java 8 stays "≥ 8u392". The hint text says so.

## 1.6.0

* **Loading indicator:** a turning circle in the middle of the screen while a plugin page is being built (opening it
  from the GLPI menu, filtering, paging, sorting, opening a report) - no text, no box, transparent background, like
  GLPI's own spinner (Tabler "spinner-border"). Not for downloads (CSV, Ansible) or the PDF report (new tab); gone again
  when the browser goes back to a page.
* **Computer list of a report** (and of the "Softwaredeck" tab of a software): buttons **All / Not up to date / Action
  required / Exploited / Critical / With CVE / Up to date / Inventory too old** (only those with hits), together with the
  quick filter; the choice is remembered in the browser. **Copy computer names** and **Copy IP addresses** copy exactly the
  rows shown, one per line (computers without an address are left out).
* **Computer view:** new column **IP address** (public contact address of the GLPI agent), the same buttons (Action
  required, Exploited, Critical, Vulnerability open, Update available, Inventory too old) and the two copy buttons.
* The quick filters also find IP addresses.

## 1.5.0

* **PDF report of the start page** (button "PDF report", opens a print page; "Save as PDF" in the print dialog):
  page 1 with the big "up to date %" in its grade colour, one sentence on the state, the overall bar, tiles, the history
  (only without filters) and "What to do first?" (top 10); then the 10 most serious vulnerabilities (exploited first,
  with the CISA due date) and the software with something to do (most red first). "With all software" in the toolbar
  switches to the whole list (at most 1500 rows, the CSV has all). Same rights, filters and data as the page.
* Both print pages (report of a software, PDF report) show page numbers at the bottom; "actively exploited" is a
  small "KEV" mark in print (the icon font is not loaded there).
* Security gate: every print route checks the read right first and answers only through the shared response with the
  Content-Security-Policy.

## 1.4.4

* Report (and the "Softwaredeck" tab of a software): new column **Architecture** next to "Version" in the computer list,
  also in the CSV (last column) and the PDF. It is the architecture of the installed version as the inventory reported it
  (`glpi_softwareversions.arch`, e.g. `x86_64`, `i686`, `amd64`, `all`), shown as GLPI has it. Read in a separate small
  read-only query, so the report keeps working even if a GLPI schema had no such field.
* "Last inventory" shows the time as well (date and hours:minutes, e.g. `2026-12-08 14:37`) in the report, the
  software tab, the computer view, CSV and PDF.

## 1.4.3

* Report (and the "Softwaredeck" tab of a software): new column **IP address** in the computer list, also in the CSV
  (last column) and the PDF. It is the "Public contact address" of the GLPI agent shown in the computer form
  (`glpi_agents.remote_addr`, read-only): one address per computer, of several agents the one with the newest contact,
  only a valid IPv4/IPv6 address. Only with the right "Computer: read", like computer names and users.

## 1.4.2

* CVE records: every record found by the daily discovery is fetched in the same run, newest CVE first (before: at
  most 400 a day in product order, so a CVE published yesterday could wait a day). Re-fetches of known records stay
  at 400 a day. Records left over (e.g. after the update to 1.4.1) are fetched at once, without waiting for the next
  discovery.
* CVE view: "No software in your inventory is affected" (green) only when the plugin has version data for the CVE.
  Otherwise it says "the plugin knows this CVE, but has no affected versions yet" or "this CVE is not (yet) in the
  vulnerability data of the plugin" (orange, no all-clear).

## 1.4.1

* Fixed: CVE records that name the vendor separately and one product per edition were not used. Example:
  CVE-2026-125690 (TeamViewer, CVSS 10.0, 7 Dec 2026): vendor "TeamViewer", products "Full Client", "Host",
  "Quick Support", "Portable", affected below 15.84.7. The record's product names did not match the catalogue, so the
  CVE had no versions and did not show up. Vendor and product are now also read together.
* CVE records with several fixes are reduced without inventing findings: rows only for macOS/Linux are left out when
  the record has Windows rows; of fixes in the same version line the lowest counts; maintenance lines with their own fix
  (15.64.12, 14.7, 13.2) are cut out of the main range. Rows for mobile systems, AR glasses and SDKs stay out.
* Data of the older parser is fetched again at once after the update (not after 7 days).

## 1.4.0

* "Advanced search" is always folded when a page loads, also after a search with advanced filters (the set filters
  show as chips and as the number on the button). Esc in the open panel folds it and goes back to the button.
* "All software" (back to the overview on the report, computer view and CVE view) is a framed, light red button.
* Overview: narrower status bar column, so software names stay on one line; product tags do not wrap.
* New demo screenshot in the README (invented data, current look).

## 1.3.8

* Fixed: in the version list of a report, long status words (e.g. "159.0.8154.58 Early Stable · 0.5 %",
  "158.0.8127.108 · rollout 3/7 days") ran out of the card on the right. They wrap inside their column now.

## 1.3.7

* Status and version bars: square with the dark frame, but a solid fill without the LED gaps, in colours a little
  darker than in 1.3.6 (still lighter than the base colours); "action required" is dark red instead of striped.

## 1.3.6

* No emoji or symbol characters any more: check mark, warning sign, arrow, cross, "i", flame and the rollout mark are
  small Tabler icons now (the icon set of GLPI); the sort marks in table headers are drawn with CSS.
* Lit blocks of the LED bars are much lighter (pastel); "action required" is light red / dark striped.
* Fixed: since 1.3.0 the German translation file was not rebuilt, so about 18 new texts (search field, "Advanced
  search", filter chips, the "88 / 44 / 4" column and its tooltips, the percent thresholds) were shown in English.
  A test now checks that every template text has a German translation.

## 1.3.5

* Classic look ("less glossy"): stickers and status words are **square** with a light, flat colour and a thin
  border of the same colour; the solid red CVE sticker is light red now. "Critical" stays dark (so it differs from
  "high"), but flat: no glow, the blinking only fades.
* Status bars and version bars look like an **LED segment meter**: dark frame, lit blocks with small gaps, unlit
  blocks dark. "Action required" is shown in red/black stripes so it stays visible in the dark frame. The bars also
  print with their colours.
* Square corners on cards, tiles, chips, buttons and dots; card titles as small headlines with a line underneath;
  numbers (percent, "88 / 44 / 4", tiles) in a monospaced font like an old display.
* Only the stylesheet changed; content, words, filters and data are the same as in 1.3.4.

## 1.3.4

* Overview: new column left of the status bar with three numbers, e.g. **88 / 44 / 4** – installations up to date
  (green) / update available or vulnerability open (amber) / action required (red: end of life, security update
  missing, below the minimum version). Not rated and accepted installations are in the tooltip; zero is shown muted.
  Sortable (most red first).
* "Up to date %" is coloured by thresholds: **green from 75 %, amber from 50 %, red below** (before: red as soon as one
  installation was red). The thresholds can be changed in the settings (rating rules).
* The KPI tile "Up to date" shows the percentage in the same colour; the report of a software shows the three numbers
  and the coloured percentage in its status card.

## 1.3.3

Fixes from a full code review:

* **The search no longer changes ratings.** The software search was applied in the database query, so a family was
  rated only with the versions whose GLPI name matched (search "19.00" made 7-Zip 19.00 "up to date", "-edition" took
  away the MSI variant as reference). The inventory totals are now always read without the search; the search picks
  whole families afterwards (with all their versions) and the KPIs count the software found.
* **Report and overview split Debian/Ubuntu packages by release with the same rule.** The report split only the
  catalogue packages, so e.g. "docker-ce" or "rclone" could be rated differently than in the overview.
* **Accepted risks match the software name exactly** (a Windows program and a Debian package with the same name in
  another case are different software).
* **Proxy login with special characters:** user and password are given to cURL as they are (they were URL-encoded,
  so a password like "p@ss" failed).
* Versions with trailing zero parts are equal in all comparisons, not only in the GLPI comparison (`26.06` = `26.06.00.0`).
* Computer tab: "last inventory" is highlighted with the same limit as "inventory too old" (setting, default 30 days)
  instead of a fixed 7 days.
* Overview: the "problems" link keeps the other filters; the CSV names the release support as reference source.

## 1.3.2

* Fix: the report found no installations when the version sits in the middle of the name ("Wireshark 3.4.9 64-bit",
  "OpenVPN 2.6.7-I001 amd64"): the names of a family were searched with the whole family name as prefix
  ("Wireshark 64-bit%"), which no name starts with. Now the first word is the prefix, the exact family check follows.

## 1.3.1

* Fix: software names that differ only in case ("Git" from the Windows agent, "git" the Debian package) are two GLPI
  records, but MySQL compares names without case. The report of "Git" found no installation at all (the name lookup
  returned only "git"), and it could have mixed in the Debian package's installations. Names are now looked up with
  their record and compared exactly after every query; the overview counts per software record.
* A report without installations no longer names "fix versions of the distribution" as version check.

## 1.3.0

* Filter card (overview, report, computer view, CVE view) rebuilt: the **search field is always visible**, with its own
  **×** that takes the search out again (without JavaScript a link does the same). Next to it **Advanced search** folds
  out entity, status, type, operating system, minimum version and "Show"; it opens by itself when one of them is set
  and shows how many are set.
* Active filters are shown as **chips** under the search, each with a **×** to remove just this filter;
  **Reset all** clears everything. Removing a filter also updates the remembered filters (OS buttons, too).
* The filter card is left out when printing.

## 1.2.0

* Every search field has its own **×** to clear it (the browser's own is missing in Firefox and hidden by the GLPI
  theme); hits of the text filter are highlighted.
* Computer tab:
  * **Reset filter** (text and status button at once, shown only while a filter is active).
  * **Copy names** of the programs shown (one per line, e.g. for `apt` or a ticket); works on http intranet pages, too.
  * The last chosen status button is remembered for the next computer (browser storage, only the button name).
  * **Last inventory** of the computer at the top, highlighted from 7 days.
  * Column **Source**: where the rating comes from (security data, package list, Sury, vendor list, endoflife.date,
    release support, GLPI comparison).
  * **Source not checked** (Debian/Ubuntu): packages that only the newest version in GLPI vouches for, because the
    package lists of their source are not loaded (Docker, Mozilla, Zentyal, backports, installed by hand), are no longer
    counted as "up to date" but shown in their own group with a hint to `apt list --upgradable`.

## 1.1.0

* Computer tab: filter bar at the top – text filter (name, version, status, update target; `/` jumps into it, `Esc`
  clears it) and buttons *All*, *To update*, *Action required*, *Exploited*, *Critical*, *With CVE*, *Up to date*,
  *Not rated*. Folded groups with hits open, groups without hits are hidden, a counter shows "x of y programs".
  Shown by the script only (without JavaScript nothing changes); nothing is loaded, it filters the page itself.
* Two-tone rows in long lists (computer tab, computer view, computer list of the report, CVE view, affected computers):
  every second visible row is slightly shaded, also after filtering and sorting; light and dark palette.

## 1.0.8

* Fix: one product with several installers is compared as one. The 7-Zip EXE installer registers as
  "7-Zip 19.00 (x64)", the MSI as "7-Zip 26.06 (x64 edition)": two families, each compared only with its own newest
  version in GLPI (EXE 19.00 → 26.02 although 26.06 is installed elsewhere). Families that differ only by
  architecture / installer marks (x64, x86, amd64, 64-bit, "x64 edition", language tags) now share the newest
  version in GLPI as reference - in the overview, the report, the computer view and the tabs. They stay separate rows.
* Fix: versions with trailing zero parts are the same release (`26.06.00.0` = `26.06`).
* Oracle's Java installers ("Java 8 Update 201", "Java(TM) SE Development Kit …") use the Oracle JDK lifecycle of
  endoflife.date: the update target is the newest Java 8 update, not only the smallest version with the CVE fixes.

## 1.0.7

* Fix: OpenVPN installers write the build number into the version ("OpenVPN 2.6.7-I001 amd64" is installed as
  `2.6.701`). This was read as newer than the newest 2.6 release and shown "up to date, vulnerability open". The
  version is now rated and checked against the NVD as the real release (2.6.7) and still shown as installed.

## 1.0.6

* Fix: a version that is the newest **in GLPI** but has a serious (CVSS ≥ 7) or actively exploited vulnerability with a
  released fix is no longer "up to date, vulnerability open" (orange) but "security update missing" (red), with the
  fix version as update target. Real-world case: Java 8 Update 201, the only Java 8 in GLPI, NVD: fixed after 8u491.
  Orange stays for the newest version when no newer release is proven (no fix yet, or the last affected version is the
  installed one).
* Fix: all updates of a Java line are one family ("Java 8 Update 201" and "Java 8 Update 471" → "Java 8 Update"), and
  OpenVPN installer names ("OpenVPN 2.6.7-I001 amd64") are grouped as one product.

## 1.0.5

* Fix: Java 8 was rated "up to date" whatever its update: endoflife.date writes `8u511`, which was read as `8`, and the
  Oracle installer writes `8.0.2010.9` for 8u201. Java versions are now compared the Java way (8u201 < 8u511), and the
  update target is written `8u511`.
* Fix: Java 8 versions like `8.121` / `1.8.121` mean update 121 (8u121), not 8.121.0. This made old Java 8 updates
  look affected by vulnerabilities fixed long ago and showed fix versions like `≥ 8.121.1`.

## 1.0.4

* Windows app frameworks that apps install side by side (Microsoft UI Xaml, VCLibs / Visual C++ UWP Runtime Package,
  .NET Native, Windows App Runtime, Engagement Framework) get no verdict any more (grey, reason in the "?"). GLPI often
  files versions of several such packages under one name (e.g. Xaml 2.5, Xaml 2.6, VCLibs and Windows copies under
  "Microsoft UI Xaml 2.5"), and an older version stays on purpose while an app needs it. The Win32 Visual C++
  Redistributable is still rated.

## 1.0.3

* Fix: versions that count from a Windows build (`10.0.26100.8737`, `44.19041.1266.0`, `44.22621.1992.0`) are the copies
  that come with Windows; they are now compared only with versions of the same build, never with the Store numbering
  (`Microsoft UI Xaml 2.8` 8.2511 is no older `44.22621`, `Local AI Manager` 0.20.65 no older `10.0.26100`).

## 1.0.2

* Fix: Windows Store and system components (MSIX / AppX) were compared across two numberings – the copy that comes
  with Windows counts from the build (`1000.26100.7171.0`, `8000.800.1936.100`), the Store copy from its own release
  (`16.0.20625.20108`) – and showed nonsense update targets. A newest version found in GLPI is now only a reference for
  versions of the same numbering (its first number is not ten times larger and at least 100).
* Fix: side-by-side frameworks with the line in the name (`Microsoft UI Xaml 2.5` and `2.8`) are compared only within
  their line.

## 1.0.1

* Fix: in "What to do first?" on the overview, software that was not on the current page of the list had no link to its
  report. Every entry is linked now.

## 1.0.0 – first public release

* Overview of every software in GLPI with its installed versions, KPI tiles, status bars, "What to do first?", history
  charts, pages of 50 rows and sorting on the server.
* Report per software with rating per version ("why" tooltip), vulnerabilities, Debian / Ubuntu fixes per release,
  computer list with user, PDF (print page) and CSV export.
* CVE view: every CVE of the inventory, search by CVE number or words, details with affected software, fix versions and
  every affected computer.
* Computer view with Ansible inventory export; tab "Softwaredeck" on GLPI software and computers.
* Rating "no verdict without evidence": endoflife.date, official version lists of Google Chrome (fully rolled out
  version) and Microsoft Edge, grace period, minimum version, accepted risks (time-limited exceptions).
* Vulnerabilities: version-exact NVD check, versions from CVE records (CNA / CISA ADP), CISA KEV with due dates, EPSS.
* Debian / Ubuntu: fix data of the distribution per release (OSV), package lists of the releases like `apt update`,
  left-over packages, third-party repositories (Sury, Docker, …), packages installed by hand.
* Search with words, exclusions, phrases, wildcards and CVE numbers; operating system as text with groups (`linux`).
* Console command `plugins:softwaredeck:update` for downloads from the crontab of the web server user.
* Security: read-only towards the GLPI database, GLPI rights and entities, no inventory data in any request, fixed host
  allowlist, hardened downloads, validated feeds and inputs.
* German translation.
