# Changelog

All notable changes of Softwaredeck. Versions follow `setup.php` (`PLUGIN_SOFTWAREDECK_VERSION`).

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
