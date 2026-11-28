# Changelog

All notable changes of Softwaredeck. Versions follow `setup.php` (`PLUGIN_SOFTWAREDECK_VERSION`).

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
