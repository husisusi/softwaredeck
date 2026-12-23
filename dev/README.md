# Softwaredeck – tests and checks (not part of the plugin)

Only for development. Do NOT copy this into the GLPI plugin folder. In the GitHub repository this is the folder `dev/`;
run the commands from the repository root with `dev/` in front (`php dev/tests/run.php .`). `dev/tools/build_release.sh`
builds the release folder and ZIP (plugin only); run the security gate on `release/softwaredeck`.
Needs PHP 8.2+ (CLI) and Python 3 (the Twig check also needs the `jinja2` package). No GLPI needed.

    php tests/run.php <plugin-dir>                   # unit tests (filter: php tests/run.php <plugin-dir> feed)
    python3 -I tools/security_gate.py <plugin-dir>
    python3 -I tools/twig_check.py <plugin-dir>
    python3 -I tools/i18n_check.py <plugin-dir>
    python3 -I tools/build_locales.py <plugin-dir>   # rebuilds .pot / de_DE.po / de_DE.mo (German texts: tools/de_new.py)
    tools/local_tls_check.sh <plugin-dir>            # real cURL against a local HTTPS server (needs openssl and python3)
    python3 -I tools/browser_check.py <plugin-dir>   # real Chrome via playwright (optional; prints SKIP when playwright/Chrome is missing)

## Test files

The test files run in alphabetical order and some use helper functions of earlier files: run the whole suite, a filter
only for quick checks.

| File | Topic |
|---|---|
| `test_basics.php`, `test_parser_matcher.php`, `test_settings_report.php`, `test_cache_hooks.php` | versions, product matching, settings, report, cache, install/uninstall |
| `test_feed.php`, `test_redirect.php` | NVD download state machine with a fake server and clock; redirect handling of HttpFetcher |
| `test_x01_orange_status.php` … `test_x03_kev_safety_net.php` | "up to date, vulnerability open", Java "fixed in", collapse markup, Notepad++ / CPE escaping, KEV safety net, "not checked" |
| `test_x04_evidence_rules.php`, `test_x08_chrome_rollout.php` | "no verdict without evidence", vendor lists of Chrome and Edge, grace period, rollout (fraction) |
| `test_x05_ui_features.php` | accepted risks, "what to do first?", computer view, history |
| `test_x06_distro.php`, `test_x07_distro_repo.php` | dpkg comparison (also against the real `dpkg` when installed), releases, OSV data, rating per release, read-only queries |
| `test_x09_cna_records.php` | CVE record parser and download (CNA / CISA ADP) |
| `test_x10_ansible_kev_due.php`, `test_x11_tabs_cache.php`, `test_x12_tabs_run.php` | Ansible inventory, CISA due dates, release files, tabs, inventory totals cache |
| `test_x13_leftover_packages.php`, `test_x14_mobile_ranges.php` | packages of another release; mobile-only ranges and the one-time NVD rebuild |
| `test_x15_php_sury.php`, `test_x16_ubuntu_false_alarms.php` | PHP extensions and Sury; name lines, end-of-life targets, OS entries, packages without data |
| `test_x17_package_lists.php`, `test_x18_release_split.php` | package lists (parser, InRelease, SHA-256, by-hash, xz decoder, fake archive), split by release, console command |
| `test_x19_search.php` … `test_x22_pages_affected.php` | search terms and OS groups, CVE view, computers per CVE, pages and sorting, affected computers |
| `test_x32_tally_grade.php` | column "88 / 44 / 4", colour of "up to date %" by thresholds, settings range |
| `test_x33_classic_look.php` | classic look: square stickers, flat light colours, square bars with a solid fill, pulse without glow |
| `test_x34_no_emoji.php` | no emoji or symbol characters (Tabler icons instead), every template text translated to German |
| `test_x35_cna_editions.php` | CVE records with vendor + edition names (TeamViewer), platform rows, lowest fix per line, maintenance lines, re-fetch after a parser change |
| `test_x36_new_cves_first.php` | new CVE records fetched at once, newest first; CVE view says "no version data" instead of "not affected" |
| `test_x37_public_ip.php` | column "IP address" (public contact address of the GLPI agent): one valid IP per computer, newest agent, read-only query |
| `test_x38_architecture.php` | column "Architecture" (software version field arch): separate read-only query, cleaned values, never breaks the report |
| `test_x39_overview_pdf.php` | PDF report of the start page: rows (something to do / all), template contract, page numbers and breaks |
| `test_x40_device_filter.php` | computer lists: status buttons ("not up to date"), copy names / IPs of the rows shown, IP in the computer view, loading circle |
| `test_x41_java_patch.php` | Java patch releases (JEP 322, "17.0.21.1+2"): parser, patch release from the name, both directions of the CVE check, "fixed in" text |
| `test_x31_review_fixes.php` | code review: search independent of the rating, same release split in overview and report, trimmed comparisons, proxy login, inventory age |
| `test_x30_family_prefix.php` | report finds the members of a family when the version sits in the middle of the name |
| `test_x29_name_case.php` | "Git" / "git": names that differ only in case stay apart (MySQL compares without case) |
| `test_x28_filter_card.php` | filter card: search always visible, "x", advanced search, chips (markup contract; behaviour in `browser_check.py`) |
| `test_x27_tab_filter.php` | computer tab: filter bar, two-tone rows, "x", reset, copy, source column, inventory age, "source not checked" (markup contract; behaviour in `browser_check.py`) |
| `test_x26_installer_variants.php` | one product, several installers (7-Zip EXE / MSI), `26.06.00.0` = `26.06`, Oracle Java lifecycle |
| `test_x25_installer_build.php` | MSI build in the version (OpenVPN `2.6.701` = 2.6.7) |
| `test_x24_java_versions.php` | Java notations: Oracle MSI, `8u511`, `8.121` |
| `test_x23_store_apps.php` | Windows Store / system components: other numbering, lines in the name, side-by-side frameworks |

## What is real and what is modelled

* The NVD, OSV, CVE record, VersionHistory and edgeupdates answers are **modelled** on the documented formats (and on
  public example records); they are NOT real answers of those services. The package-list tests use generated `InRelease` /
  `Packages` files in the documented Debian format.
* Real-world version strings (Debian, Ubuntu, Sury, Chrome) are used where it matters.
* The redirect handling of HttpFetcher is tested twice: with fake answers (`tests/test_redirect.php`) and with real cURL
  against a local HTTPS server (`tools/local_tls_check.sh`).
* The Twig check converts Twig to Jinja2 and only checks structure and variable names; it does not run Twig.
* The browser check loads `tools/browser_fixture.html`, a hand-written page that mirrors the Twig output, together with
  the plugin's REAL `public/css` and `public/js`. The GLPI/Tabler theme is not loaded.
* GLPI classes (CommonGLPI, Session, DB, Symfony Console …) are replaced by small stand-ins; the real GLPI is not run.

## Security gate

`tools/security_gate.py` checks among others: only `SELECT`s through GLPI's query builder, no CronTask, the exact list of
approved hosts in `HttpFetcher::ALLOWED_HOSTS`, URL literals only to these hosts, POST only from OsvFeed with catalogue
values, package-list URLs only from AptCatalog with SHA-256 / size check, no inventory access in the download classes,
no `|raw` / `innerHTML`, validated CVE ids in tracker links, rights checks in the controllers, no control bytes in source
files, the GPL text in LICENSE, the NVD notice and the third-party notices, and that no tests or tools are in the package.
