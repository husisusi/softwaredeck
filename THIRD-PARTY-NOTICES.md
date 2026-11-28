# Third-party notices

Softwaredeck is licensed under the GNU General Public License v3.0 or later (see [LICENSE](LICENSE)).
It contains **no third-party code and no third-party data**. The data listed below is downloaded at runtime, on the
GLPI server that runs the plugin, directly from its publishers. Their terms apply to that data; the short summaries
below are no legal advice – read the linked terms.

## Data sources

| Source | Publisher | Terms | What the plugin does |
|---|---|---|---|
| [endoflife.date](https://endoflife.date) | endoflife.date contributors | [MIT License](https://github.com/endoflife-date/endoflife.date/blob/master/LICENSE) | downloads the public product catalogue |
| [National Vulnerability Database (NVD)](https://nvd.nist.gov) | NIST | [NVD API Terms of Use](https://nvd.nist.gov/developers/terms-of-use) | downloads CVEs, CVSS scores and version ranges |
| [Known Exploited Vulnerabilities (KEV)](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CISA | CC0 1.0 (see [cisagov/kev-data](https://github.com/cisagov/kev-data)) | downloads the public catalogue |
| [EPSS](https://www.first.org/epss) | FIRST | [EPSS usage agreement](https://www.first.org/epss) (free use, attribution requested) | downloads the daily public score file |
| [CVE records](https://www.cve.org) ([CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5)) | CVE Program / The MITRE Corporation | [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse) | reads single CVE records by CVE id |
| [OSV](https://osv.dev) (Ubuntu CVE Tracker, Debian Security Tracker) | Google OSV team; Canonical; Debian Security Team | terms of [osv.dev](https://google.github.io/osv.dev/) and of the original publishers | queries fix versions with fixed package and release names |
| Package lists of Debian, Ubuntu and of PHP by Ondřej Surý | Debian, Canonical, Ondřej Surý | terms of the respective archives | downloads `InRelease` and `Packages` files like `apt update` |
| Chrome VersionHistory API | Google | [Google APIs Terms of Service](https://developers.google.com/terms) | downloads the public version history of Chrome |
| Microsoft Edge update list (`edgeupdates.microsoft.com`) | Microsoft | terms of the Microsoft service | downloads the public list of Edge versions |

### Required and requested notices

* **NVD** (asked for by the NVD API Terms of Use, shown in the plugin):
  *This product uses the NVD API but is not endorsed or certified by the NVD.*
* **EPSS** (attribution asked for by FIRST): see EPSS at <https://www.first.org/epss>.
* **CVE**: CVE records are published by the CVE Program under the CVE Terms of Use; copyright © The MITRE Corporation.
  CVE® is a registered trademark of The MITRE Corporation.
* **CISA KEV**: data by the Cybersecurity and Infrastructure Security Agency (CISA), dedicated to the public domain (CC0 1.0).
* **endoflife.date**: data © the endoflife.date contributors, MIT License.

## Code

* **xz / LZMA2 decoder** (`src/XzDecoder.php`): written for this plugin from the published xz and LZMA2 format
  descriptions; its structure follows XZ Embedded by Lasse Collin and Igor Pavlov (public domain / 0BSD). No code was
  copied.
* **GLPI** (GPL-3.0-or-later, Teclib') provides at runtime what the plugin uses: Symfony, Twig, the Tabler theme and the
  Tabler Icons. None of it is bundled with the plugin.

## Trademarks

GLPI is a trademark of Teclib'. Google Chrome is a trademark of Google LLC; Microsoft Edge is a trademark of the
Microsoft group of companies. Debian is a trademark of Software in the Public Interest, Inc.; Ubuntu is a trademark of
Canonical Ltd. CVE® is a registered trademark of The MITRE Corporation. All other names are trademarks of their owners.
Softwaredeck is an independent project and is not affiliated with, endorsed or certified by any of them.
