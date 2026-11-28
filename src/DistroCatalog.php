<?php

/**
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 */

namespace GlpiPlugin\Softwaredeck;

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Fixed knowledge about Debian / Ubuntu packages.
 *
 * Why: distributions fix security problems by back-porting the patch into the
 * OLD upstream version ("1:8.9p1-3ubuntu0.18" is OpenSSH 8.9p1 with all
 * fixes). A comparison with the upstream version or with NVD version ranges
 * is therefore wrong for these packages. The correct source are the
 * distribution's own fix versions (Ubuntu CVE tracker, Debian security
 * tracker), which OsvFeed downloads from api.osv.dev.
 *
 * Privacy: what is downloaded is decided ONLY by this file (source package
 * names x ECOSYSTEMS) - never by the inventory.
 */
final class DistroCatalog
{
    /** Releases whose security data is downloaded (OSV ecosystem names). */
    public const ECOSYSTEMS = ['Ubuntu:22.04:LTS', 'Ubuntu:24.04:LTS', 'Ubuntu:26.04:LTS', 'Debian:12', 'Debian:13'];

    /**
     * Known releases: label and the end of free security support
     * (Ubuntu: standard support, without Ubuntu Pro; Debian: end of LTS).
     * Source: endoflife.date (checked 2026-11-26).
     */
    public const RELEASES = [
        'Ubuntu:16.04:LTS' => ['Ubuntu 16.04 LTS', '2021-04-30'],
        'Ubuntu:18.04:LTS' => ['Ubuntu 18.04 LTS', '2023-05-31'],
        'Ubuntu:20.04:LTS' => ['Ubuntu 20.04 LTS', '2025-05-31'],
        'Ubuntu:22.04:LTS' => ['Ubuntu 22.04 LTS', '2027-06-01'],
        'Ubuntu:23.10'     => ['Ubuntu 23.10', '2024-07-11'],
        'Ubuntu:24.04:LTS' => ['Ubuntu 24.04 LTS', '2029-05-31'],
        'Ubuntu:24.10'     => ['Ubuntu 24.10', '2025-07-10'],
        'Ubuntu:25.04'     => ['Ubuntu 25.04', '2026-01-15'],
        'Ubuntu:25.10'     => ['Ubuntu 25.10', '2026-07-01'],
        'Ubuntu:26.04:LTS' => ['Ubuntu 26.04 LTS', '2031-05-29'],
        'Ubuntu:26.10'     => ['Ubuntu 26.10', '2027-07-15'],
        'Debian:9'         => ['Debian 9', '2022-06-30'],
        'Debian:10'        => ['Debian 10', '2024-06-30'],
        'Debian:11'        => ['Debian 11', '2026-08-31'],
        'Debian:12'        => ['Debian 12', '2028-06-30'],
        'Debian:13'        => ['Debian 13', '2030-06-30'],
    ];

    /** Linux Mint major version => Ubuntu base; LMDE => Debian base. */
    private const MINT = ['19' => 'Ubuntu:18.04:LTS', '20' => 'Ubuntu:20.04:LTS', '21' => 'Ubuntu:22.04:LTS', '22' => 'Ubuntu:24.04:LTS', '23' => 'Ubuntu:26.04:LTS'];
    private const LMDE = ['4' => 'Debian:10', '5' => 'Debian:11', '6' => 'Debian:12', '7' => 'Debian:13'];
    private const DEBIAN_CODENAMES = ['stretch' => '9', 'buster' => '10', 'bullseye' => '11', 'bookworm' => '12', 'trixie' => '13', 'forky' => '14'];

    /**
     * Packages that follow the upstream version (Debian/Ubuntu ship the new
     * upstream release instead of back-ports): rated like other software.
     */
    public const UPSTREAM_TRACKING = '/^(?:firefox-esr|firefox-esr-l10n-.+|thunderbird|thunderbird-l10n-.+|chromium|chromium-(?:common|sandbox|driver|l10n|browser)|chromium-browser)$/';

    /**
     * Binary package => source package, only binaries whose version is the
     * source version (checked with dpkg on Ubuntu 24.04). Binaries with an own
     * version (bsdutils, libdevmapper, gcc, php-common, ...) are left out on
     * purpose: a comparison with the source fix version would be wrong.
     *
     * @var array<string, list<string>> source => binaries
     */
    public const BINARIES = [
        'openssh'      => ['openssh-client', 'openssh-server', 'openssh-sftp-server', 'ssh', 'ssh-askpass-gnome'],
        'openssl'      => ['openssl', 'libssl3', 'libssl3t64', 'libssl1.1', 'libssl-dev'],
        'sudo'         => ['sudo', 'sudo-ldap'],
        'glibc'        => ['libc6', 'libc-bin', 'libc-dev-bin', 'libc6-dev', 'libc-l10n', 'locales', 'locales-all'],
        'systemd'      => ['systemd', 'systemd-sysv', 'libsystemd0', 'libsystemd-shared', 'libudev1', 'udev', 'libpam-systemd', 'libnss-systemd',
                           'systemd-timesyncd', 'systemd-resolved', 'systemd-dev', 'systemd-boot', 'systemd-container'],
        'curl'         => ['curl', 'libcurl4', 'libcurl4t64', 'libcurl3-gnutls', 'libcurl3t64-gnutls', 'libcurl4-openssl-dev'],
        'xz-utils'     => ['xz-utils', 'liblzma5'],
        'zlib'         => ['zlib1g', 'zlib1g-dev'],
        'bash'         => ['bash'],
        'policykit-1'  => ['policykit-1', 'polkitd', 'pkexec', 'libpolkit-gobject-1-0', 'libpolkit-agent-1-0'],
        'gnutls28'     => ['libgnutls30', 'libgnutls30t64', 'gnutls-bin'],
        'libgcrypt20'  => ['libgcrypt20'],
        'gnupg2'       => ['gnupg', 'gnupg2', 'gpg', 'gpg-agent', 'gpgv', 'gpgsm', 'gpgconf', 'dirmngr', 'gnupg-utils', 'gpg-wks-client', 'keyboxd'],
        'krb5'         => ['libkrb5-3', 'libgssapi-krb5-2', 'libk5crypto3', 'libkrb5support0', 'krb5-user', 'krb5-locales'],
        'pam'          => ['libpam0g', 'libpam-modules', 'libpam-modules-bin', 'libpam-runtime'],
        'shadow'       => ['passwd'],
        'util-linux'   => ['util-linux', 'mount', 'fdisk', 'libblkid1', 'libmount1', 'libuuid1', 'libfdisk1', 'libsmartcols1', 'uuid-runtime'],
        'tar'          => ['tar'],
        'gzip'         => ['gzip'],
        'unzip'        => ['unzip'],
        'zip'          => ['zip'],
        'libxml2'      => ['libxml2', 'libxml2-utils'],
        'libxslt'      => ['libxslt1.1', 'xsltproc'],
        'expat'        => ['libexpat1'],
        'sqlite3'      => ['sqlite3', 'libsqlite3-0'],
        'libarchive'   => ['libarchive13', 'libarchive13t64', 'libarchive-tools'],
        'libssh'       => ['libssh-4', 'libssh-gcrypt-4'],
        'libssh2'      => ['libssh2-1', 'libssh2-1t64'],
        'nghttp2'      => ['libnghttp2-14'],
        'c-ares'       => ['libc-ares2'],
        'libidn2'      => ['libidn2-0'],
        'nss'          => ['libnss3', 'libnss3-tools'],
        'ncurses'      => ['libncurses6', 'libncursesw6', 'libtinfo6', 'ncurses-base', 'ncurses-bin'],
        'less'         => ['less'],
        'file'         => ['file', 'libmagic1', 'libmagic1t64', 'libmagic-mgc'],
        'git'          => ['git', 'git-man'],
        'vim'          => ['vim', 'vim-common', 'vim-runtime', 'vim-tiny', 'vim-nox', 'vim-gtk3', 'xxd'],
        'rsync'        => ['rsync'],
        'wget'         => ['wget'],
        'perl'         => ['perl', 'perl-base'],
        'nodejs'       => ['nodejs'],
        'intel-microcode' => ['intel-microcode'],
        'amd64-microcode' => ['amd64-microcode'],
        'grub2'        => ['grub-common', 'grub2-common', 'grub-pc', 'grub-pc-bin', 'grub-efi-amd64-bin'],
        'dbus'         => ['dbus', 'dbus-bin', 'dbus-daemon', 'dbus-user-session', 'dbus-session-bus-common', 'dbus-system-bus-common', 'libdbus-1-3'],
        'apparmor'     => ['apparmor', 'libapparmor1'],
        'snapd'        => ['snapd'],
        'cron'         => ['cron', 'cron-daemon-common'],
        'procps'       => ['procps', 'libproc2-0', 'libprocps8'],
        'e2fsprogs'    => ['e2fsprogs', 'libcom-err2', 'libext2fs2', 'libext2fs2t64', 'libss2', 'logsave'],
        'cpio'         => ['cpio'],
        'openldap'     => ['libldap2', 'libldap-2.5-0', 'libldap-common', 'ldap-utils', 'slapd'],
        'cyrus-sasl2'  => ['libsasl2-2', 'libsasl2-modules', 'libsasl2-modules-db'],
        'libtasn1-6'   => ['libtasn1-6'],
        'p11-kit'      => ['p11-kit', 'p11-kit-modules', 'libp11-kit0'],
        'libzstd'      => ['libzstd1', 'zstd'],
        'lz4'          => ['liblz4-1', 'lz4'],
        'bzip2'        => ['bzip2', 'libbz2-1.0'],
        'libpng1.6'    => ['libpng16-16', 'libpng16-16t64'],
        'libjpeg-turbo' => ['libjpeg-turbo8', 'libjpeg62-turbo', 'libturbojpeg0', 'libturbojpeg'],
        'tiff'         => ['libtiff6', 'libtiff5', 'libtiffxx6'],
        'libwebp'      => ['libwebp7', 'libwebpdemux2', 'libwebpmux3', 'libsharpyuv0'],
        'giflib'       => ['libgif7'],
        'freetype'     => ['libfreetype6'],
        'fontconfig'   => ['fontconfig', 'fontconfig-config', 'libfontconfig1'],
        'poppler'      => ['poppler-utils', 'libpoppler-glib8', 'libpoppler-glib8t64'],
        'ghostscript'  => ['ghostscript', 'libgs9', 'libgs10', 'libgs10-common', 'libgs9-common', 'libgs-common'],
        'imagemagick'  => ['imagemagick'],
        'ffmpeg'       => ['ffmpeg'],
        'vlc'          => ['vlc', 'vlc-bin', 'vlc-data', 'libvlc5', 'libvlccore9'],
        'gst-plugins-base1.0' => ['gstreamer1.0-plugins-base', 'libgstreamer-plugins-base1.0-0', 'libgstreamer-gl1.0-0'],
        'gst-plugins-good1.0' => ['gstreamer1.0-plugins-good', 'libgstreamer-plugins-good1.0-0'],
        'gst-plugins-bad1.0'  => ['gstreamer1.0-plugins-bad', 'libgstreamer-plugins-bad1.0-0'],
        'gst-plugins-ugly1.0' => ['gstreamer1.0-plugins-ugly'],
        'cups'         => ['cups', 'cups-daemon', 'cups-client', 'cups-common', 'cups-bsd', 'cups-core-drivers', 'cups-server-common', 'cups-ppdc', 'libcups2', 'libcups2t64', 'libcupsimage2', 'libcupsimage2t64'],
        'cups-filters' => ['cups-filters', 'cups-filters-core-drivers'],
        'avahi'        => ['avahi-daemon', 'avahi-utils', 'libavahi-client3', 'libavahi-common3', 'libavahi-common-data', 'libavahi-core7'],
        'bluez'        => ['bluez', 'bluez-obexd', 'bluez-cups', 'libbluetooth3'],
        'wpa'          => ['wpasupplicant', 'hostapd'],
        'network-manager' => ['network-manager', 'libnm0'],
        'dnsmasq'      => ['dnsmasq', 'dnsmasq-base'],
        'isc-dhcp'     => ['isc-dhcp-client', 'isc-dhcp-common', 'isc-dhcp-server'],
        'bind9'        => ['bind9', 'bind9-host', 'bind9-dnsutils', 'bind9-libs', 'bind9-utils', 'dnsutils'],
        'samba'        => ['samba', 'samba-common', 'samba-common-bin', 'samba-libs', 'smbclient', 'libsmbclient', 'libsmbclient0', 'libwbclient0', 'winbind',
                           'python3-samba', 'samba-dsdb-modules', 'samba-vfs-modules', 'samba-ad-dc', 'libnss-winbind', 'libpam-winbind'],
        'apache2'      => ['apache2', 'apache2-bin', 'apache2-data', 'apache2-utils'],
        'nginx'        => ['nginx', 'nginx-common', 'nginx-core', 'nginx-full', 'nginx-light', 'nginx-extras'],
        'haproxy'      => ['haproxy'],
        'squid'        => ['squid', 'squid-common'],
        'postfix'      => ['postfix'],
        'exim4'        => ['exim4', 'exim4-base', 'exim4-config', 'exim4-daemon-light', 'exim4-daemon-heavy'],
        'dovecot'      => ['dovecot-core', 'dovecot-imapd', 'dovecot-pop3d', 'dovecot-lmtpd', 'dovecot-sieve', 'dovecot-managesieved'],
        'mariadb'      => ['mariadb-server', 'mariadb-client', 'mariadb-common', 'mariadb-server-core', 'mariadb-client-core', 'libmariadb3'],
        'mariadb-10.6' => ['mariadb-server-10.6', 'mariadb-client-10.6', 'mariadb-server-core-10.6', 'mariadb-client-core-10.6'],
        'mysql-8.0'    => ['mysql-server-8.0', 'mysql-client-8.0', 'mysql-server-core-8.0', 'mysql-client-core-8.0', 'libmysqlclient21'],
        'mysql-8.4'    => ['mysql-server-8.4', 'mysql-client-8.4', 'mysql-server-core-8.4', 'mysql-client-core-8.4', 'libmysqlclient24'],
        'redis'        => ['redis', 'redis-server', 'redis-tools'],
        'qemu'         => ['qemu-system-x86', 'qemu-system-common', 'qemu-system-data', 'qemu-system-gui', 'qemu-utils', 'qemu-block-extra', 'qemu-guest-agent', 'qemu-kvm'],
        'libvirt'      => ['libvirt0', 'libvirt-daemon', 'libvirt-daemon-system', 'libvirt-clients'],
        'containerd'   => ['containerd'],
        'runc'         => ['runc'],
        'docker.io'    => ['docker.io'],
        'xorg-server'  => ['xserver-xorg-core', 'xserver-common', 'xserver-xorg-legacy', 'xvfb', 'xnest', 'xserver-xephyr'],
        'xwayland'     => ['xwayland'],
        'libsoup2.4'   => ['libsoup2.4-1', 'libsoup2.4-common', 'libsoup-gnome2.4-1'],
        'libsoup3'     => ['libsoup-3.0-0', 'libsoup-3.0-common'],
        'glib2.0'      => ['libglib2.0-0', 'libglib2.0-0t64', 'libglib2.0-bin', 'libglib2.0-data'],
        'gdk-pixbuf'   => ['libgdk-pixbuf-2.0-0', 'libgdk-pixbuf2.0-0', 'libgdk-pixbuf2.0-common', 'libgdk-pixbuf2.0-bin'],
        'libreoffice'  => ['libreoffice', 'libreoffice-core', 'libreoffice-common', 'libreoffice-writer', 'libreoffice-calc', 'libreoffice-impress',
                           'libreoffice-draw', 'libreoffice-math', 'libreoffice-base-core'],
        'net-snmp'     => ['snmp', 'snmpd', 'libsnmp-base'],
        'ntpsec'       => ['ntpsec', 'ntpsec-ntpdate'],
        'chrony'       => ['chrony'],
        'openvpn'      => ['openvpn'],
        'strongswan'   => ['strongswan', 'strongswan-starter', 'strongswan-charon', 'strongswan-libcharon', 'libstrongswan', 'charon-systemd'],
        'libx11'       => ['libx11-6', 'libx11-data', 'libx11-xcb1'],
        'apt'          => ['apt', 'apt-utils', 'libapt-pkg6.0', 'libapt-pkg6.0t64'],
        'dpkg'         => ['dpkg'],
        'pcre2'        => ['libpcre2-8-0', 'libpcre2-16-0', 'libpcre2-32-0', 'libpcre2-posix3'],
        'unbound'      => ['unbound', 'libunbound8'],
        'libsndfile'   => ['libsndfile1'],
        'exiv2'        => ['exiv2'],
        'libheif'      => ['libheif1'],
        'libde265'     => ['libde265-0'],
        'jq'           => ['jq', 'libjq1'],
        'libyaml'      => ['libyaml-0-2'],
        'sssd'         => ['sssd', 'sssd-common', 'sssd-ad', 'sssd-ad-common', 'sssd-ldap', 'sssd-krb5', 'sssd-krb5-common', 'sssd-ipa', 'sssd-proxy'],
        'wireshark'    => ['wireshark', 'wireshark-common', 'wireshark-qt', 'tshark'],
        'filezilla'    => ['filezilla', 'filezilla-common'],
        'putty'        => ['putty', 'putty-tools'],
        '7zip'         => ['7zip'],
        'p7zip'        => ['p7zip', 'p7zip-full'],
        'tomcat9'      => ['tomcat9', 'libtomcat9-java', 'tomcat9-common'],
        'tomcat10'     => ['tomcat10', 'libtomcat10-java', 'tomcat10-common'],
        'tomcat11'     => ['tomcat11', 'libtomcat11-java', 'tomcat11-common'],
    ];

    /**
     * Binary names with a number in them (library versions, language
     * versions). The source is built from the match, so only names of this
     * shape are accepted. pattern => source ("$1" = first group).
     */
    private const PATTERNS = [
        // only the binaries the php8.x SOURCE builds. Extensions of other projects are called
        // "php8.2-apcu", "php8.2-redis", "php8.2-imagick" too, but have their own version (APCu 5.1.28)
        // and their own source - the PHP fixes never apply to them.
        '/^(php8\.[0-9])(?:-(?:bcmath|bz2|cgi|cli|common|curl|dba|dev|enchant|fpm|gd|gmp|intl|ldap|mbstring|mysql|odbc|opcache|pgsql|phpdbg|readline|snmp|soap|sqlite3|sybase|tidy|xml|xsl|zip))?$/' => '$1',
        '/^(php8\.[1-3])-(?:imap|pspell)$/'                                    => '$1', // PECL since PHP 8.4
        '/^libapache2-mod-(php8\.[0-9])$/'                                     => '$1',
        '/^lib(php8\.[0-9])-embed$/'                                           => '$1',
        '/^(openjdk-(?:8|11|17|21|25))-(?:jre|jre-headless|jdk|jdk-headless)$/' => '$1',
        '/^(python3\.(?:9|1[0-4]))(?:-minimal|-venv|-dev)?$/'                  => '$1',
        '/^lib(python3\.(?:9|1[0-4]))(?:-minimal|-stdlib|t64)?$/'              => '$1',
        '/^(postgresql-(?:1[3-9]))$/'                                          => '$1',
        '/^postgresql-client-(1[3-9])$/'                                       => 'postgresql-$1',
        '/^(ruby3\.[0-4])$/'                                                   => '$1',
        '/^lib(ruby3\.[0-4])(?:t64)?$/'                                        => '$1',
        '/^libpoppler\d{2,3}(?:t64)?$/'                                        => 'poppler',
        '/^lib(?:avcodec|avformat|avutil|avfilter|avdevice|swscale|swresample|postproc)\d{2}(?:t64)?$/' => 'ffmpeg',
        '/^libmagick(?:core|wand|\+\+)-[67]\.q16(?:hdri)?-\d{1,2}(?:t64)?(?:-extra)?$/' => 'imagemagick',
        '/^imagemagick-[67](?:\.q16(?:hdri)?|-common)$/'                       => 'imagemagick',
        '/^libicu\d{2}$/'                                                      => 'icu',
        '/^libvpx\d$/'                                                         => 'libvpx',
        '/^libraw\d{2}(?:t64)?$/'                                              => 'libraw',
        '/^libnode\d{2,3}$/'                                                   => 'nodejs',
        '/^libsnmp\d{2}(?:t64)?$/'                                             => 'net-snmp',
        '/^libexiv2-\d{2}(?:t64)?$/'                                           => 'exiv2',
        '/^libheif-plugin-[a-z0-9]+$/'                                         => 'libheif',
        '/^libwireshark\d{2}$/'                                                => 'wireshark',
        '/^lib(?:webkit2gtk-4\.[01]-\d{1,2}|javascriptcoregtk-4\.[01]-\d{1,2}|webkitgtk-6\.0-\d|javascriptcoregtk-6\.0-\d)$/' => 'webkit2gtk',
        '/^vlc-plugin-[a-z0-9-]+$/'                                            => 'vlc',
        '/^perl-modules-5\.\d{2}$/'                                            => 'perl',
        '/^libperl5\.\d{2}(?:t64)?$/'                                          => 'perl',
    ];

    /** Source packages with a version in the name that are asked for (all releases). */
    private const VERSIONED_SOURCES = [
        'php8.1', 'php8.2', 'php8.3', 'php8.4', 'php8.5',
        'openjdk-8', 'openjdk-11', 'openjdk-17', 'openjdk-21', 'openjdk-25',
        'python3.10', 'python3.11', 'python3.12', 'python3.13', 'python3.14',
        'postgresql-14', 'postgresql-15', 'postgresql-16', 'postgresql-17', 'postgresql-18',
        'ruby3.0', 'ruby3.1', 'ruby3.2', 'ruby3.3', 'ruby3.4',
    ];

    /** Further source names that only exist in some releases. */
    private const EXTRA_SOURCES = ['polkit-1', 'icu', 'libvpx', 'libraw', 'webkit2gtk', 'containerd-app', 'runc-app', 'docker.io-app'];

    /** Package names in GLPI that are a binary package name (Debian rules, lower case). */
    private const NAME = '/^[a-z0-9][a-z0-9.+\-]{0,99}$/';

    /**
     * Every source package that is asked for, most important first.
     *
     * @return list<string>
     */
    public static function sources(): array
    {
        static $list = null;
        return $list ??= array_values(array_unique([...array_keys(self::BINARIES), ...self::VERSIONED_SOURCES, ...self::EXTRA_SOURCES]));
    }

    /**
     * Every pair "ecosystem|source" that is downloaded.
     *
     * @return list<string>
     */
    public static function pairs(): array
    {
        $out = [];
        foreach (self::sources() as $src) {
            foreach (self::ECOSYSTEMS as $eco) {
                $out[] = $eco . '|' . $src;
            }
        }
        return $out;
    }

    public static function isCoveredEcosystem(?string $eco): bool
    {
        return $eco !== null && in_array($eco, self::ECOSYSTEMS, true);
    }

    public static function isUpstreamTracking(string $binary): bool
    {
        return preg_match(self::UPSTREAM_TRACKING, $binary) === 1;
    }

    /**
     * Source package of a binary package of the fixed lists (without learned data).
     */
    public static function staticSourceOf(string $binary): ?string
    {
        static $index = null;
        if ($index === null) {
            $index = [];
            foreach (self::BINARIES as $src => $bins) {
                foreach ($bins as $b) {
                    $index[$b] ??= $src;
                }
            }
        }
        if (preg_match(self::NAME, $binary) !== 1 || self::isUpstreamTracking($binary)) {
            return null;
        }
        if (isset($index[$binary])) {
            return $index[$binary];
        }
        static $known = null;
        $known ??= array_fill_keys(self::sources(), true);
        foreach (self::PATTERNS as $re => $target) {
            if (preg_match($re, $binary, $m) === 1) {
                $src = str_replace('$1', $m[1] ?? '', $target);
                return isset($known[$src]) ? $src : null;
            }
        }
        return null;
    }

    /**
     * Version text that only a Debian / Ubuntu archive build has:
     * "3ubuntu0.18", "1build2", "+deb12u3", "~deb12u1", "~bpo12+1", "+dfsg".
     * Third-party repositories ("1~ubuntu.22.04~jammy" Docker, "1+ubuntu22.04"
     * Zabbix, "+deb.sury.org") do NOT match: they ship the upstream version.
     */
    public static function isArchiveVersion(string $version): bool
    {
        if (self::isThirdParty($version)) {
            return false;
        }
        // "~ubuntu0.22.04.1" is an official back-port of a newer Debian version (libdrm, mesa)
        return preg_match('/(\d(?:ubuntu|build)\d|~ubuntu\d+\.\d{2}\.\d{2}|[+~]deb\d{1,2}u\d|~bpo\d{1,2}|\+dfsg)/', $version) === 1;
    }

    /**
     * Release that an archive version names itself, like debsecan
     * reads the "official version numbers":
     *   Debian "+deb11u5", "~deb12u1", "~bpo12+1"            => Debian 11 / 12
     *   Ubuntu "1.1.1-1ubuntu2.1~18.04.23", "0ubuntu0.22.04.1" => Ubuntu 18.04 / 22.04
     * null = the version does not name a release (most do not).
     *
     * @return array{family:string, num:string, label:string}|null
     */
    public static function releaseMarker(string $version): ?array
    {
        $dash = strrpos($version, '-');
        $rev  = $dash !== false ? substr($version, $dash + 1) : $version; // native packages have no revision
        // Ubuntu first: an Ubuntu version may carry a Debian mark it was merged from ("+deb12u1ubuntu0.24.04.1")
        if (preg_match('/ubuntu|build/', $rev) === 1 && preg_match('/[~.](1[4-9]|2\d|30)\.(04|10)(?:\.\d+)*(?:$|[~+])/', $rev, $m) === 1) {
            return ['family' => 'ubuntu', 'num' => $m[1] . '.' . $m[2], 'label' => 'Ubuntu ' . $m[1] . '.' . $m[2]];
        }
        if (preg_match('/(?:[+~]deb(\d{1,2})u\d|~bpo(\d{1,2})\+)/', $version, $m) === 1) {
            $num = $m[1] !== '' ? $m[1] : $m[2];
            return ['family' => 'debian', 'num' => (string) (int) $num, 'label' => 'Debian ' . (int) $num];
        }
        return null;
    }

    /**
     * Name of the third-party repository a version comes from, for the
     * display and the check above. Ondřej Surý (packages.sury.org,
     * PHP for Debian / Ubuntu) changed his version format in 2026:
     *   old "5.1.28-1+0~20260118.53+debian12~1.gbp5969fc"
     *   new "5.1.28-3+debsuryorg12.1+1"  (and "+deb.sury.org+1" before)
     * null = no known third-party repository.
     */
    public static function thirdPartyName(string $version): ?string
    {
        $names = [
            'Sury'       => '/deb\.?sury\.?org|\+0~\d{8}\.\d+\+debian\d{1,2}~\d+\.gbp[0-9a-f]+/i',
            'NodeSource' => '/nodesource/i',
            'PGDG'       => '/\.pgdg\d/i',
            'MariaDB'    => '/\+maria~/i',
            'Docker'     => '/~(?:debian|ubuntu)\.\d{1,2}(?:\.\d{2})?~[a-z]+$/i',
        ];
        foreach ($names as $name => $re) {
            if (preg_match($re, $version) === 1) {
                return $name;
            }
        }
        return null;
    }

    /**
     * safety net: a source package with a version in its name only
     * builds that version line. "php8.2" builds 8.2.x, "python3.11" 3.11.x,
     * "openjdk-17" 17.x, "postgresql-15" 15.x. A package of version 5.1.28
     * cannot come from php8.2, whatever its name says - so the security data
     * of that source must not be applied (no verdict instead of a wrong one).
     * Sources without a version in the name: always true.
     */
    public static function fitsSource(string $source, string $version): bool
    {
        if (preg_match('/^(?:php|python|ruby)(\d+\.\d+)$/', $source, $m) === 1
            || preg_match('/^(?:openjdk|postgresql)-(\d+)$/', $source, $m) === 1) {
            $parsed = DpkgVersion::parse($version);
            if ($parsed === null) {
                return false;
            }
            $line = preg_quote($m[1], '/');
            // "8.2.36", "17.0.13+11", "8u432-ga", "15.10", "15"
            return preg_match('/^' . $line . '(?:$|[.~+u])/', $parsed[1]) === 1;
        }
        return true;
    }

    /**
     * Version texts of well-known third-party repositories: they ship the
     * upstream version for Debian/Ubuntu, so the distribution data does not
     * apply (Docker "5:27.3.1-1~ubuntu.24.04~noble", NodeSource "nodesource1",
     * PHP "+deb.sury.org", PostgreSQL ".pgdg24.04", MariaDB "+maria~ubu2204",
     * nginx.org "1~noble", Zabbix "+ubuntu24.04", MySQL "1ubuntu22.04").
     */
    public static function isThirdParty(string $version): bool
    {
        return self::thirdPartyName($version) !== null
            || preg_match('/nodesource|deb\.sury\.org|\.?pgdg|\+maria~|~ubuntu\.\d|\+ubuntu\d|\+debian\d|\dubuntu(?:16|18|20|22|24|26)\.04$|[~+.](?:xenial|bionic|focal|jammy|noble|resolute|buster|bullseye|bookworm|trixie)\b/i', $version) === 1;
    }

    /**
     * Release of a computer from GLPI's operating system name and version.
     *
     *  - null: no operating system known
     *  - family "ubuntu"/"debian": key = OSV ecosystem (e.g. "Ubuntu:22.04:LTS"),
     *    label for the display, eol = end of free security support (or null)
     *  - family "deblike": Debian based, but not Debian/Ubuntu/Mint (Pop!_OS,
     *    Raspbian, ...): packages come from elsewhere, no data
     *  - family "other": no Debian based system
     *
     * @return array{family:string, key:?string, label:string, eol:?string, based_on:?string}|null
     */
    public static function release(string $osName, string $osVersion = ''): ?array
    {
        $name = trim(preg_replace('/\s+/', ' ', $osName . ' ' . $osVersion) ?? '');
        if ($name === '') {
            return null;
        }
        $text  = strtolower($name);
        $label = mb_substr($name, 0, 80);

        if (preg_match('/\blmde\b|linux mint debian/', $text) === 1) {
            $major = preg_match('/\b(\d{1,2})(?:\.\d+)?\b/', $text, $m) === 1 ? $m[1] : null;
            return self::known(self::LMDE[$major] ?? null, 'debian', 'LMDE ' . ($major ?? '?'));
        }
        if (preg_match('/\blinux\s?mint\b/', $text) === 1) {
            $major = preg_match('/\b(\d{2})(?:\.\d+)?\b/', $text, $m) === 1 ? $m[1] : null;
            return self::known(self::MINT[$major] ?? null, 'ubuntu', 'Linux Mint ' . ($major ?? '?'));
        }
        if (preg_match('/raspbian|pop!?_?os|elementary|zorin|kali|deepin|devuan|mx linux|pureos|parrot|tails|proxmox/', $text) === 1) {
            return ['family' => 'deblike', 'key' => null, 'label' => $label, 'eol' => null, 'based_on' => null];
        }
        if (str_contains($text, 'ubuntu')) {
            if (preg_match('/\b(\d{2})\.(\d{2})\b/', $text, $m) !== 1) {
                return ['family' => 'ubuntu', 'key' => null, 'label' => $label, 'eol' => null, 'based_on' => null];
            }
            $lts = $m[2] === '04' && ((int) $m[1]) % 2 === 0;
            return self::known('Ubuntu:' . $m[1] . '.' . $m[2] . ($lts ? ':LTS' : ''), 'ubuntu', null);
        }
        if (str_contains($text, 'debian')) {
            if (preg_match('/\b(?:sid|unstable|testing)\b|\/sid/', $text) === 1) {
                return ['family' => 'debian', 'key' => null, 'label' => $label, 'eol' => null, 'based_on' => null];
            }
            $major = null;
            foreach (self::DEBIAN_CODENAMES as $code => $num) {
                if (str_contains($text, $code)) {
                    $major = $num;
                    break;
                }
            }
            if ($major === null && preg_match('/\b(\d{1,2})(?:\.\d+)*\b/', $text, $m) === 1) {
                $major = $m[1];
            }
            return $major === null
                ? ['family' => 'debian', 'key' => null, 'label' => $label, 'eol' => null, 'based_on' => null]
                : self::known('Debian:' . $major, 'debian', null);
        }
        return ['family' => 'other', 'key' => null, 'label' => $label, 'eol' => null, 'based_on' => null];
    }

    /**
     * @return array{family:string, key:?string, label:string, eol:?string, based_on:?string}
     */
    private static function known(?string $key, string $family, ?string $derivative): array
    {
        if ($key === null) {
            return ['family' => $family, 'key' => null, 'label' => $derivative ?? $family, 'eol' => null, 'based_on' => null];
        }
        $rel   = self::RELEASES[$key] ?? null;
        $label = $rel[0] ?? str_replace(':', ' ', str_replace(':LTS', ' LTS', $key));
        return [
            'family'   => $family,
            'key'      => $key,
            'label'    => $derivative !== null ? $derivative . ' (' . $label . ')' : $label,
            'eol'      => $rel[1] ?? null,
            'based_on' => $derivative !== null ? $label : null,
        ];
    }
}
