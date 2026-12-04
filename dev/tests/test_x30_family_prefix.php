<?php
// The report finds the members of a family with LIKE '<prefix>%'. Real-world case: "Wireshark 64-bit"
// (names "Wireshark 3.4.9 64-bit", "Wireshark 4.6.16 64-bit") had the prefix "Wireshark 64-bit",
// which no name starts with -> overview 14 installations, report 0. Same for "OpenVPN amd64".
use GlpiPlugin\Softwaredeck\{ReportFilters, SoftwareFamily, SoftwareRepository};

T::test('every name starts with the search prefix of its family', function () {
    foreach ([
        'Wireshark 3.4.9 64-bit', 'Wireshark 4.6.16 64-bit', 'OpenVPN 2.6.7-I001 amd64', '7-Zip 19.00 (x64)',
        '7-Zip 26.06 (x64 edition)', 'Java 8 Update 201', 'Java 8 Update 201 (64-bit)', 'Notepad++ 8.6.2 (64-bit x64)',
        'Mozilla Firefox 160.0 (x64 de)', 'Python 3.12.1 (64-bit)', 'Git version 2.22.0.windows.1', 'R 4.3.1 for Windows',
        'Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.40.33810', 'VLC media player', 'PHP 8.2.7 (x64)',
        'Adobe Acrobat Reader DC 2024.002.20991 MUI', 'FileZilla 3.67.1', 'KeePass Password Safe 2.57.1', 'git',
    ] as $raw) {
        $p = SoftwareFamily::searchPrefix(SoftwareFamily::of($raw));
        T::ok($p !== '' && str_starts_with(mb_strtolower($raw), mb_strtolower($p)), "$raw -> prefix '$p'");
    }
    T::eq(SoftwareFamily::searchPrefix('Wireshark 64-bit'), 'Wireshark');
    T::eq(SoftwareFamily::searchPrefix('7-Zip (x64)'), '7-Zip');
    T::eq(SoftwareFamily::searchPrefix('(x64)'), '(x64)', 'never empty');
});

T::test('report names of "Wireshark 64-bit": LIKE on the first word, exact family check after', function () {
    $db = new DBmysql();
    $db->answer = [[['id' => 1, 'name' => 'Wireshark 3.4.9 64-bit'], ['id' => 2, 'name' => 'Wireshark 4.6.16 64-bit'],
                    ['id' => 3, 'name' => 'Wireshark 4.6.16 32-bit'], ['id' => 4, 'name' => 'Wireshark Helper']]];
    $names = (new SoftwareRepository($db))->getFamilyNames(new ReportFilters(software: 'Wireshark 64-bit'));
    T::eq($names, ['Wireshark 3.4.9 64-bit', 'Wireshark 4.6.16 64-bit']);
    $where = json_encode($db->seen[0]['WHERE']);
    T::ok(str_contains($where, '"Wireshark%"'), 'LIKE Wireshark%: ' . $where);
});
