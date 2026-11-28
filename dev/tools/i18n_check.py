#!/usr/bin/env python3
"""Checks that every __('...', 'softwaredeck') text of the plugin exists in de_DE.po
(and is translated), and lists texts in the .po that are no longer used.
Usage: i18n_check.py <plugin-dir>"""
import re, sys, pathlib

root = pathlib.Path(sys.argv[1])
pat = re.compile(r"""__\(\s*(?P<q>['"])(?P<msg>(?:\\.|(?!(?P=q)).)*)(?P=q)\s*,\s*['"]softwaredeck['"]\s*\)""", re.S)

def unescape(s):
    return s.replace("\\'", "'").replace('\\"', '"').replace('\\\\', '\\')

used = {}
for f in list(root.rglob('*.php')) + list(root.rglob('*.twig')):
    if '/tests/' in str(f) or '/tools/' in str(f):
        continue
    text = f.read_text(encoding='utf-8')
    for m in pat.finditer(text):
        used.setdefault(unescape(m.group('msg')), set()).add(str(f.relative_to(root)))

def parse_po(path):
    entries = {}
    msgid = msgstr = None
    cur = None
    for line in path.read_text(encoding='utf-8').splitlines():
        if line.startswith('msgid '):
            if msgid is not None:
                entries[msgid] = msgstr
            msgid = po_unq(line[6:]); msgstr = ''; cur = 'id'
        elif line.startswith('msgstr '):
            msgstr = po_unq(line[7:]); cur = 'str'
        elif line.startswith('"'):
            if cur == 'id': msgid += po_unq(line)
            elif cur == 'str': msgstr += po_unq(line)
    if msgid is not None:
        entries[msgid] = msgstr
    entries.pop('', None)
    return entries

def po_unq(s):
    s = s.strip()
    assert s.startswith('"') and s.endswith('"'), s
    return bytes(s[1:-1], 'utf-8').decode('unicode_escape').encode('latin-1').decode('utf-8') if False else (
        s[1:-1].replace('\\n', '\n').replace('\\"', '"').replace('\\\\', '\\'))

po = parse_po(root / 'locales' / 'de_DE.po')
missing = sorted(m for m in used if m not in po)
untranslated = sorted(m for m in used if m in po and po[m] == '')
unused = sorted(m for m in po if m not in used)
print(f"texts used: {len(used)}, in .po: {len(po)}")
for title, lst in (('MISSING in de_DE.po', missing), ('NOT TRANSLATED', untranslated), ('unused in .po (harmless)', unused)):
    print(f"\n== {title}: {len(lst)}")
    for m in lst:
        print('  -', m[:150].replace('\n', '\\n'))
sys.exit(1 if missing or untranslated else 0)
