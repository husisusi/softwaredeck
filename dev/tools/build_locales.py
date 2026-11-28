#!/usr/bin/env python3
"""Regenerates locales/softwaredeck.pot, de_DE.po and de_DE.mo of the plugin.
 - texts = all __('...', 'softwaredeck') found in PHP/Twig files
 - German = old de_DE.po + de_new.py (new texts)
 - .mo is compiled here (GNU gettext format), no msgfmt needed
Usage: build_locales.py <plugin-dir>"""
import re, sys, struct, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from de_new import NEW_DE

root = pathlib.Path(sys.argv[1])
pat = re.compile(r"""__\(\s*(?P<q>['"])(?P<msg>(?:\\.|(?!(?P=q)).)*)(?P=q)\s*,\s*['"]softwaredeck['"]\s*\)""", re.S)
unesc = lambda s: s.replace("\\'", "'").replace('\\"', '"').replace('\\\\', '\\')

used = set()
for f in list(root.rglob('*.php')) + list(root.rglob('*.twig')):
    for m in pat.finditer(f.read_text(encoding='utf-8')):
        used.add(unesc(m.group('msg')))

def po_unq(s):
    s = s.strip()
    return s[1:-1].replace('\\n', '\n').replace('\\"', '"').replace('\\\\', '\\')

def parse_po(path):
    entries, msgid, msgstr, cur = {}, None, None, None
    for line in path.read_text(encoding='utf-8').splitlines():
        if line.startswith('msgid '):
            if msgid is not None: entries[msgid] = msgstr
            msgid, msgstr, cur = po_unq(line[6:]), '', 'id'
        elif line.startswith('msgstr '):
            msgstr, cur = po_unq(line[7:]), 'str'
        elif line.startswith('"'):
            if cur == 'id': msgid += po_unq(line)
            else: msgstr += po_unq(line)
    if msgid is not None: entries[msgid] = msgstr
    entries.pop('', None)
    return entries

old = parse_po(root / 'locales' / 'de_DE.po')
de = {m: old[m] for m in used if m in old and old[m]}
problems = []
for key, text in NEW_DE:
    hits = [m for m in used if m == key or (len(key) >= 25 and m.startswith(key))]
    exact = [m for m in hits if m == key]
    hits = exact or hits
    if len(hits) != 1:
        problems.append((key, hits)); continue
    de[hits[0]] = text
missing = sorted(m for m in used if m not in de)
if problems or missing:
    for k, h in problems: print('KEY PROBLEM:', k[:80], '->', len(h), 'hits')
    for m in missing: print('NO GERMAN:', m[:100])
    sys.exit(1)

def q(s):
    return '"' + s.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n') + '"'

header = ('msgid ""\nmsgstr ""\n"Content-Type: text/plain; charset=UTF-8\\n"\n"Language: de_DE\\n"\n'
          '"Plural-Forms: nplurals=2; plural=(n != 1);\\n"\n\n')
order = sorted(used, key=lambda s: s.lower())
(root / 'locales' / 'softwaredeck.pot').write_text(header + ''.join(f'msgid {q(m)}\nmsgstr ""\n\n' for m in order), encoding='utf-8')
(root / 'locales' / 'de_DE.po').write_text(header + ''.join(f'msgid {q(m)}\nmsgstr {q(de[m])}\n\n' for m in order), encoding='utf-8')

# --- .mo (GNU gettext, little endian, no hash table) ---
items = [('', 'Content-Type: text/plain; charset=UTF-8\nLanguage: de_DE\nPlural-Forms: nplurals=2; plural=(n != 1);\n')]
items += sorted(((m, de[m]) for m in used), key=lambda t: t[0].encode('utf-8'))
ids = [i.encode('utf-8') for i, _ in items]; strs = [s.encode('utf-8') for _, s in items]
n = len(items); keystart = 28 + n * 16
offs_o, offs_t, data = [], [], b''
pos = keystart
for b in ids: offs_o.append((len(b), pos)); pos += len(b) + 1; data += b + b'\0'
for b in strs: offs_t.append((len(b), pos)); pos += len(b) + 1; data += b + b'\0'
out = struct.pack('<IIIIIII', 0x950412de, 0, n, 28, 28 + n * 8, 0, 0)
out += b''.join(struct.pack('<II', *o) for o in offs_o) + b''.join(struct.pack('<II', *o) for o in offs_t) + data
(root / 'locales' / 'de_DE.mo').write_bytes(out)
print(f'{len(used)} texts, .mo with {n} entries ({len(out)} bytes)')
