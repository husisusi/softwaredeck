#!/usr/bin/env python3
"""Structural check of the Twig templates (Twig itself cannot be installed here).
 1. Twig -> Jinja2 text conversion (ternary, ?:, ??, is null ...) and a Jinja2 PARSE
    (checks that every {% if/for/macro/... %} is closed and expressions are well formed).
 2. Variables used by a page template (and the partials it includes) must be delivered
    by the controllers (renderPage keys + array keys in the controller code).
It does NOT execute the templates. Usage: twig_check.py <plugin-dir>"""
import re, sys, pathlib
from jinja2 import Environment, meta, TemplateSyntaxError

root = pathlib.Path(sys.argv[1])
tpl = {str(f.relative_to(root / 'templates')): f.read_text(encoding='utf-8') for f in (root / 'templates').rglob('*.twig')}

ARROW = set()

def outside_strings(expr, fn):
    """Applies fn to the parts of an expression that are not inside quotes."""
    out, buf, q, i = [], '', None, 0
    while i < len(expr):
        c = expr[i]
        if q:
            buf += c
            if c == '\\': buf += expr[i + 1:i + 2]; i += 1
            elif c == q: out.append(buf); buf = ''; q = None
        elif c in '"\'':
            out.append(fn(buf)); buf = c; q = c
        else:
            buf += c
        i += 1
    out.append(buf if q else fn(buf))
    return ''.join(out)

def convert_expr(e):
    def f(p):
        p = p.replace(' ?: ', ' or ').replace(' ?? ', ' or ')
        # "x is null ? a : b": Jinja would read "if" as an argument of the test, so use comparisons
        p = re.sub(r'\bis not null\b', '!= none', p); p = re.sub(r'\bis null\b', '== none', p)
        p = re.sub(r'\bis not empty\b', '!= none', p); p = re.sub(r'\bis empty\b', '== none', p)
        for a in re.findall(r'\b(\w+)\s*=>', p):
            ARROW.add(a)
        p = re.sub(r'\b(\w+)\s*=>\s*', '', p)   # Twig arrow function: keep only its body
        p = re.sub(r'\s\?\s', ' if ', p)           # a ? b : c  ->  a if b else c (same grammar shape)
        p = re.sub(r'\s:\s', ' else ', p)
        return p
    return outside_strings(e, f)

def convert(src):
    src = re.sub(r'\{%-?\s*elseif\b', lambda m: m.group(0).replace('elseif', 'elif'), src)
    def tag(m):
        body = m.group(2)
        if m.group(1) == 'include' or body.lstrip().startswith('include'):
            body = re.sub(r'\s+with\s+\{.*\}(\s+only)?', '', body, flags=re.S)
            body = re.sub(r'\s+only\b', '', body)
        return '{%' + convert_expr(body) + '%}'
    src = re.sub(r'\{%(-?)(.*?)-?%\}', lambda m: '{%' + convert_tag(m.group(2)) + '%}', src, flags=re.S)
    src = re.sub(r'\{\{(.*?)\}\}', lambda m: '{{' + convert_expr(m.group(1)) + '}}', src, flags=re.S)
    return src

def convert_tag(body):
    b = body
    if re.match(r'\s*include\b', b):
        b = re.sub(r'\s+with\s+\{.*\}(\s+only)?', '', b, flags=re.S)
        b = re.sub(r'\s+only\b', '', b)
    return convert_expr(b)

env = Environment()
# Twig filters/tests that Jinja2 does not know: register dummies (only the grammar is checked)
for _src in tpl.values():
    for _f in re.findall(r'\|\s*([a-z_]+)', re.sub(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"", "''", _src)):
        env.filters.setdefault(_f, lambda v, *a, **k: v)
    for _t in re.findall(r'\bis\s+(?:not\s+)?([a-z_]+)', _src):
        env.tests.setdefault(_t, lambda v, *a, **k: True)
problems = []
asts = {}
for name, src in sorted(tpl.items()):
    if name.endswith('print.css'): continue
    try:
        asts[name] = env.parse(convert(src))
    except TemplateSyntaxError as e:
        problems.append(f'{name}: line {e.lineno}: {e.message}')
print(f'{len(asts)} templates parsed')

# --- variables delivered by the controllers
ctrl = ''
for f in list((root / 'src/Controller').glob('*.php')) + [root / 'src/ItemTab.php']:
    ctrl += f.read_text(encoding='utf-8')
provided = set(re.findall(r"'([a-z_][a-z0-9_]*)'\s*=>", ctrl))
provided |= {'_self', 'loop', 'true', 'false', 'none', 'null', 'app', 'config', 'glpi_root', 'CFG_GLPI', 'csrf_token', 'root_doc', 'is_debug', 'session', 'print_mode', 'open_filters', 'current_theme', 'user_pref', 'get_current_locale'}
# Twig functions/filters are not variables; jinja2.meta reports names only

def includes(name, seen=None):
    seen = seen or set()
    for m in re.finditer(r"\{%-?\s*include\s+'@softwaredeck/([^']+)'", tpl[name]):
        if m.group(1) not in seen:
            seen.add(m.group(1)); includes(m.group(1), seen)
    return seen

# bare keys of Twig hash literals ({label: 1}) and of "include ... with {...}" are not variables
for _src in tpl.values():
    for _k in re.findall(r'[{,]\s*([a-z_][a-z0-9_]*)\s*:', _src):
        ARROW.add(_k)
# Twig functions/macros that are called like variables
CALLABLES = {'__', 'path', 'source', 'max', 'min', 'range', 'date', 'include', 'dump', 'csrf_token', 'cycle', 'random', 'attribute', 'constant'}
for page in ['config.html.twig', 'overview.html.twig', 'report.html.twig', 'print.html.twig', 'computers.html.twig', 'cves.html.twig',
             'tab_software.html.twig', 'tab_computer.html.twig']:
    if page not in asts:
        continue
    names = set(meta.find_undeclared_variables(asts[page]))
    for inc in includes(page):
        if inc in asts:
            names |= set(meta.find_undeclared_variables(asts[inc]))
    missing = sorted(n for n in names if n not in provided and n not in CALLABLES and n not in ARROW)
    if missing:
        problems.append(f'{page}: variables not delivered by any controller: {", ".join(missing)}')
    print(f'{page}: uses {len(names)} variables')

# partial used without its macros import?
for name, src in tpl.items():
    for m in re.finditer(r'\b(sd)\.(\w+)\(', src):
        if not re.search(r"import\s+'@softwaredeck/partials/macros\.html\.twig'\s+as\s+sd", src) and name != 'partials/macros.html.twig':
            problems.append(f'{name}: sd.{m.group(2)}() used without importing the macros'); break
macros = set(re.findall(r'\{%-?\s*macro\s+(\w+)\(', tpl['partials/macros.html.twig']))
for name, src in tpl.items():
    for m in re.finditer(r'\bsd\.(\w+)\(', src):
        if m.group(1) not in macros:
            problems.append(f'{name}: sd.{m.group(1)}() is not a macro of macros.html.twig')
# every msgid-like call __('..', 'softwaredeck') must use the right domain
for name, src in tpl.items():
    for m in re.finditer(r"__\(\s*(['\"])(?:\\.|(?!\1).)*\1\s*(?:,\s*([^)]*))?\)", src):
        if (m.group(2) or '').strip() != "'softwaredeck'":
            problems.append(f'{name}: __() with wrong text domain: {m.group(0)[:70]}')
# macro call argument counts
sigs = {m.group(1): len([a for a in m.group(2).split(',') if a.strip()]) for m in re.finditer(r'\{%-?\s*macro\s+(\w+)\(([^)]*)\)', tpl['partials/macros.html.twig'])}
for name, src in tpl.items():
    for m in re.finditer(r'\bsd\.(\w+)\(', src):
        # count top-level commas up to the matching parenthesis
        i, depth, commas, q = m.end(), 1, 0, None
        while i < len(src) and depth:
            c = src[i]
            if q:
                if c == '\\': i += 1
                elif c == q: q = None
            elif c in '"\'': q = c
            elif c in '([{': depth += 1
            elif c in ')]}': depth -= 1
            elif c == ',' and depth == 1: commas += 1
            i += 1
        given = commas + 1 if src[m.end():i - 1].strip() else 0
        want = sigs.get(m.group(1))
        if want is not None and given > want:
            problems.append(f'{name}: sd.{m.group(1)}() called with {given} arguments, macro takes {want}')

if problems:
    print('\n'.join('FAIL  ' + p for p in problems)); sys.exit(1)
print('twig check OK')
