#!/usr/bin/env python3
"""Tiny local HTTPS server for tests/local_tls_probe.php (real cURL, no internet).
Usage: local_tls_server.py <cert.pem> <key.pem> <port-file>
Routes: POST /echo (echoes method, headers, body), POST /postredir (307),
        /redir (302 -> /final.gz), /abs (301 -> absolute URL), /final.gz (200),
        /big (200, 300 KB), /slow (waits 6 s), /hits (JSON with request counters)."""
import http.server, ssl, sys, json, time, threading

cert, key, portfile = sys.argv[1:4]
hits = {}
lock = threading.Lock()

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a): pass
    def _send(self, code, body=b'', headers=()):
        self.send_response(code)
        for k, v in headers: self.send_header(k, v)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        path = self.path
        with lock: hits[path] = hits.get(path, 0) + 1
        port = self.server.server_address[1]
        if path == '/redir':   self._send(302, b'', [('Location', '/final.gz')])
        elif path == '/abs':   self._send(301, b'moved', [('Location', f'https://127.0.0.1:{port}/final.gz')])
        elif path == '/evil':  self._send(302, b'', [('LOCATION', 'https://evil.example/x')])
        elif path == '/final.gz': self._send(200, b'hello')
        elif path == '/big':   self._send(200, b'x' * 300000)
        elif path == '/slow':
            time.sleep(6); self._send(200, b'late')
        elif path == '/hits':  self._send(200, json.dumps(hits).encode())
        else: self._send(404, b'no')

    def do_POST(self):
        path = self.path
        with lock: hits['POST ' + path] = hits.get('POST ' + path, 0) + 1
        n = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(n) if 0 < n < 100000 else b''
        if path == '/echo':
            self._send(200, json.dumps({'method': 'POST', 'ctype': self.headers.get('Content-Type'), 'accept': self.headers.get('Accept'),
                                        'body': body.decode('utf-8', 'replace')}).encode(), [('Content-Type', 'application/json')])
        elif path == '/postredir':
            self._send(307, b'', [('Location', '/echo')])
        else:
            self._send(404, b'no')

srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
open(portfile, 'w').write(str(srv.server_address[1]))
srv.serve_forever()
