"""MID-WIKI01 — internal Confluence wiki (tcp/80)."""
from http.server import BaseHTTPRequestHandler, HTTPServer

PAGE = b"""<html><head><title>Midfields Internal Wiki</title></head><body>
<h1>Midfields Internal Wiki (Confluence)</h1>
<ul><li>Payments runbooks</li><li>Engineering onboarding</li>
<li>Incident response procedures</li></ul>
<hr><p>Internal documentation service - engineering estate.</p></body></html>"""

class Handler(BaseHTTPRequestHandler):
    server_version = "Confluence"
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)
    def log_message(self, *a): pass

HTTPServer(("0.0.0.0", 80), Handler).serve_forever()
