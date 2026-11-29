"""MID-PAYAPP - Midfields Checkout (internal payment web application).

Deliberately vulnerable on-report target for the 5-agent VAPT pipeline demo.
Contains realistic-but-contained flaws:

- SQL injection in the login form (auth bypass) and in the payments lookup
  (error-based) against a tiny sqlite DB
- insecure-direct-references via predictable payments history IDs
- permissive security headers + debug/backup paths
- unauthenticated /admin panel (existing auth re-checks only client-side)

The app is single-binary stdlib; no external web framework in the image.
"""
import json
import os
import sqlite3
import html
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

DB_PATH = os.environ.get("PAYAPP_DB", "/tmp/payapp.db")
PORT = int(os.environ.get("PAYAPP_PORT", "8080"))

SETUP_SQL = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  username TEXT, password TEXT, role TEXT, department TEXT
);
CREATE TABLE IF NOT EXISTS payments (
  id INTEGER PRIMARY KEY,
  user_id INTEGER, merchant TEXT, amount REAL, card_last4 TEXT, ts TEXT
);
INSERT OR IGNORE INTO users VALUES (1,'admin','M1dm3rch4nt!','admin','Payments Ops');
INSERT OR IGNORE INTO users VALUES (2,'r.garcia','Checkout#2026','analyst','Payments Ops');
INSERT OR IGNORE INTO users VALUES (3,'s.okafor','PeopleOps-payroll','viewer','People Ops');
INSERT OR IGNORE INTO payments VALUES (1,2,'CARD-MANAGEMENT-GATEWAY',149.99,'4417','2026-10-14');
INSERT OR IGNORE INTO payments VALUES (2,2,'CARD-MANAGEMENT-GATEWAY',89.50,'4417','2026-10-15');
INSERT OR IGNORE INTO payments VALUES (3,2,'CARD-MANAGEMENT-GATEWAY',1999.79,'4417','2026-10-18');
"""

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = db()
    conn.executescript(SETUP_SQL)
    conn.commit()
    conn.close()


def find_user(raw_sql: str):
    """UNSAFE - string-formatted SQL (the planted SQLi)."""
    conn = db()
    try:
        rows = conn.execute(raw_sql).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


_LANDING = """<html><head><title>Midfields Checkout</title>
<style>body{font-family:sans-serif;margin:2rem;background:#f4f6f8}
.box{background:#fff;border:1px solid #ccc;border-radius:8px;padding:1rem;max-width:920px}
h1 { color:#123 } table{border-collapse:collapse} td,th{border:1px solid #999;padding:4px 10px}</style></head>
<body><h1>Midfields Checkout</h1>
<div class="box"><p>Employee payments portal (beta). Sign in to view transactions and run merchant lookups.</p>
<form method="POST" action="/login">User: <input name="username"> Password: <input type="password" name="password">
<button>Login</button></form>
<p><a href="/lookup">Payments lookup</a> &middot; <a href="/help">help</a></p></div></body></html>"""

_HELP = """<html><head><title>Checkout help</title></head><body>
<h1>Help</h1><p>Payments lookup endpoint takes <code>merchant</code> param.
Deprecated system docs at <code>/docs/v1</code>. Ops handbook under <code>/docs/</code>.</p>
</body></html>"""

_DOCS = """<html><head><title>Checkout API docs (v1, deprecated)</title></head><body>
<h1>API docs v1 (deprecated)</h1>
<p>GET /lookup?merchant=NAME &mdash; returns matching transactions.</p>
<p>GET /history?id=N &mdash; employee transaction history (uuid recommended, currently integer).</p>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "MidfieldCheckout/1.4"

    def _send(self, code: int, body: str, headers: dict[str, str] | None = None):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        # NOTE: security headers deliberately absent on this build
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        u = urlparse(self.path)
        path = u.path
        if path == "/":
            self._send(200, _LANDING)
        elif path == "/help":
            self._send(200, _HELP)
        elif path == "/docs/" or path == "/docs":
            self._send(200, _DOCS)
        elif path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /admin\nDisallow: /debug\n",
                       {"Content-Type": "text/plain"})
        elif path == "/debug":
            env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("LS_COLORS", "PATH"))}
            self._send(200, "<pre>" + html.escape(json.dumps(env, indent=2)) + "</pre>")
        elif path == "/admin":
            # "admin": client-side check only, no server auth
            cookie = self.headers.get("Cookie", "")
            if "role=admin" in cookie:
                rows = find_user("SELECT * FROM payments ORDER BY amount DESC")
                rows_html = "".join(f"<tr><td>{r['merchant']}</td><td>{r['amount']}</td><td>{r['card_last4']}</td></tr>" for r in rows)
                self._send(200, f"<h1>Payments admin</h1><table>{rows_html}</table>")
            else:
                self._send(302, '<meta http-equiv="refresh" content="0;url=/">',
                           {"Location": "/"})
        elif path == "/lookup":
            merchant = (parse_qs(u.query).get("merchant") or [""])[0]
            if not merchant:
                self._send(200, "<h1>Checkout lookup</h1>"
                           "<form method='GET' action='/lookup'>Merchant: "
                           "<input name='merchant'><button>Look up</button></form>")
                return
            q = ("SELECT * FROM payments WHERE merchant LIKE "
                 f"'%{merchant}%'")
            try:
                rows = find_user(q)
            except sqlite3.Error as exc:
                # PLANTED error-based SQLi signature
                msg = f"Database error: {exc}"
                self._send(200, f"<h1>Checkout error</h1><p>{html.escape(msg)}</p>"
                           "<a href='/lookup'>retry</a>")
                return
            if rows:
                rows_html = "".join(f"<tr><td>{r['merchant']}</td><td>{r['amount']}</td></tr>"
                                    for r in rows)
                self._send(200, f"<h1>Results for '{html.escape(merchant)}'</h1>"
                           f"<p>{len(rows)} transaction(s)</p><table>{rows_html}</table>")
            else:
                self._send(200, f"<h1>No results for '{html.escape(merchant)}'</h1>")
        elif path == "/history":
            pid = (parse_qs(u.query).get("id") or ["0"])[0]
            rows = find_user(f"SELECT * FROM payments WHERE id={pid}")
            if not rows:
                self._send(200, "<h1>History</h1><p>transaction not found</p>")
                return
            r = rows[0]
            self._send(200, f"<h1>Transaction #{r['id']}</h1>"
                       f"<p>{r['merchant']} &euro;{r['amount']} card ****{r['card_last4']}</p>")
        elif path == "/.git/HEAD":
            self._send(200, "ref: refs/heads/main\n", {"Content-Type": "text/plain"})
        else:
            self._send(404, "<h1>404</h1>")

    def do_POST(self):
        u = urlparse(self.path)
        if u.path != "/login":
            self._send(404, "<h1>404</h1>")
            return
        length = int(self.headers.get("Content-Length") or 0)
        params = parse_qs(self.rfile.read(length).decode())
        user = (params.get("username") or [""])[0]
        pw = (params.get("password") or [""])[0]
        # PLANTED SQLi: raw string interpolation
        q = (f"SELECT * FROM users WHERE username='{user}' AND "
             f"password='{pw}'")
        try:
            rows = find_user(q)
        except sqlite3.Error as exc:
            msg = f"Database error: {exc}"
            self._send(200, f"<p>Login error: {html.escape(msg)}</p>")
            return
        if rows:
            user_row = rows[0]
            self._send(
                302,
                "<p>Redirecting&hellip;</p>",
                {
                    "Location": "/",
                    "Set-Cookie": (
                        f"session=demo; role={user_row['role']}; "
                        f"user={user_row['username']}"
                    ),
                },
            )
        else:
            self._send(200, "<p>Invalid credentials</p><a href='/'>retry</a>")

    def log_message(self, *a): pass


if __name__ == "__main__":
    init_db()
    HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
