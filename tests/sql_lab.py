"""Local SQLite fixture for exercising real vulnerable and parameterized queries.

Only listens on loopback. Data is generated in memory for every request.
The test runner owns its lifetime.
"""

from contextlib import closing
from http.server import BaseHTTPRequestHandler
import json
import sqlite3
from urllib.parse import parse_qs, urlsplit


class SqlLabHandler(BaseHTTPRequestHandler):
    calls = []

    def log_message(self, *_):
        pass

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def _handle(self):
        parsed = urlsplit(self.path)
        values = parse_qs(parsed.query, keep_blank_values=True)
        if self.command == "POST":
            text = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
            if "application/json" in self.headers.get("Content-Type", ""):
                body = json.loads(text)
                value = body["filters"]["id"]
            else:
                values = parse_qs(text, keep_blank_values=True)
                value = values.get("id", [""])[0]
        else:
            value = values.get("id", [""])[0]
        self.calls.append((self.command, parsed.path, value))
        if parsed.path == "/blocked":
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b"Access denied")
            return
        if parsed.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/safe?id=1")
            self.end_headers()
            return
        with closing(sqlite3.connect(":memory:")) as connection:
            connection.execute("CREATE TABLE records(id INTEGER, name TEXT)")
            connection.execute("INSERT INTO records VALUES(1, 'generated laboratory record')")
            try:
                if parsed.path == "/safe":
                    rows = connection.execute("SELECT name FROM records WHERE id = ?", (value,)).fetchall()
                else:
                    rows = connection.execute(f"SELECT name FROM records WHERE id = {value}").fetchall()
                body = json.dumps(rows).encode()
                status = 200
            except sqlite3.Error as exc:
                body = f"sqlite3.operationalerror: {exc}".encode()
                status = 500
        if parsed.path == "/echo":
            status, body = 200, str(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    from http.server import ThreadingHTTPServer

    with ThreadingHTTPServer(("127.0.0.1", 8765), SqlLabHandler) as server:
        print("SQLite lab listening on http://127.0.0.1:8765")
        print("Compare /vulnerable?id=1 with /safe?id=1. Ctrl+C to stop.")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
