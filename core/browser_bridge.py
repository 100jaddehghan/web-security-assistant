"""Opt-in loopback receiver for the browser DevTools extension."""

from http.server import BaseHTTPRequestHandler, HTTPServer
from queue import Full, Queue
import re
import secrets
import threading

from core.request_review import MAX_REQUEST, parse_http_request
from core.utils import in_http_scope


class _ImportHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(2)
        super().setup()

    def log_message(self, *_):
        pass

    def _reply(self, code):
        self.send_response(code)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        expected_host = f"127.0.0.1:{self.server.server_port}"
        origin = self.headers.get("Origin", "")
        token = self.headers.get("X-Pairing-Token", "")
        authorized = (self.path == "/import" and self.headers.get("Host") == expected_host
                      and (not origin or re.fullmatch(r"chrome-extension://[a-p]{32}", origin))
                      and token.isascii() and secrets.compare_digest(token, self.server.token))
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if not 0 < length <= MAX_REQUEST:
            self._reply(413)
            return
        if self.headers.get("Transfer-Encoding"):
            self._reply(415)
            return
        try:
            # Drain bounded requests before replying so Windows does not reset
            # the connection while an error response is still in flight.
            data = self.rfile.read(length)
            if not authorized:
                self._reply(403)
                return
            if self.headers.get_content_type() != "text/plain":
                self._reply(415)
                return
            if len(data) != length:
                self._reply(400)
                return
            raw = data.decode("utf-8")
            parsed = parse_http_request(raw)
        except (ValueError, OSError, RecursionError):
            self._reply(400)
            return
        if not in_http_scope(self.server.target, parsed.url):
            self._reply(422)
            return
        # Rebuild the request so only its validated content type survives transfer.
        body = raw.replace("\r\n", "\n").partition("\n\n")[2]
        if parsed.location == "query":
            clean = f"{parsed.method} {parsed.url} HTTP/1.1\n\n"
        else:
            content_type = parsed.headers["content-type"].split(";", 1)[0].strip().lower()
            if not re.fullmatch(r"application/[a-z0-9.+_-]+", content_type):
                self._reply(415)
                return
            clean = f"{parsed.method} {parsed.url} HTTP/1.1\nContent-Type: {content_type}\n\n{body}"
        try:
            self.server.inbox.put_nowait(clean)
        except Full:
            self._reply(409)
            return
        self._reply(202)


class BrowserBridge:
    def __init__(self, target):
        self.inbox = Queue(maxsize=1)
        self.server = HTTPServer(("127.0.0.1", 0), _ImportHandler)
        self.server.token = secrets.token_urlsafe(24)
        self.server.target = target
        self.server.inbox = self.inbox
        self._thread = threading.Thread(target=self.server.serve_forever, args=(0.1,), daemon=True)
        self._thread.start()

    @property
    def pairing_code(self):
        return f"{self.server.server_port}:{self.server.token}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self._thread.join()
