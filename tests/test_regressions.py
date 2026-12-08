from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.parse import parse_qs, urlsplit

from requests import RequestException, post

from core.browser_bridge import BrowserBridge
from core.crawler import crawl_site
from core.form_scanner import test_forms as scan_forms
from core.misc_checks import check_cors_misconfig, check_insecure_cookies
from core.nmap_scanner import _extract_host, _ports_to_nmap_spec
from core.sqli_detector import DB_ERROR_SIGNATURES, detect_sqli
from core.request_review import compare_json_request, json_fields, parse_http_request, pointer
from core.recon import discover_paths
from core.report_generator import generate_html_report, generate_pdf_report
from core.utils import build_session, in_http_scope, is_valid_url, reset_session_pool
from scan_cli import main


@contextmanager
def local_site(handler):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


class Fixture(BaseHTTPRequestHandler):
    hits = []
    external = ""
    queries = []

    def do_GET(self):
        path = urlsplit(self.path).path
        self.hits.append(path)
        self.queries.append(self.path)
        if path in ("/outside", "/inside"):
            self.send_response(302)
            self.send_header("Location", self.external + "/receiver" if path == "/outside" else "/sub/")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Set-Cookie", "test_cookie=hidden; hTtPoNlY; sameSite=Lax")
        if path in ("/cors-wildcard", "/cors-reflection"):
            origin = "*" if path == "/cors-wildcard" else self.headers["Origin"]
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        if path == "/entry":
            self.wfile.write(b'<form action="/lookup"><input name="id"></form>'
                             b'<form method="post"><input name="token" value="secret"></form>'
                             b'<form action="https://example.org"><input name="external"></form>')
        if path == "/lookup":
            values = parse_qs(urlsplit(self.path).query)
            if values.get("id") == ["'"]:
                self.wfile.write(DB_ERROR_SIGNATURES[0].encode())
            else:
                self.wfile.write(b"ordinary response")
        if path == "/sql-baseline":
            self.wfile.write(DB_ERROR_SIGNATURES[0].encode("utf-8"))
        if path == "/sub/":
            self.wfile.write(b'<a href="child#one">1</a><a href="child#two">2</a><a href="last">3</a>')

    def handle(self):
        try:
            super().handle()
        except ConnectionResetError:
            pass

    def log_message(self, *_):
        pass


class RegressionTests(unittest.TestCase):
    def setUp(self):
        Fixture.hits.clear()
        Fixture.queries.clear()

    def state(self, target, **options):
        state = {"target_url": target, **options}
        self.addCleanup(reset_session_pool, state)
        return state

    def test_redirect_cannot_contact_second_origin(self):
        with local_site(Fixture) as other, local_site(Fixture) as base:
            Fixture.external = other
            session = build_session(self.state(base))
            with self.assertRaisesRegex(RequestException, "outside target scope"):
                session.get(base + "/outside", timeout=2)
            self.assertEqual(Fixture.hits, ["/outside"])

    def test_crawler_resolves_relative_links_and_deduplicates_fragments(self):
        with local_site(Fixture) as base:
            pages = crawl_site(self.state(base + "/inside"), max_pages=3)
            self.assertEqual(pages, [base + "/sub/", base + "/sub/child", base + "/sub/last"])
            self.assertEqual(Fixture.hits, ["/inside", "/sub/", "/sub/child", "/sub/last"])

    def test_cancelled_request_never_reaches_target(self):
        with local_site(Fixture) as base:
            session = build_session(self.state(base, _cancelled=lambda: True))
            with self.assertRaisesRegex(RequestException, "cancelled"):
                session.get(base, timeout=2)
            self.assertEqual(Fixture.hits, [])

    def test_session_reuse_is_per_thread(self):
        state = self.state("http://127.0.0.1")
        session = build_session(state)
        self.assertIs(session, build_session(state))
        results = []
        thread = threading.Thread(target=lambda: results.append(build_session(state)))
        thread.start()
        thread.join()
        self.assertIsNot(session, results[0])

    def test_url_validation_and_scope(self):
        self.assertTrue(is_valid_url("http://[::1]:8080/"))
        for invalid in ("http://user:pass@example.org", "https://host:65536", "https://host:0",
                        "http://", "file:///test", "http://host/a b"):
            self.assertFalse(is_valid_url(invalid), invalid)
        self.assertTrue(in_http_scope("http://host", "https://HOST:443/page"))
        self.assertFalse(in_http_scope("https://host", "http://host/page"))
        self.assertFalse(in_http_scope("http://host", "http://host:8080/page"))

    def test_cookie_attributes_and_cors_heuristic(self):
        with local_site(Fixture) as base:
            cookies = check_insecure_cookies(self.state(base))
            self.assertEqual(len(cookies), 1)
            self.assertIn("missing: Secure)", cookies[0]["evidence"])
            self.assertEqual(check_cors_misconfig(self.state(base + "/cors-wildcard")), [])
            self.assertEqual(len(check_cors_misconfig(self.state(base + "/cors-reflection"))), 1)

    def test_report_treats_untrusted_markup_as_text(self):
        markup = '<img src="https://example.org/test" onerror="alert(1)">'
        findings = [{"title": markup, "evidence": markup, "description": markup * 80}]
        html = generate_html_report(findings, markup)
        self.assertNotIn(markup, html)
        self.assertIn("&lt;img", html)
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "report.pdf"
            generate_pdf_report(findings, markup, str(output))
            self.assertTrue(output.read_bytes().startswith(b"%PDF"))

    def test_cli_json_and_threshold(self):
        with local_site(Fixture) as base, tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "report.json"
            self.assertEqual(main([base + "/sub/", "--output", str(output), "--crawl-pages", "2",
                                   "--fail-on", "low"]), 1)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(report["target"], base + "/sub/")
            self.assertEqual(report["discovered_pages"], [base + "/sub/", base + "/sub/child"])
            self.assertTrue(report["findings"])


    def test_sqli_ignores_preexisting_database_error(self):
        with local_site(Fixture) as base:
            self.assertEqual(detect_sqli(self.state(base + "/sql-baseline?id=")), [])
            self.assertEqual(Fixture.hits.count("/sql-baseline"), 11)

    def test_nmap_rejects_target_syntax_and_invalid_ports(self):
        self.assertEqual(_extract_host({"target_url": "http://[::1]/"}), "::1")
        self.assertEqual(_ports_to_nmap_spec([443, 80, 443]), "80,443")
        for url in ("http://--script", "http://127.0.0.1,2"):
            with self.assertRaises(ValueError):
                _extract_host({"target_url": url})
        with self.assertRaises(ValueError):
            _ports_to_nmap_spec(["1-65535"])


    def test_entry_map_keeps_methods_and_names_within_scope(self):
        with local_site(Fixture) as base:
            entries = []
            crawl_site(self.state(base + "/entry?q="), max_depth=0, entry_callback=entries.append)
            self.assertEqual([(item["method"], item["parameters"]) for item in entries],
                             [("GET", ["q"]), ("GET", ["id"]), ("POST", ["token"])])
            self.assertNotIn("secret", repr(entries))
            self.assertEqual(Fixture.hits, ["/entry"])

    def test_targeted_retest_repeats_only_selected_parameter_and_technique(self):
        with local_site(Fixture) as base:
            state = self.state(base + "/lookup?id=1&other=2")
            comparisons = []
            results = detect_sqli(state, parameter="id", technique="error",
                                  comparison_callback=comparisons.append)
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0]["confidence"], "medium")
            self.assertEqual(comparisons[0]["comparison"]["before_status"], 200)
            self.assertTrue(comparisons[0]["comparison"]["changes"])
            self.assertEqual(len(Fixture.queries), 4)
            self.assertTrue(all("other=2" in query for query in Fixture.queries))
            check = results[0]["retest"]
            again = detect_sqli(state, parameter=check["parameter"], technique=check["technique"])
            self.assertEqual(again[0]["retest"], check)
            self.assertEqual(len(Fixture.queries), 8)

    def test_form_database_error_requires_a_change_from_control(self):
        with local_site(Fixture) as base:
            fields = [{"name": "id", "type": "text", "value": "1"}]
            for action, count in (("/sql-baseline", 0), ("/lookup", 1)):
                url = base + action
                findings = scan_forms(self.state(url), [{"action": url, "method": "get", "inputs": fields}])
                self.assertEqual(len(findings), count)
                if findings:
                    self.assertTrue(findings[0]["comparison"]["changes"])

    def test_imported_json_changes_one_leaf_and_drops_imported_credentials(self):
        captured = []

        class JsonFixture(Fixture):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                captured.append((body, self.headers.get("Authorization"), self.headers.get("Cookie")))
                signal = DB_ERROR_SIGNATURES[0] if body["filters"][0]["name"] == "'" else "normal"
                self.send_response(500 if signal != "normal" else 200)
                self.end_headers()
                self.wfile.write(signal.encode())

        with local_site(JsonFixture) as base:
            raw = (f"POST {base}/api?hidden=abc HTTP/1.1\r\n"
                   "Authorization: Bearer hidden\r\nCookie: hidden=1\r\n"
                   "Content-Type: application/json\r\n\r\n"
                   '{"filters":[{"name":"sample","age":30}],"active":true}')
            request = parse_http_request(raw)
            fields = json_fields(request.body)
            self.assertEqual([pointer(field) for field in fields],
                             ["/filters/0/name", "/filters/0/age"])
            result = compare_json_request(self.state(base), request, fields[0])
            self.assertEqual(result["status"], "signal")
            self.assertEqual(result["endpoint"], base + "/api")
            self.assertEqual(captured[0], (request.body, None, None))
            self.assertEqual(captured[2][0]["filters"][0], {"name": "'", "age": 30})
            self.assertEqual(request.body["filters"][0]["name"], "sample")
            with self.assertRaisesRegex(ValueError, "outside"):
                compare_json_request(self.state("https://example.org"), request, fields[0])
            self.assertEqual(len(captured), 4)

    def test_json_import_rejects_ambiguous_or_nonfinite_input(self):
        request = "POST http://localhost/api HTTP/1.1\n\n"
        for body in ('{"a":1,"a":2}', '{"a":1e999}', '{"a":NaN}'):
            with self.assertRaises(ValueError):
                parse_http_request(request + body)

    def test_browser_bridge_accepts_only_paired_scoped_json(self):
        bridge = BrowserBridge("https://example.org")
        self.addCleanup(bridge.close)
        port, token = bridge.pairing_code.split(":")
        endpoint = f"http://127.0.0.1:{port}/import"
        headers = {"X-Pairing-Token": token, "Content-Type": "text/plain",
                   "Origin": "chrome-extension://" + "a" * 32}
        request = ('POST https://example.org/api HTTP/1.1\n'
                   'Content-Type: application/vnd.example+json\n'
                   'Authorization: Bearer hidden\nCookie: hidden=1\n\n{"id":1}')
        self.assertEqual(post(endpoint, data=request, timeout=3).status_code, 403)
        self.assertEqual(post(endpoint, data=request, headers={**headers, "Origin": "https://example.org"},
                              timeout=3).status_code, 403)
        self.assertEqual(post(endpoint, data=request.replace("example.org", "other.org"), headers=headers,
                              timeout=3).status_code, 422)
        self.assertEqual(post(endpoint, data=request, headers=headers, timeout=3).status_code, 202)
        self.assertEqual(post(endpoint, data=request, headers=headers, timeout=3).status_code, 409)
        clean = bridge.inbox.get_nowait()
        self.assertNotIn("hidden", clean)
        self.assertIn("application/vnd.example+json", clean)
        self.assertEqual(parse_http_request(clean).body, {"id": 1})

    def test_path_status_alone_does_not_establish_sensitive_file_exposure(self):
        class StatusFixture(Fixture):
            def do_GET(self):
                code = {"/.env": 403, "/.git/HEAD": 401,
                        "/config.php.bak": 200, "/sitemap.xml": 301}[self.path]
                self.send_response(code)
                if code == 301:
                    self.send_header("Location", "/index.xml")
                self.end_headers()
        with local_site(StatusFixture) as base:
            results = discover_paths(self.state(base), wordlist=[
                ".env", ".git/HEAD", "config.php.bak", "sitemap.xml"])
            self.assertEqual([item["http_status"] for item in results], [403, 401, 200, 301])
            self.assertTrue(all(item["severity"] == "Info" for item in results))
            self.assertTrue(all("accessible" not in item["title"] for item in results))
            self.assertTrue(all(item["validation"] == "content_not_validated" for item in results))
