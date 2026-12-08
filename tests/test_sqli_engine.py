import unittest

from requests import Response

from core.sqli_engine import (
    MAX_RESPONSE, PROFILES, RequestSpec, Snapshot, SqlTransport, check_field, json_fields,
)
from core.request_review import compare_json_request, parse_http_request, request_spec
from sql_lab import SqlLabHandler
from test_regressions import local_site


def snapshot(text="stable laboratory page", status=200, seconds=.1, truncated=False):
    response = Response()
    response.status_code = status
    response.encoding = "utf-8"
    response._content = text.encode()
    return Snapshot(response, seconds, truncated)


class ScriptedTransport:
    def __init__(self, samples):
        self.spec = RequestSpec("GET", "http://127.0.0.1/?id=1")
        self.state = {}
        self.requests = 0
        self.samples = iter(samples)
        self.payloads = []

    def send(self, path=None, replacement=None):
        self.requests += 1
        self.payloads.append(replacement)
        return next(self.samples)


class SharedSqlEngineTests(unittest.TestCase):
    def test_real_sqlite_vulnerable_and_parameterized_queries_on_all_transports(self):
        with local_site(SqlLabHandler) as base:
            for safe in (False, True):
                for location in ("query", "form", "json"):
                    url = base + ("/safe" if safe else "/vulnerable")
                    if location == "query":
                        spec = RequestSpec("GET", url + "?id=1&other=2")
                    elif location == "form":
                        spec = RequestSpec("POST", url, "form", [("id", "1"), ("other", "2")])
                    else:
                        spec = RequestSpec("POST", url, "json", {"filters": {"id": "1"}, "other": 2})
                    path = spec.fields()[0]
                    for technique in ("error", "boolean"):
                        with self.subTest(safe=safe, location=location, technique=technique):
                            transport = SqlTransport({"target_url": base}, spec)
                            try:
                                result = check_field(transport, path, technique)
                            finally:
                                transport.close()
                            self.assertEqual(result["status"], "no signal" if safe else "signal", result)
                            self.assertEqual(result["request_count"], 4 if technique == "error" and not safe
                                             else 6 if technique == "boolean" and not safe
                                             else 3 if technique == "error" else 4)
                            if not safe and technique == "error":
                                self.assertEqual(result["database_hint"], "sqlite")

    def test_repeated_parameter_occurrences_are_preserved_and_changed_individually(self):
        spec = RequestSpec("GET", "https://example.org/?id=1&id=2&blank=&other=x")
        url, kwargs = spec.prepare((1,), "'")
        from urllib.parse import parse_qsl, urlsplit
        self.assertEqual(parse_qsl(urlsplit(url).query, keep_blank_values=True),
                         [("id", "1"), ("id", "'"), ("blank", ""), ("other", "x")])
        self.assertEqual(kwargs, {})
        self.assertNotEqual(spec.label((0,)), spec.label((1,)))

    def test_timing_profiles_use_paired_controls_and_reverse_retest(self):
        for profile in ("mysql", "postgresql", "mssql"):
            transport = ScriptedTransport([snapshot(), snapshot(),
                                           snapshot(seconds=.1), snapshot(seconds=3.1),
                                           snapshot(seconds=3.2), snapshot(seconds=.2)])
            result = check_field(transport, (0,), "time", profile)
            self.assertEqual(result["status"], "signal", result)
            template = PROFILES[profile]["time"]
            self.assertEqual(transport.payloads[2:],
                             [template.format(delay=0), template.format(delay=3),
                              template.format(delay=3), template.format(delay=0)])
            self.assertEqual(result["request_count"], 6)
            self.assertEqual(result["database_hint"], "unknown")

    def test_transient_delay_and_unstable_baseline_are_incomplete(self):
        transient = ScriptedTransport([snapshot(), snapshot(), snapshot(seconds=.1), snapshot(seconds=3.1),
                                       snapshot(seconds=.2), snapshot(seconds=.1)])
        result = check_field(transient, (0,), "time", "mysql")
        self.assertEqual(result["status"], "incomplete")
        unstable = ScriptedTransport([snapshot("First page"), snapshot("Completely different content")])
        self.assertEqual(check_field(unstable, (0,), "boolean")["status"], "incomplete")

    def test_blocked_redirect_and_truncated_baselines_do_not_count_as_negative(self):
        for sample in (snapshot(status=403), snapshot(status=302), snapshot(truncated=True)):
            with self.subTest(status=sample.response.status_code):
                result = check_field(ScriptedTransport([sample]), (0,))
                self.assertEqual(result["status"], "incomplete")
        transport = ScriptedTransport([])
        result = check_field(transport, (0,), "time", "generic")
        self.assertEqual((result["status"], result["request_count"]), ("skipped", 0))

    def test_reflected_payloads_are_not_boolean_findings(self):
        with local_site(SqlLabHandler) as base:
            transport = SqlTransport({"target_url": base}, RequestSpec("GET", base + "/echo?id=1"))
            try:
                self.assertEqual(check_field(transport, (0,), "boolean")["status"], "no signal")
            finally:
                transport.close()

    def test_imported_query_and_form_use_same_engine_and_preserve_body_fields(self):
        with local_site(SqlLabHandler) as base:
            examples = [
                f"GET {base}/vulnerable?id=1&other=2 HTTP/1.1",
                f"POST {base}/vulnerable HTTP/1.1\nContent-Type: application/x-www-form-urlencoded\n\nid=1&other=2",
            ]
            for raw in examples:
                request = parse_http_request(raw)
                spec = request_spec(request)
                result = compare_json_request({"target_url": base}, request, spec.fields()[0])
                self.assertEqual(result["status"], "signal")
                self.assertEqual(result["location"], request.location)

    def test_cancellation_and_response_limit_are_explicit(self):
        import requests
        transport = ScriptedTransport([])
        def cancelled_send(*_):
            raise requests.RequestException("cancelled")
        transport.send = cancelled_send
        transport.state["_cancelled"] = lambda: True
        result = check_field(transport, (0,))
        self.assertEqual((result["status"], result["reason"]), ("incomplete", "Cancelled."))
        self.assertEqual(len(json_fields({"active": True, "id": 1, "nested": [{"q": "a"}]})), 2)

    def test_response_capture_is_bounded_on_the_real_http_path(self):
        from test_regressions import Fixture

        class LargeFixture(Fixture):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                try:
                    self.wfile.write(b"x" * (MAX_RESPONSE + 10000))
                except (BrokenPipeError, ConnectionResetError):
                    pass
        with local_site(LargeFixture) as base:
            transport = SqlTransport({"target_url": base}, RequestSpec("GET", base + "/?id=1"))
            try:
                sample = transport.send()
            finally:
                transport.close()
            self.assertTrue(sample.truncated)
            self.assertEqual(len(sample.response.content), MAX_RESPONSE)

    def test_scope_is_checked_before_any_request(self):
        with self.assertRaisesRegex(ValueError, "outside"):
            SqlTransport({"target_url": "https://example.org"},
                         RequestSpec("POST", "http://127.0.0.1/api", "json", {"id": 1}))

    def test_error_probe_must_repeat_and_preexisting_markers_do_not_count(self):
        transport = ScriptedTransport([snapshot(), snapshot(), snapshot("sqlstate", 500),
                                       snapshot("ordinary response")])
        self.assertEqual(check_field(transport, (0,), "error")["status"], "incomplete")
        transport = ScriptedTransport([snapshot("sqlstate"), snapshot("sqlstate"),
                                       snapshot("sqlstate again", 500)])
        self.assertEqual(check_field(transport, (0,), "error")["status"], "no signal")
