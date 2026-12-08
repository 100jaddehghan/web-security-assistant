"""One request model and one SQLi evidence engine for query, form and JSON inputs."""

from copy import deepcopy
from dataclasses import dataclass, field
from difflib import SequenceMatcher
import time
from urllib.parse import parse_qsl, urlencode, urlsplit

import requests
from requests.adapters import HTTPAdapter

from core.utils import _create_session, get_request_timeout, in_http_scope, is_valid_url, url_origin
from core.vuln_classification import bi, get_vuln_info

MAX_RESPONSE = 256 * 1024
DELAY_SECONDS = 3
TECHNIQUES = ("error", "boolean", "time")
PROFILES = {
    "generic": {"name": "Generic / unknown", "time": None},
    "mysql": {"name": "MySQL / MariaDB", "time": "1 AND SLEEP({delay})"},
    "postgresql": {"name": "PostgreSQL", "time": "1 AND (SELECT 1 FROM pg_sleep({delay}))=1"},
    "mssql": {"name": "SQL Server", "time": "1; WAITFOR DELAY '00:00:0{delay}'--"},
}
ERROR_MARKERS = {
    "you have an error in your sql syntax": "mysql",
    "warning: mysql": "mysql",
    "unclosed quotation mark": "mssql",
    "quoted string not properly terminated": "oracle",
    "sqlstate": "unknown",
    "pg_query()": "postgresql",
    "ora-01756": "oracle",
    "microsoft odbc": "unknown",
    "sqlite3.operationalerror": "sqlite",
    "unterminated quoted string at or near": "postgresql",
}
DB_ERROR_SIGNATURES = list(ERROR_MARKERS)


def json_fields(body):
    fields = []

    def visit(value, path):
        if len(path) > 32:
            raise ValueError("JSON nesting exceeds 32 levels")
        if isinstance(value, dict):
            for key, child in value.items():
                visit(child, (*path, key))
        elif isinstance(value, list):
            for index, child in enumerate(value):
                visit(child, (*path, index))
        elif isinstance(value, (str, int, float)) and not isinstance(value, bool):
            if len(fields) >= 500:
                raise ValueError("JSON request exceeds 500 candidate fields")
            fields.append(path)

    visit(body, ())
    return fields


def pointer(path):
    return "/" + "/".join(str(part).replace("~", "~0").replace("/", "~1") for part in path)


@dataclass
class RequestSpec:
    method: str
    url: str
    location: str = "query"
    values: object = None
    headers: dict = field(default_factory=dict)

    def __post_init__(self):
        self.method = self.method.upper()
        if self.method not in ("GET", "POST", "PUT", "PATCH") or not is_valid_url(self.url):
            raise ValueError("Invalid HTTP request")
        if self.location not in ("query", "form", "json"):
            raise ValueError("Unknown parameter location")
        if self.location == "query" and self.values is None:
            self.values = parse_qsl(urlsplit(self.url).query, keep_blank_values=True)
        if self.location == "query" and len(self.values) > 500:
            raise ValueError("Request exceeds 500 candidate fields")
        if self.location == "form" and isinstance(self.values, dict):
            self.values = list(self.values.items())
        if self.location == "form" and len(self.values) > 500:
            raise ValueError("Request exceeds 500 candidate fields")
        if self.location == "json" and not isinstance(self.values, (dict, list)):
            raise ValueError("JSON body must be an object or array")

    @property
    def endpoint(self):
        return urlsplit(self.url)._replace(query="", fragment="").geturl()

    def fields(self):
        if self.location == "json":
            return json_fields(self.values)
        return [(index,) for index in range(len(self.values))]

    def label(self, path):
        if self.location == "json":
            return pointer(path)
        name = self.values[path[0]][0]
        occurrences = sum(key == name for key, _ in self.values)
        return f"{name} [#{path[0] + 1}]" if occurrences > 1 else name

    def original(self, path):
        value = self.values
        for key in path:
            value = value[key]
        return value if self.location == "json" else value[1]

    def prepare(self, path=None, replacement=None):
        values = deepcopy(self.values)
        if path is not None:
            if path not in self.fields():
                raise ValueError("Selected field is absent")
            if self.location == "json":
                parent = values
                for key in path[:-1]:
                    parent = parent[key]
                parent[path[-1]] = replacement
            else:
                values[path[0]] = (values[path[0]][0], replacement)
        if self.location == "query":
            url = urlsplit(self.url)._replace(query=urlencode(values), fragment="").geturl()
            return url, {}
        argument = "json" if self.location == "json" else "params" if self.method == "GET" else "data"
        return self.url, {argument: values}


@dataclass
class Snapshot:
    response: requests.Response
    seconds: float
    truncated: bool = False


def compare_responses(before, after, before_seconds, after_seconds):
    left, right = before.text[:2048], after.text[:2048]
    changes = []
    for tag, a, b, c, d in SequenceMatcher(None, left, right).get_opcodes():
        if tag != "equal":
            changes.append({"before": left[a:b][:160], "after": right[c:d][:160]})
            if len(changes) == 4:
                break
    return {
        "before_status": before.status_code, "after_status": after.status_code,
        "before_ms": round(before_seconds * 1000), "after_ms": round(after_seconds * 1000),
        "before_length": len(before.text), "after_length": len(after.text), "changes": changes,
    }


class SqlTransport:
    def __init__(self, state, spec):
        target = state.get("target_url", "")
        if not in_http_scope(target, spec.url):
            raise ValueError("Request is outside the configured target scope")
        self.state, self.spec = state, spec
        self.session = _create_session(state)
        self.session.trust_env = False
        self.session.mount("http://", HTTPAdapter(max_retries=0))
        self.session.mount("https://", HTTPAdapter(max_retries=0))
        if url_origin(target) != url_origin(spec.url):
            self.session.headers.clear()
        for name in ("Host", "Content-Length", "Transfer-Encoding", "Connection", "Proxy-Authorization"):
            self.session.headers.pop(name, None)
        self.requests = 0

    def close(self):
        self.session.close()

    def send(self, path=None, replacement=None):
        if self.state.get("_cancelled", lambda: False)():
            raise requests.RequestException("Scan cancelled")
        url, kwargs = self.spec.prepare(path, replacement)
        self.session.cookies.clear()
        delay = max(0, float(self.state.get("delay", 0) or 0))
        if self.requests and delay:
            time.sleep(min(delay, 5))
        started = time.monotonic()
        self.requests += 1
        with self.session.request(
            self.spec.method, url, headers=self.spec.headers, **kwargs,
            timeout=get_request_timeout(self.state) + DELAY_SECONDS,
            allow_redirects=False, stream=True,
        ) as response:
            data = bytearray()
            for chunk in response.iter_content(8192):
                if self.state.get("_cancelled", lambda: False)():
                    raise requests.RequestException("Scan cancelled")
                data.extend(chunk[:MAX_RESPONSE + 1 - len(data)])
                if len(data) > MAX_RESPONSE:
                    break
            captured = requests.Response()
            captured.status_code = response.status_code
            captured.encoding = response.encoding or "utf-8"
            captured._content = bytes(data[:MAX_RESPONSE])
            return Snapshot(captured, time.monotonic() - started, len(data) > MAX_RESPONSE)


def _similar(left, right, probes=()):
    a, b = left.response.text[:8192], right.response.text[:8192]
    for probe in probes:
        if probe:
            a, b = a.replace(str(probe), "<input>"), b.replace(str(probe), "<input>")
    return SequenceMatcher(None, a, b).ratio()


def _readable(sample, *, error_probe=False):
    code = sample.response.status_code
    return not sample.truncated and (200 <= code < 300 or (error_probe and 500 <= code < 600))


def check_field(transport, path, technique="error", profile="mysql"):
    """Return a coverage record, including failures, for exactly one field/check."""
    if technique not in TECHNIQUES or profile not in PROFILES or path not in transport.spec.fields():
        raise ValueError("Invalid SQLi selection")
    spec = transport.spec
    result = {
        "url": spec.endpoint, "endpoint": spec.endpoint, "method": spec.method,
        "location": spec.location, "parameter": spec.label(path), "field": spec.label(path),
        "path": list(path), "profile": profile, "technique": technique, "status": "incomplete",
        "reason": "", "confidence": "unrated", "database_hint": "unknown",
        "request_count": 0, "comparisons": [],
    }
    before_count = transport.requests
    if technique == "time" and PROFILES[profile]["time"] is None:
        result.update(status="skipped", reason="Choose a database profile for the time check.")
        return result

    def record(left, right):
        item = compare_responses(left.response, right.response, left.seconds, right.seconds)
        result["comparison"] = item
        result["comparisons"].append(item)

    try:
        baseline = transport.send()
        if not _readable(baseline):
            result["reason"] = "Baseline is blocked, redirected, failing or truncated."
            return result
        control = transport.send()
        record(baseline, control)
        if not _readable(control) or baseline.response.status_code != control.response.status_code or _similar(baseline, control) < .98:
            result["reason"] = "Control responses are unstable or incomplete."
            return result
        original = spec.original(path)
        if technique == "error":
            probe = transport.send(path, "'")
            record(control, probe)
            if not _readable(probe, error_probe=True):
                result["reason"] = "Probe is blocked, redirected or truncated."
                return result
            marker = next((text for text in DB_ERROR_SIGNATURES
                           if text in probe.response.text.lower()
                           and text not in baseline.response.text.lower()
                           and text not in control.response.text.lower()), None)
            if marker:
                repeat = transport.send(path, "'")
                record(control, repeat)
                if not _readable(repeat, error_probe=True) or marker not in repeat.response.text.lower():
                    result["reason"] = "Database error did not repeat reliably."
                    return result
                result.update(status="signal", confidence="medium", database_hint=ERROR_MARKERS[marker],
                              reason="A new database error repeated in two probe responses.")
            else:
                result.update(status="no signal", reason="No new database error in the captured response.")
        elif technique == "boolean":
            # Preserve a numeric seed where possible. The quoted pair tests a
            # common string context; the unchanged control remains authoritative.
            text = str(original)
            if text.isdecimal():
                positive, negative = f"{text} AND 1=1", f"{text} AND 1=2"
            else:
                positive, negative = f"{text}' AND '1'='1", f"{text}' AND '1'='2"
            yes, no = transport.send(path, positive), transport.send(path, negative)
            record(yes, no)
            if not all(_readable(item) and item.response.status_code == baseline.response.status_code for item in (yes, no)):
                result["reason"] = "Boolean responses are blocked, redirected, failing or truncated."
                return result
            masks = (positive, negative, text)
            matches = _similar(control, yes, masks) >= .98 and _similar(yes, no, masks) < .90
            if matches:
                no_again, yes_again = transport.send(path, negative), transport.send(path, positive)
                record(yes_again, no_again)
                repeated = all(_readable(item) and item.response.status_code == baseline.response.status_code
                               for item in (no_again, yes_again))
                repeated = repeated and _similar(yes, yes_again, masks) >= .98 and _similar(no, no_again, masks) >= .98
                if not repeated:
                    result["reason"] = "The true/false response difference did not repeat."
                    return result
                result.update(status="signal", confidence="medium",
                              reason="True response matched the control; a different false response repeated in reverse order.")
            else:
                result.update(status="no signal", reason="No repeatable control-matching true/false split.")
        else:
            template = PROFILES[profile]["time"]
            zero, delay = template.format(delay=0), template.format(delay=DELAY_SECONDS)
            left, right = transport.send(path, zero), transport.send(path, delay)
            record(left, right)
            if not all(_readable(item) and item.response.status_code == baseline.response.status_code for item in (left, right)):
                result["reason"] = "Timing responses are blocked, redirected, failing or truncated."
                return result
            if right.seconds - left.seconds >= DELAY_SECONDS - .25:
                right_again, left_again = transport.send(path, delay), transport.send(path, zero)
                record(left_again, right_again)
                repeated = all(_readable(item) and item.response.status_code == baseline.response.status_code
                               for item in (left_again, right_again))
                repeated = repeated and right_again.seconds - left_again.seconds >= DELAY_SECONDS - .25
                repeated = repeated and abs(left_again.seconds - left.seconds) < 1
                if not repeated:
                    result["reason"] = "The delay did not repeat with a stable control."
                    return result
                result.update(status="signal", confidence="medium",
                              reason="A three-second delay repeated in reverse order against zero-delay controls.")
            else:
                result.update(status="no signal", reason="No repeated delay above the control.")
    except requests.RequestException:
        result["reason"] = ("Cancelled." if transport.state.get("_cancelled", lambda: False)()
                            else "Transport error or timeout. No negative conclusion can be drawn.")
    finally:
        result["request_count"] = transport.requests - before_count
    return result


def finding_from_result(result):
    info = get_vuln_info("SQLI")
    label = result["parameter"]
    technique = result["technique"]
    return {
        "title": bi(f"Possible SQL Injection ({technique}) in '{label}'",
                    f"احتمال تزریق SQL ({technique}) در ورودی '{label}'"),
        "severity": "Medium" if technique == "boolean" else "High",
        "confidence": result["confidence"], "database_hint": result["database_hint"],
        "selected_profile": result["profile"],
        "description": result["reason"],
        "evidence": f"{result['method']} {result['endpoint']} | {result['location']} {label} | {technique} | {result['request_count']} requests",
        "source_url": result["endpoint"], "comparison": result.get("comparison", {}),
        "category": bi(info["name_en"], info["name_fa"]), "vuln_type": "SQLI",
        "owasp": info["owasp"], "cwe": info["cwe"],
        "remediation": bi(info["remediation_en"], info["remediation_fa"]),
    }
