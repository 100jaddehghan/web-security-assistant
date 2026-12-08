"""Import scoped HTTP requests and adapt them to the shared SQLi engine."""

from dataclasses import dataclass
import json
import re
from urllib.parse import parse_qsl, urlsplit

from core.sqli_engine import (
    MAX_RESPONSE, RequestSpec, SqlTransport, check_field, compare_responses, json_fields, pointer,
)
from core.utils import is_valid_url

MAX_REQUEST = 128 * 1024
ALLOWED_HEADERS = {"accept", "accept-language", "content-type", "user-agent"}


@dataclass
class ImportedRequest:
    method: str
    url: str
    headers: dict
    body: dict | list | None
    location: str = "json"


def _json(text: str):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON field name")
            result[key] = value
        return result

    def reject_constant(_):
        raise ValueError("Invalid JSON number")

    return json.loads(text, object_pairs_hook=unique, parse_constant=reject_constant)


def parse_http_request(text: str) -> ImportedRequest:
    if len(text.encode("utf-8")) > MAX_REQUEST:
        raise ValueError("Request exceeds 128 KiB")
    head, separator, body_text = text.replace("\r\n", "\n").partition("\n\n")
    request_line, *lines = head.split("\n")
    match = re.fullmatch(r"(POST|PUT|PATCH|GET) (\S+) HTTP/1\.[01]", request_line)
    if not match or not is_valid_url(match[2]) or "#" in match[2]:
        raise ValueError("Use an absolute HTTP(S) URL and a blank line before the request body")
    headers = {}
    for line in lines:
        name, sep, value = line.partition(":")
        if not sep or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            raise ValueError("Invalid HTTP header")
        name = name.lower()
        if name in ALLOWED_HEADERS:
            headers[name] = value.strip()
    if match[1] == "GET" and not body_text.strip():
        return ImportedRequest(match[1], match[2], headers, None, "query")
    if not separator:
        raise ValueError("Add a blank line before the request body")
    media_type = headers.get("content-type", "application/json").partition(";")[0].strip().lower()
    if media_type == "application/x-www-form-urlencoded":
        body = parse_qsl(body_text, keep_blank_values=True, max_num_fields=500)
        return ImportedRequest(match[1], match[2], headers, body, "form")
    if media_type != "application/json" and not media_type.endswith("+json"):
        raise ValueError("Expected JSON or an URL-encoded form body")
    headers.setdefault("content-type", "application/json")
    try:
        body = _json(body_text)
    except RecursionError as exc:
        raise ValueError("JSON nesting exceeds the supported depth") from exc
    if not isinstance(body, (dict, list)):
        raise ValueError("JSON body must be an object or array")
    json.dumps(body, allow_nan=False)
    json_fields(body)
    return ImportedRequest(match[1], match[2], headers, body)


def endpoint(request: ImportedRequest) -> str:
    parsed = urlsplit(request.url)
    return parsed._replace(query="", fragment="").geturl()


def compare_json_request(state, request: ImportedRequest, path: tuple, replacement="'", *,
                         sqli=True, technique="error", profile="mysql"):
    spec = request_spec(request)
    if path not in spec.fields():
        raise ValueError("Select a string or numeric field")
    transport = SqlTransport(state, spec)
    try:
        if sqli:
            return check_field(transport, path, technique, profile)
        before, after = transport.send(), transport.send(path, replacement)
        comparison = compare_responses(before.response, after.response, before.seconds, after.seconds)
        return {
            "endpoint": spec.endpoint, "method": spec.method, "field": spec.label(path),
            "status": "compared", "comparison": comparison,
            "truncated": before.truncated or after.truncated,
        }
    finally:
        transport.close()


def request_spec(request):
    return RequestSpec(request.method, request.url, request.location, request.body, request.headers)
