"""Compatibility entry points for the shared SQLi engine."""

from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from core.sqli_engine import (
    DB_ERROR_SIGNATURES, DELAY_SECONDS, RequestSpec, SqlTransport,
    check_field, compare_responses, finding_from_result,
)

SAFE_TIME_DELAY_SECONDS = DELAY_SECONDS


def _set_query_param(url: str, param: str, value: str) -> str:
    parsed = urlparse(url)
    query = parse_qs(parsed.query, keep_blank_values=True)
    query[param] = [value]
    return urlunparse(parsed._replace(query=urlencode(query, doseq=True)))


def _get_params(url: str) -> list[str]:
    return list(parse_qs(urlparse(url).query, keep_blank_values=True))


def detect_sqli(shared_state: dict, log_callback=None, *, parameter=None, technique=None,
                comparison_callback=None, profile=None, field_path=None) -> list[dict]:
    spec = RequestSpec("GET", shared_state.get("target_url", ""))
    paths = spec.fields()
    if parameter is not None:
        paths = [path for path in paths if spec.values[path[0]][0] == parameter]
        if not paths:
            raise ValueError("Selected parameter is absent from the target URL")
    if field_path is not None:
        chosen = tuple(field_path)
        if chosen not in paths:
            raise ValueError("Selected occurrence is absent from the target URL")
        paths = [chosen]
    techniques = (technique,) if technique else ("error", "boolean", "time")
    findings = []
    if not paths:
        if log_callback:
            log_callback("No query parameters to check.", "WARNING")
        return findings
    transport = SqlTransport(shared_state, spec)
    incomplete = False
    shared_state["_sqli_incomplete"] = False
    try:
        for path in paths:
            for check in techniques:
                if shared_state.get("_cancelled", lambda: False)():
                    return findings
                result = check_field(transport, path, check, profile or shared_state.get("sqli_profile", "mysql"))
                if comparison_callback:
                    comparison_callback(result)
                if log_callback:
                    log_callback(f"{result['parameter']} / {check}: {result['status']} — {result['reason']}",
                                 "WARNING" if result["status"] == "incomplete" else "INFO")
                incomplete = incomplete or result["status"] == "incomplete"
                if result["status"] == "signal":
                    finding = finding_from_result(result)
                    finding["retest"] = {
                        "url": spec.url, "parameter": spec.values[path[0]][0],
                        "technique": check, "profile": result["profile"], "path": list(path),
                    }
                    findings.append(finding)
    finally:
        transport.close()
    shared_state["_sqli_incomplete"] = incomplete
    if incomplete and (technique is not None or parameter is not None) and not findings:
        raise RuntimeError("One or more SQLi checks were incomplete. Review the coverage results.")
    return findings
