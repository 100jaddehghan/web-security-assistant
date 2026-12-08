"""Run HTTP posture checks from a terminal or CI job."""

import argparse
import json
from pathlib import Path
import sys
from urllib.parse import urldefrag

from requests import RequestException

from core.crawler import crawl_site
from core.header_checker import check_security_headers
from core.misc_checks import check_csp_quality, check_insecure_cookies, check_mixed_content
from core.report_generator import generate_json_report
from core.utils import is_valid_url, reset_session_pool


SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="HTTP(S) URL to assess")
    parser.add_argument("--output", type=Path, help="write UTF-8 JSON to this path")
    parser.add_argument("--crawl-pages", type=int, default=0, metavar="N",
                        help="include up to N page URLs discovered within the target scope (1–100)")
    parser.add_argument("--fail-on", choices=SEVERITY,
                        help="exit 1 when a finding meets or exceeds this severity")
    args = parser.parse_args(argv)
    if not is_valid_url(args.url):
        parser.error("url must be a valid HTTP(S) URL without embedded credentials")
    if not 0 <= args.crawl_pages <= 100:
        parser.error("--crawl-pages must be between 0 and 100")

    target = urldefrag(args.url).url
    state = {"target_url": target, "timeout": 10, "delay": 0.2}
    findings = []
    try:
        for check in (check_security_headers, check_insecure_cookies, check_csp_quality,
                      check_mixed_content):
            findings.extend(check(state))
        report = json.loads(generate_json_report(findings, target))
        if args.crawl_pages:
            report["discovered_pages"] = crawl_site(state, max_pages=args.crawl_pages)
        result = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
        if args.output:
            args.output.write_text(result, encoding="utf-8")
        else:
            # ASCII-escaped JSON keeps the terminal output portable on Windows.
            print(json.dumps(report, indent=2))
    except (RequestException, OSError) as exc:
        print(f"Assessment failed: {exc}", file=sys.stderr)
        return 2
    finally:
        reset_session_pool(state)

    if args.fail_on and any(SEVERITY.get(f["severity"].lower(), -1) >= SEVERITY[args.fail_on]
                            for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
