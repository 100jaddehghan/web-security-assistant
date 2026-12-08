"""Bounded discovery of HTML links within the configured HTTP scope."""

from collections import deque
import time
from urllib.parse import urldefrag, urljoin

from core.sqli_detector import _get_params

from bs4 import BeautifulSoup
from requests import RequestException

from core.utils import build_session, get_request_timeout, in_http_scope

MAX_HTML_BYTES = 512 * 1024


def crawl_site(shared_state: dict, max_pages: int = 25, max_depth: int = 2,
               log_callback=None, *, entry_callback=None) -> list[str]:
    start_url = shared_state.get("target_url")
    if not start_url:
        raise ValueError("Target URL is required")
    if max_pages < 1 or max_depth < 0:
        raise ValueError("Crawl needs a positive page budget and a non-negative depth")

    start_url = urldefrag(start_url).url
    session = build_session(shared_state)
    timeout = get_request_timeout(shared_state)
    delay = float(shared_state.get("delay", 0.0) or 0.0)
    cancelled = shared_state.get("_cancelled", lambda: False)
    scheduled = {start_url}
    queue = deque([(start_url, 0)])
    discovered = []

    while queue and not cancelled():
        url, depth = queue.popleft()
        try:
            with session.get(url, timeout=timeout, stream=True) as response:
                if log_callback:
                    log_callback(f"{url} -> HTTP {response.status_code}", "INFO")
                if response.status_code >= 400:
                    continue

                final_url = urldefrag(response.url).url
                if final_url in discovered:
                    continue
                discovered.append(final_url)
                if entry_callback:
                    entry_callback({"url": final_url, "method": "GET", "parameters": _get_params(final_url)})

                media_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
                if media_type != "text/html" or (depth >= max_depth and not entry_callback):
                    continue

                body = bytearray()
                for chunk in response.iter_content(chunk_size=8192):
                    remaining = MAX_HTML_BYTES - len(body)
                    body.extend(chunk[:remaining])
                    if len(body) == MAX_HTML_BYTES or cancelled():
                        break

                if not body or cancelled():
                    continue
                soup = BeautifulSoup(bytes(body), "html.parser", from_encoding=response.encoding)
                if entry_callback:
                    for form in soup.find_all("form", limit=30):
                        try:
                            action = urldefrag(urljoin(final_url, form.get("action") or final_url)).url
                        except ValueError:
                            continue
                        method = (form.get("method") or "get").upper()
                        if method in ("GET", "POST") and in_http_scope(start_url, action):
                            fields = list(dict.fromkeys(
                                field["name"] for field in form.find_all(["input", "textarea", "select"], limit=50)
                                if field.get("name") and not field.has_attr("disabled")
                            ))
                            entry_callback({"url": action, "method": method, "parameters": fields, "form": True})
                if depth >= max_depth:
                    continue
                for tag in soup.find_all("a", href=True):
                    if len(scheduled) >= max_pages:
                        break
                    try:
                        link = urldefrag(urljoin(final_url, tag["href"])).url
                    except ValueError:
                        continue
                    if link not in scheduled and in_http_scope(start_url, link):
                        scheduled.add(link)
                        queue.append((link, depth + 1))
        except RequestException as exc:
            if log_callback and not cancelled():
                log_callback(f"{url}: {exc}", "WARNING")
        finally:
            if delay and queue and not cancelled():
                time.sleep(delay)

    return discovered
