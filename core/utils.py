# -*- coding: utf-8 -*-
"""HTTP transport and URL validation shared by scan checks."""

import math
import threading
from urllib.parse import urlparse, urljoin

import idna
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

_session_lock = threading.Lock()


def _build_retry_strategy() -> Retry:
    """
    استراتژی retry/backoff برای خطاهای گذرای شبکه (connection reset،
    timeout موقت، پاسخ‌های 502/503/504). این تعداد تلاش محدود (حداکثر ۲
    تلاش اضافه) است تا یک هدف ناپایدار باعث طولانی‌شدن بیش‌ازحد اسکن
    نشود، ولی نوسانات لحظه‌ای شبکه باعث false negative (رد شدن از یک
    بررسی به‌خاطر یک خطای زودگذر) نشوند.
    """
    return Retry(
        total=2,
        backoff_factor=0.5,
        status_forcelist=[502, 503, 504],
        allowed_methods=["GET", "OPTIONS", "HEAD"],
        raise_on_status=False,
    )


def url_origin(url: str) -> tuple:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Expected an HTTP(S) URL with a hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL user information is unsupported")
    port = parsed.port
    if port == 0:
        raise ValueError("Port zero is invalid")
    hostname = parsed.hostname.lower()
    if not hostname.isascii():
        hostname = idna.encode(hostname, uts46=True).decode("ascii")
    return parsed.scheme, hostname, port or (443 if parsed.scheme == "https" else 80)


def in_http_scope(target: str, candidate: str) -> bool:
    """Allow the target origin and a standard HTTP-to-HTTPS upgrade."""
    try:
        origin = url_origin(target)
        destination = url_origin(candidate)
    except (TypeError, ValueError):
        return False
    return origin == destination or (
        origin == ("http", destination[1], 80)
        and destination == ("https", destination[1], 443)
    )


class ScanSession(requests.Session):
    def __init__(self, target: str, cancelled=None):
        super().__init__()
        self.target = target
        self.cancelled = cancelled

    def send(self, request, **kwargs):
        # Requests calls send again for each redirect hop.
        if self.cancelled and self.cancelled():
            raise requests.RequestException("Scan cancelled")
        if not in_http_scope(self.target, request.url):
            raise requests.RequestException("Request blocked outside target scope")
        return super().send(request, **kwargs)


def _create_session(shared_state: dict) -> requests.Session:
    """ساخت یک Session کاملاً نو با تنظیمات هدر/پروکسی/SSL/retry/pooling."""
    session = ScanSession(shared_state["target_url"], shared_state.get("_cancelled"))

    headers = shared_state.get("session_headers") or {}
    session.headers.update(headers)

    proxy = shared_state.get("proxy")
    if proxy:
        session.proxies.update(proxy)

    verify_ssl = shared_state.get("verify_ssl", True)
    session.verify = verify_ssl

    adapter = HTTPAdapter(
        pool_connections=2,
        pool_maxsize=2,
        max_retries=_build_retry_strategy(),
    )
    session.mount("http://", adapter)
    session.mount("https://", adapter)

    return session


def build_session(shared_state: dict) -> requests.Session:
    """Reuse connections within each worker thread without sharing cookies between concurrent threads."""
    with _session_lock:
        pool = shared_state.setdefault("_session_pool", {})
        thread = threading.current_thread()
        if thread not in pool:
            pool[thread] = _create_session(shared_state)
        return pool[thread]


def reset_session_pool(shared_state: dict) -> None:
    with _session_lock:
        pool = shared_state.pop("_session_pool", {})
    for session in pool.values():
        session.close()


def is_valid_url(url: str) -> bool:
    try:
        if not url or any(char.isspace() or ord(char) < 32 for char in url) or "\\" in url:
            return False
        url_origin(url)
        return True
    except (TypeError, ValueError):
        return False


def safe_urljoin(base: str, path: str) -> str:
    """ساخت ایمن آدرس نسبی نسبت به base URL."""
    return urljoin(base, path)


def get_request_timeout(shared_state: dict) -> float:
    """استخراج مقدار timeout از تنظیمات مشترک با مقدار پیش‌فرض ۱۰ ثانیه."""
    try:
        timeout = float(shared_state.get("timeout", 10))
        return timeout if math.isfinite(timeout) and timeout > 0 else 10.0
    except (TypeError, ValueError):
        return 10.0
