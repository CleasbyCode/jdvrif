#!/usr/bin/env python3

"""Standalone security-hardened Bluesky posting helper.

Fork of Bryan Newbold's original create_bsky_post.py cookbook script:
 https://github.com/bluesky-social/cookbook/blob/main/python-bsky-post/create_bsky_post.py
 https://gist.github.com/bnewbold/ebc172c927b6a64d536bdf46bd5c2925
 https://bsky.app/profile/bnewbold.net

Fork:
 https://github.com/CleasbyCode/jdvrif/blob/main/src/bsky/create_bsky_post.py
 https://github.com/CleasbyCode/cookbook/blob/main/python-bsky-post/create_bsky_post.py
 https://gist.github.com/CleasbyCode/1eb678ca1fa1975b1c1e20aeec33637e

See README.md and posting-via-the-bluesky-api.md for usage and security notes.

Features: rich-text facets (links, @mentions, #hashtags, $cashtags), replies
(--reply-to), up to 4 images (--image/--alt-text), link cards (--embed-url),
quote records (--embed-ref), BCP 47 --lang tags, original-image links
(--original-link-in-post / --original-link-in-alt), --verbose, --self-test.
Requires Python 3.11+ and `pip install -r requirements.txt`. Authenticate via
ATP_AUTH_HANDLE and ATP_AUTH_PASSWORD (use an app password).
"""

from __future__ import annotations

import argparse, base64, codecs, errno, hashlib, html, ipaddress, json, math, os
import queue, re, socket, stat, string, struct, sys, tempfile, threading, time, unicodedata
from bisect import bisect_left
from contextlib import contextmanager
from contextvars import ContextVar, copy_context
from datetime import datetime, timezone
from email.message import Message as _HeaderMessage
from functools import lru_cache
from http.cookiejar import DefaultCookiePolicy
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Optional, Union
from urllib.parse import ParseResult, quote, urlencode, urljoin, urlparse, urlunparse

import idna, requests
from requests.adapters import HTTPAdapter
from requests.certs import where as _requests_ca_bundle
from urllib3 import __version__ as _URLLIB3_VERSION
from urllib3.util.ssl_ import create_urllib3_context


# === Constants, Limits & Validation Patterns ===

DEFAULT_PDS_URL, DEFAULT_RECORD_SERVICE_URL = "https://bsky.social", "https://public.api.bsky.app"
MAX_IMAGES_PER_POST, MAX_IMAGE_SIZE_BYTES, MAX_EMBED_IMAGE_BYTES = 4, 2_000_000, 1_000_000
MAX_POST_BYTES, MAX_POST_GRAPHEMES, MAX_TAG_GRAPHEMES, MAX_TAG_BYTES, MAX_LANGS = 3_000, 300, 64, 640, 3
MAX_API_RESPONSE_BYTES = 1_048_576
API_RESPONSE_LIMITS = {
    "resolveHandle": 16_384, "createSession": 262_144, "uploadBlob": 16_384,
    "createRecord": 65_536, "getRecord": MAX_API_RESPONSE_BYTES, "error response": 65_536,
}
MAX_IMAGE_PIXELS, MAX_IMAGE_DIMENSION, MAX_IMAGE_FRAMES, MAX_IMAGE_DECODED_PIXELS = 40_000_000, 16_384, 100, 80_000_000
MAX_IMAGE_DECODE_SECONDS, MAX_IMAGE_WORKER_STARTUP_SECONDS = 5.0, 15.0
MAX_IMAGE_WORKER_MEMORY_BYTES, MAX_IMAGE_WORKER_REPLY_BYTES = 768 * 1024 * 1024, 16 * 1024
REMOTE_PILLOW_VERSION = "13.0.0"  # Keep in sync with requirements.txt.
MAX_EXTERNAL_TITLE_CHARS, MAX_EXTERNAL_DESCRIPTION_CHARS, MAX_ALT_TEXT_CHARS = 300, 1_000, 2_000
MAX_ERROR_DETAIL_CHARS, MAX_ERROR_NAME_CHARS, MAX_ECHOED_HEADER_CHARS, MAX_WORKER_ERROR_CHARS = 300, 100, 100, 512
TERMINAL_UNSAFE_CHARACTERS = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]")
MAX_EMBED_PARSE_SECONDS, MAX_EMBED_HEAD_BYTES, MAX_CONTENT_TYPE_CHARS = 5.0, 1_000_000, 1024
HTML_BYTE_ORDER_MARKS = {b"\xef\xbb\xbf": "utf-8-sig", b"\xfe\xff": "utf-16", b"\xff\xfe": "utf-16"}
NON_CHARSET_TEXT_CODECS = frozenset({
    "charmap", "idna", "punycode", "raw-unicode-escape", "undefined", "unicode-escape", "utf-7", "mbcs", "oem",
})
HTML_CHARSET_SNIFF_BYTES, XML_DECLARATION_SNIFF_BYTES, MIN_CHARSET_GUESS_CONFIDENCE = 64 * 1024, 1024, 0.2
EMBED_HTML_CONTENT_TYPES = frozenset({"text/html", "application/xhtml+xml"})
MAX_MENTION_RESOLUTION_SECONDS, MENTION_RESOLUTION_WORKERS = 20.0, 8
UPLOAD_BASE_TIMEOUT_SECONDS, UPLOAD_MIN_BYTES_PER_SECOND = 30.0, 32_000
TID_ALPHABET = "234567abcdefghijklmnopqrstuvwxyz"
MAX_REDIRECTS, API_SESSION_MAX_IDLE_SECONDS = 3, 2.0
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
EXTERNAL_FETCH_PORTS = {"http": 80, "https": 443}
MAX_DOWNLOAD_ADDRESS_ATTEMPTS, DOWNLOAD_CONNECT_ATTEMPT_SECONDS = 4, 3.0
USER_AGENT = "bsky-post/1.1 (+https://github.com/CleasbyCode/cookbook)"
DOWNLOAD_CHUNK_SIZE = 64 * 1024
MAX_DID_LENGTH, MAX_TOKEN_CHARS, MAX_URL_LENGTH, MAX_HOSTNAME_LENGTH = 2048, 16 * 1024, 8192, 253

HANDLE_REGEX = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
    r"\.[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)
MENTION_REGEX = re.compile(r"(?<![\w@])(@[A-Za-z0-9.-]+)")
URL_REGEX = re.compile(r"(?<![\w/])((?:https?://)[^\s<>\"`\u200b]+)", re.IGNORECASE)
HASHTAG_REGEX = re.compile(
    r"(^|\s)([#＃])(?!" "\ufe0f" r")([^\s"
    "\u00ad\u2060\u200a\u200b\u200c\u200d\u20e2"
    "\ufeff\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069"
    r"]+)"
)
CASHTAG_REGEX = re.compile(
    r"(^|\s|\()\$([A-Za-z][A-Za-z0-9]{0,4})"
    r"(?=\s|$|[.,;:!?)\"'\u2019])"
)
DID_REGEX = re.compile(
    r"^did:[a-z0-9]++:(?:[A-Za-z0-9._-]++|%[0-9A-Fa-f]{2})++"
    r"(?::(?:[A-Za-z0-9._-]++|%[0-9A-Fa-f]{2})++)*+$"
)
ACCESS_TOKEN_REGEX = re.compile(r"[!-~]+")
NSID_REGEX = re.compile(
    r"^[a-zA-Z](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+"
    r"\.[a-zA-Z][a-zA-Z0-9]{0,62}$"
)
RECORD_KEY_REGEX = re.compile(r"^[A-Za-z0-9._:~-]{1,512}$")
INVALID_PERCENT_ESCAPE_REGEX = re.compile(r"%(?![0-9A-Fa-f]{2})")
_BIDI_FORMAT_CHARACTERS = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
URL_FORBIDDEN_CHARACTER_REGEX = re.compile(r"[\s\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
HOST_LABEL_REGEX = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")
GRANDFATHERED_LANGUAGE_TAGS = frozenset(
    "en-gb-oed i-ami i-bnn i-default i-enochian i-hak i-klingon i-lux "
    "i-mingo i-navajo i-pwn i-tao i-tay i-tsu sgn-be-fr sgn-be-nl sgn-ch-de".split()
)
TRAILING_URL_PUNCTUATION = ".,;:!?"
URL_CLOSING_TO_OPENING = {
    ")": "(", "]": "[", "}": "{",
    "）": "（", "」": "「", "』": "『", "】": "【",
    "》": "《", "〉": "〈", "〕": "〔", "］": "［", "｝": "｛",
}
IMAGE_FORMAT_MIMETYPES = {"PNG": "image/png", "JPEG": "image/jpeg", "WEBP": "image/webp", "GIF": "image/gif"}
IMAGE_FORMAT_PLUGINS = {
    "PNG": "PIL.PngImagePlugin", "JPEG": "PIL.JpegImagePlugin",
    "WEBP": "PIL.WebPImagePlugin", "GIF": "PIL.GifImagePlugin",
}
BSKY_APP_COLLECTIONS = {"post": "app.bsky.feed.post", "lists": "app.bsky.graph.list", "feed": "app.bsky.feed.generator"}
DECODABLE_CONTENT_ENCODINGS = frozenset({"", "identity", "gzip", "x-gzip", "deflate"})

def _is_did(value: Any) -> bool:
    return isinstance(value, str) and len(value) <= MAX_DID_LENGTH and DID_REGEX.fullmatch(value) is not None

def _is_bearer_token(value: Any) -> bool:
    return isinstance(value, str) and len(value) <= MAX_TOKEN_CHARS and ACCESS_TOKEN_REGEX.fullmatch(value) is not None

def _terminal_safe(text: Any) -> str:
    return TERMINAL_UNSAFE_CHARACTERS.sub(
        lambda m: f"\\x{ord(m[0]):02x}" if ord(m[0]) <= 0xFF else f"\\u{ord(m[0]):04x}",
        text if isinstance(text, str) else str(text),
    )


# === Transport, Pooling, URL Validation & Deadlines ===

class DeadlineExceeded(requests.Timeout): pass
class _AssemblyCancelled(Exception): pass
class _DestinationRejected(ValueError): pass
class _HeadBoundaryFound(Exception): pass
class _MissingRecordFields(ValueError): pass
class UnusableCreateResponse(ValueError): pass

def _require_regex() -> Any:
    try:
        import regex
    except ImportError as exc:
        raise ValueError("The 'regex' package is required (install with: pip install -r requirements.txt).") from exc
    return regex


class _NoRedirectSession(requests.Session):
    def __init__(self) -> None:
        super().__init__()
        # Never store cookies: pooled API sessions must behave like fresh ones.
        self.cookies.set_policy(DefaultCookiePolicy(allowed_domains=[]))

    def resolve_redirects(self, resp, req, **kwargs):
        # Suppress Requests' redirect body pre-consumption before our byte caps run.
        return iter(())

def _new_session() -> requests.Session:
    s = _NoRedirectSession()
    s.headers.update({"User-Agent": USER_AGENT, "Accept-Encoding": "identity"})
    s.trust_env = False
    return s

class _InFlightLookup:
    __slots__ = ("done", "value", "error", "deadline_limited")
    def __init__(self) -> None:
        self.done, self.value, self.error, self.deadline_limited = threading.Event(), _UNSET, None, False

class _ApiSessionPool:
    def __init__(self) -> None:
        self._lock, self._closed = threading.Lock(), False
        self._idle: Dict[str, List[tuple[float, requests.Session]]] = {}
        self._resolved_handles: Dict[tuple[str, str], Optional[str]] = {}
        self._records: Dict[tuple[str, str], Dict[str, Any]] = {}
        self._inflight: Dict[tuple[Any, ...], _InFlightLookup] = {}

    def lease(self, origin: str) -> requests.Session:
        cutoff, stale, session = time.monotonic() - API_SESSION_MAX_IDLE_SECONDS, [], None
        with self._lock:
            if idle := self._idle.get(origin):
                fresh = 0
                while fresh < len(idle) and idle[fresh][0] < cutoff:
                    stale.append(idle[fresh][1])
                    fresh += 1
                if fresh:
                    del idle[:fresh]
                if idle:
                    _, session = idle.pop()
                if not idle:
                    self._idle.pop(origin, None)
        _close_quietly(*stale)
        return session if session is not None else _new_session()

    def give_back(self, origin: str, session: requests.Session) -> None:
        with self._lock:
            if not self._closed:
                self._idle.setdefault(origin, []).append((time.monotonic(), session))
                return
        _close_quietly(session)

    def _coalesce_lookup(
        self,
        kind: str,
        key: tuple[str, str],
        cache: Dict[tuple[str, str], Any],
        fetcher: Callable[[], Any],
        *,
        clone: Optional[Callable[[Any], Any]] = None,
        skip_deadline_none: bool = False,
        wait_operation: Optional[str] = None,
    ) -> Any:
        inflight_key = (kind, *key)
        with self._lock:
            cached = cache.get(key, _UNSET)
            if cached is _UNSET:
                slot = self._inflight.get(inflight_key)
                leader = slot is None
                if leader:
                    slot = _InFlightLookup()
                    self._inflight[inflight_key] = slot

        if cached is not _UNSET:
            return cached if clone is None else clone(cached)

        if leader:
            outer_deadline = _DOWNLOAD_DEADLINE.get()
            try:
                result = fetcher()
                deadline_limited = (
                    skip_deadline_none
                    and result is None
                    and outer_deadline is not None
                    and time.monotonic() >= outer_deadline
                )
                stored = result if clone is None else clone(result)
                with self._lock:
                    slot.deadline_limited = deadline_limited
                    slot.value = stored
                    if not deadline_limited:
                        cache[key] = stored
                return result
            except BaseException as exc:
                deadline_limited = (
                    isinstance(exc, DeadlineExceeded)
                    and outer_deadline is not None
                    and time.monotonic() >= outer_deadline
                )
                if isinstance(exc, Exception) and not deadline_limited:
                    with self._lock:
                        slot.error = exc
                raise
            finally:
                with self._lock:
                    self._inflight.pop(inflight_key, None)
                slot.done.set()

        caller_deadline = _DOWNLOAD_DEADLINE.get()
        while not slot.done.is_set():
            if caller_deadline is None:
                slot.done.wait()
            elif wait_operation is None:
                remaining = caller_deadline - time.monotonic()
                if remaining <= 0:
                    return None
                slot.done.wait(timeout=remaining)
            else:
                remaining = _remaining_download_time(caller_deadline, wait_operation)
                slot.done.wait(timeout=remaining)

        if slot.error is not None:
            raise slot.error
        if slot.value is not _UNSET and not slot.deadline_limited:
            return slot.value if clone is None else clone(slot.value)
        return fetcher()

    def resolve_handle(self, pds_url: str, handle: str, fetcher: Callable[[str, str], Optional[str]]) -> Optional[str]:
        norm = handle.lower()
        return self._coalesce_lookup("h", (pds_url.rstrip("/"), norm), self._resolved_handles, lambda: fetcher(pds_url, norm), skip_deadline_none=True)

    def get_record(self, record_service_url: str, uri: str, fetcher: Callable[[str, str], Dict[str, Any]]) -> Dict[str, Any]:
        return self._coalesce_lookup("r", (record_service_url.rstrip("/"), uri), self._records, lambda: fetcher(record_service_url, uri), clone=_clone_json_value, wait_operation="waiting for getRecord")

    def close(self) -> None:
        with self._lock:
            self._closed = True
            sessions = [s for idle in self._idle.values() for _, s in idle]
            self._idle.clear()
            self._resolved_handles.clear()
            self._records.clear()
        _close_quietly(*sessions)

_UNSET = object()
_ASSEMBLY_WAIT_SLICE = 0.05
_API_SESSION_POOL: ContextVar[Optional[_ApiSessionPool]] = ContextVar("bsky_api_session_pool", default=None)
_DOWNLOAD_DEADLINE: ContextVar[Optional[float]] = ContextVar("_DOWNLOAD_DEADLINE", default=None)
_NETWORK_TIMEOUT_SUBJECT: ContextVar[str] = ContextVar("_NETWORK_TIMEOUT_SUBJECT", default="External download")
_RESOLVED_ADDRESSES: ContextVar[Optional[Dict[str, List[str]]]] = ContextVar("_RESOLVED_ADDRESSES", default=None)
_ASSEMBLY_STOP: ContextVar[Optional[threading.Event]] = ContextVar("assembly_stop", default=None)

def _session_origin(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme.lower()}://{p.netloc.lower()}"

def _close_quietly(*closeables: Any) -> None:
    for item in closeables:
        if item is not None:
            try:
                item.close()
            except Exception:
                pass

class _ResponseCleanup:
    __slots__ = ("_closeables", "handed_off")
    def __init__(self, *closeables: Any):
        self._closeables, self.handed_off = closeables, False
    def close(self) -> None:
        _close_quietly(*self._closeables)
    def hand_off(self) -> None:
        self.handed_off = True

_ABANDONED_RESPONSE_CLEANUP: ContextVar[Optional[_ResponseCleanup]] = ContextVar("_ABANDONED_RESPONSE_CLEANUP", default=None)
_WELL_KNOWN_NAT64_NETWORK = ipaddress.IPv6Network("64:ff9b::/96")

def _clone_json_value(root: Any) -> Any:
    if not isinstance(root, (dict, list)):
        return root
    cloned_root: Any = {} if isinstance(root, dict) else []
    stack: List[tuple[Any, Any]] = [(root, cloned_root)]
    while stack:
        src, dst = stack.pop()
        if isinstance(src, dict):
            for key, val in src.items():
                if isinstance(val, (dict, list)):
                    child: Any = {} if isinstance(val, dict) else []
                    dst[key] = child
                    stack.append((val, child))
                else:
                    dst[key] = val
        else:
            for val in src:
                if isinstance(val, (dict, list)):
                    child = {} if isinstance(val, dict) else []
                    dst.append(child)
                    stack.append((val, child))
                else:
                    dst.append(val)
    return cloned_root

_NON_PUBLIC_SPECIAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "192.0.0.0/24", "192.88.99.0/24", "198.18.0.0/15", "100::/64", "2001::/23",
    "3fff::/20", "5f00::/16", "::ffff:0:0/96", "::ffff:0:0:0/96", "64:ff9b:1::/48", "2002::/16",
))
_NON_PUBLIC_IPV4_NETWORKS = tuple(n for n in _NON_PUBLIC_SPECIAL_NETWORKS if n.version == 4)
_NON_PUBLIC_IPV6_NETWORKS = tuple(n for n in _NON_PUBLIC_SPECIAL_NETWORKS if n.version == 6)

def _bracketed_host(host: str, port: Optional[int]) -> str:
    auth = f"[{host}]" if ":" in host else host
    return auth if port is None else f"{auth}:{port}"

def _api_url(pds_url: str, method: str) -> str:
    return f"{normalize_service_url(pds_url, service_name='API service', allow_insecure=True)}/xrpc/{method}"

def _url_for_log(url: str) -> str:
    try:
        p = urlparse(url)
        host, port = p.hostname, p.port
    except (TypeError, ValueError):
        return "<redacted URL>"
    if not p.scheme or not host or "\\" in p.netloc:
        return "<redacted URL>"
    if len(host) > MAX_HOSTNAME_LENGTH:
        host = host[:MAX_HOSTNAME_LENGTH] + "…"
    return _terminal_safe(f"{p.scheme.lower()}://{_bracketed_host(host, port)}{'/…' if p.path not in ('', '/') else p.path}")

def _parse_url(url: str) -> ParseResult:
    if len(url) > MAX_URL_LENGTH:
        raise ValueError(f"URL exceeds {MAX_URL_LENGTH} characters")
    if not url or URL_FORBIDDEN_CHARACTER_REGEX.search(url) or INVALID_PERCENT_ESCAPE_REGEX.search(url):
        raise ValueError("Invalid URL")
    try:
        p = urlparse(url)
    except ValueError as exc:
        raise ValueError("Invalid URL") from exc
    if p.scheme.lower() not in ("http", "https"):
        raise ValueError("URL must use one of these schemes: http, https")
    # urllib3 ends the authority at "\" while urlparse does not ("http://evil.com\.localhost").
    if "\\" in p.netloc:
        raise ValueError("URL authority must not contain a backslash")
    if not p.hostname:
        raise ValueError("URL has no host")
    if len(p.hostname.removesuffix(".")) > MAX_HOSTNAME_LENGTH:
        raise ValueError(f"URL host exceeds {MAX_HOSTNAME_LENGTH} characters")
    if not all(p.hostname.removesuffix(".").split(".")):
        raise ValueError("URL has an invalid host")
    # Check raw netloc so empty userinfo ("https://@host") is caught too.
    if "@" in p.netloc:
        raise ValueError("URL must not include credentials")
    try:
        port = p.port
    except ValueError as exc:
        raise ValueError("URL has an invalid port") from exc
    if port == 0:
        raise ValueError("URL has an invalid port")
    return p

@lru_cache(maxsize=64)
def _normalize_service_url_cached(service_url: str, service_name: str, allow_insecure: bool) -> str:
    cleaned = service_url.strip()
    p = _parse_url(cleaned)
    if "%" in (p.hostname or ""):
        raise ValueError(f"Invalid {service_name} URL host")
    if p.path not in ("", "/") or any(sep in cleaned for sep in (";", "?", "#")):
        raise ValueError(f"{service_name} URL must be only a scheme and host, without path/query/fragment")
    host, scheme = _ascii_hostname(p.hostname or ""), p.scheme.lower()
    if scheme != "https":
        if not allow_insecure:
            raise ValueError(f"Refusing to use a non-HTTPS {service_name} URL (use --allow-insecure-pds only for local testing)")
        # Only exact "localhost" or a loopback IP literal avoids DNS resolution for plaintext HTTP.
        try:
            is_loopback = host.lower() == "localhost" or ipaddress.ip_address(host).is_loopback
        except ValueError:
            is_loopback = False
        if not is_loopback:
            raise ValueError(f"Insecure {service_name} URLs are limited to localhost or loopback IPs")
    # Rebuild from the checked ASCII host so e.g. "127。0。0。1" cannot diverge later.
    return f"{scheme}://{_bracketed_host(host, p.port)}"

def normalize_service_url(service_url: str, *, service_name: str, allow_insecure: bool = False) -> str:
    return _normalize_service_url_cached(service_url, service_name, bool(allow_insecure))

def _remaining_download_time(deadline: float, operation: str) -> float:
    if (rem := deadline - time.monotonic()) <= 0:
        raise DeadlineExceeded(f"{_NETWORK_TIMEOUT_SUBJECT.get()} timed out while {operation}")
    return rem

@contextmanager
def _network_deadline(timeout: float, *, subject: str) -> Iterator[float]:
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError(f"{subject} timeout must be a positive finite number")
    _check_assembly()
    outer, req = _DOWNLOAD_DEADLINE.get(), time.monotonic() + timeout
    deadline = req if outer is None else min(req, outer)
    dtok, stok = _DOWNLOAD_DEADLINE.set(deadline), _NETWORK_TIMEOUT_SUBJECT.set(subject)
    try:
        yield deadline
    finally:
        _NETWORK_TIMEOUT_SUBJECT.reset(stok)
        _DOWNLOAD_DEADLINE.reset(dtok)

def _check_assembly() -> None:
    if (stop := _ASSEMBLY_STOP.get()) is not None and stop.is_set():
        raise _AssemblyCancelled()

def _run_before_download_deadline(
    action: Callable[[], Any],
    deadline: float,
    operation: str,
    *,
    dispose_abandoned: Optional[Callable[[Any], None]] = None,
    on_abandon: Optional[Callable[[], None]] = None,
) -> Any:
    def dispose(succeeded: bool, value: Any) -> None:
        if dispose_abandoned is not None:
            try:
                dispose_abandoned(value if succeeded else None)
            except Exception:
                pass

    try:
        _check_assembly()
        _remaining_download_time(deadline, operation)
    except (DeadlineExceeded, _AssemblyCancelled):
        if on_abandon is not None:
            on_abandon()
        dispose(False, None)
        raise

    outcome: queue.Queue[tuple[bool, Any]] = queue.Queue(maxsize=1)
    state_lock = threading.Lock()
    abandoned = False
    context = copy_context()

    def abandon() -> None:
        nonlocal abandoned
        if on_abandon is not None:
            on_abandon()
        with state_lock:
            abandoned = True
            try:
                late_outcome = outcome.get_nowait()
            except queue.Empty:
                return
        dispose(*late_outcome)

    def worker() -> None:
        try:
            succeeded = True
            value = context.run(action)
        except BaseException as exc:
            succeeded = False
            value = exc
        with state_lock:
            if not abandoned:
                outcome.put_nowait((succeeded, value))
                return
        dispose(succeeded, value)

    thread = threading.Thread(target=worker, name="bsky-download-operation", daemon=True)
    try:
        thread.start()
        stop = _ASSEMBLY_STOP.get()
        while True:
            _check_assembly()
            remaining = _remaining_download_time(deadline, operation)
            wait_timeout = remaining if stop is None else min(remaining, _ASSEMBLY_WAIT_SLICE)
            try:
                succeeded, value = outcome.get(timeout=wait_timeout)
                break
            except queue.Empty:
                if stop is None or remaining <= _ASSEMBLY_WAIT_SLICE:
                    raise
    except queue.Empty as exc:
        abandon()
        raise DeadlineExceeded(f"{_NETWORK_TIMEOUT_SUBJECT.get()} timed out while {operation}") from exc
    except BaseException as exc:
        # If thread.start() failed before spawning an OS thread, keep cleanup with caller.
        if isinstance(exc, Exception) and thread.ident is None:
            raise
        abandon()
        raise

    if not succeeded:
        raise value
    return value


# === SSRF Protection & Pinned HTTPS ===

def _is_public_unicast_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    is_v6 = isinstance(address, ipaddress.IPv6Address)
    # Explicit prefixes guard special ranges classified inconsistently across Python versions.
    if any(address in net for net in (_NON_PUBLIC_IPV6_NETWORKS if is_v6 else _NON_PUBLIC_IPV4_NETWORKS)):
        return False
    if is_v6:
        if address.scope_id is not None:  # zone IDs ("%eth0") are local-interface only
            return False
        if address in _WELL_KNOWN_NAT64_NETWORK:
            # DNS64/NAT64 synthesizes public hosts into 64:ff9b::/96; judge by embedded IPv4.
            return _is_public_unicast_address(ipaddress.IPv4Address(int(address) & 0xFFFFFFFF))
    if not address.is_global or any((
        address.is_private, address.is_loopback, address.is_link_local, address.is_multicast,
        address.is_reserved, address.is_unspecified, getattr(address, "is_site_local", False),
    )):
        return False
    if is_v6 and ((int(address) >> 32) & 0xFDFFFFFF) == 0x00005EFE:  # ISATAP RFC 5214
        return _is_public_unicast_address(ipaddress.IPv4Address(int(address) & 0xFFFFFFFF))
    return True

def _resolve_public_url(url: str) -> tuple[ParseResult, str, List[str]]:
    p = _parse_url(url)
    if "%" in (p.hostname or ""):
        raise _DestinationRejected(f"Refusing to fetch {_url_for_log(url)!r}: invalid host")
    scheme = p.scheme.lower()
    port = EXTERNAL_FETCH_PORTS[scheme]
    if p.port not in (None, port):
        raise _DestinationRejected(f"Refusing to fetch port {p.port} of {_url_for_log(url)!r}: only the {scheme} default port {port} is fetched")
    try:
        host = _ascii_hostname(p.hostname or "")
    except ValueError as exc:
        raise _DestinationRejected("Invalid download host") from exc
    if host.lower().removesuffix(".") == "localhost":
        raise _DestinationRejected("Refusing to fetch non-public address for localhost")
    try:
        lit = ipaddress.ip_address(host)
    except ValueError:
        lit = None
    if lit is not None:
        if not _is_public_unicast_address(lit):
            raise _DestinationRejected(f"Refusing to fetch non-public address {lit} for host {host!r}")
        return p, host, [str(lit)]

    key, cache = host.removesuffix("."), _RESOLVED_ADDRESSES.get()
    if (cached := None if cache is None else cache.get(key)):
        return p, host, list(cached)
    if cached is not None:
        raise _DestinationRejected("Could not verify the download host")
    try:
        infos = _run_before_download_deadline(
            lambda: socket.getaddrinfo(host, port, type=socket.SOCK_STREAM), _DOWNLOAD_DEADLINE.get(), f"resolving {host!r}",
        )
    except (OSError, DeadlineExceeded) as exc:
        if cache is not None:
            cache[key] = []
        raise _DestinationRejected("Could not verify the download host") from exc

    addrs: List[str] = []
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if not _is_public_unicast_address(ip):
            raise _DestinationRejected(f"Refusing to fetch non-public address {ip} for host {host!r}")
        if (norm := str(ip)) not in addrs:
            addrs.append(norm)
    if not addrs:
        raise _DestinationRejected("No addresses available for the download host")
    addrs = _interleave_address_families(addrs)
    if cache is not None:
        cache[key] = list(addrs)
    return p, host, addrs

def _interleave_address_families(addresses: List[str]) -> List[str]:
    v6 = bool(addresses) and ":" in addresses[0]
    pri, sec = [a for a in addresses if (":" in a) == v6], [a for a in addresses if (":" in a) != v6]
    return [a for i in range(max(len(pri), len(sec))) for a in pri[i:i + 1] + sec[i:i + 1]]

def _ascii_hostname(hostname: str) -> str:
    # Enforce 253-char cap (at most one root dot) before idna.encode (CVE-2024-3651/2026-45409).
    if len(hostname.removesuffix(".")) > MAX_HOSTNAME_LENGTH:
        raise ValueError(f"Hostname exceeds {MAX_HOSTNAME_LENGTH} characters")
    try:
        return str(ipaddress.ip_address(hostname))
    except ValueError:
        pass
    # Keep already-ASCII names (e.g. CDN underscore labels) off IDNA2003/UTS46.
    if hostname.isascii():
        if not all(HOST_LABEL_REGEX.fullmatch(lbl) for lbl in hostname.removesuffix(".").split(".")):
            raise ValueError(f"Invalid hostname: {hostname!r}")
        return hostname
    try:
        return idna.encode(hostname, uts46=True).decode("ascii")
    except idna.IDNAError as exc:
        raise ValueError(f"Invalid internationalized hostname: {hostname!r}") from exc

def _pinned_url(parsed: ParseResult, address: str) -> str:
    return urlunparse(parsed._replace(netloc=_bracketed_host(address, parsed.port)))

class _PinnedSslContextPool:
    def __init__(self, max_idle: int = 2):
        self._lock, self._idle, self._max_idle = threading.Lock(), {}, max_idle

    def lease(self, ca_bundle: str) -> Any:
        with self._lock:
            if idle := self._idle.get(ca_bundle):
                return idle.pop()
        ctx = create_urllib3_context()
        ctx.load_verify_locations(ca_bundle)
        return ctx

    def give_back(self, ca_bundle: str, context: Any) -> None:
        with self._lock:
            idle = self._idle.setdefault(ca_bundle, [])
            if len(idle) < self._max_idle:
                idle.append(context)

_PINNED_SSL_CONTEXTS = _PinnedSslContextPool()

class _PinnedHTTPSAdapter(HTTPAdapter):
    # Each adapter leases its own SSLContext because urllib3 sets check_hostname=False
    # on the context when assert_hostname is used, which must not affect shared contexts.
    def __init__(self, hostname: str):
        self._hostname, self._ca_bundle = hostname, _requests_ca_bundle()
        self._ssl_context: Optional[Any] = _PINNED_SSL_CONTEXTS.lease(self._ca_bundle)
        super().__init__(pool_connections=1, pool_maxsize=1)

    def release(self) -> None:
        ctx, self._ssl_context = self._ssl_context, None
        if ctx is not None:
            _PINNED_SSL_CONTEXTS.give_back(self._ca_bundle, ctx)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs.update(ssl_context=self._ssl_context, assert_hostname=self._hostname, server_hostname=self._hostname)
        super().init_poolmanager(connections, maxsize, block, **pool_kwargs)

@contextmanager
def _streamed_response_scope(response: requests.Response, session: requests.Session) -> Iterator[_ResponseCleanup]:
    cleanup = _ResponseCleanup(response, session)
    tok = _ABANDONED_RESPONSE_CLEANUP.set(cleanup)
    try:
        yield cleanup
    finally:
        _ABANDONED_RESPONSE_CLEANUP.reset(tok)

@contextmanager
def _open_pinned_response(url: str) -> Iterator[requests.Response]:
    p, host, addrs = _resolve_public_url(url)
    deadline, attempts, scheme = _DOWNLOAD_DEADLINE.get(), addrs[:MAX_DOWNLOAD_ADDRESS_ATTEMPTS], p.scheme.lower()
    host_no_dot = host.removesuffix(".")
    host_hdr, conn_op = _bracketed_host(host_no_dot, None), f"connecting to {_url_for_log(url)!r}"
    for attempt, addr in enumerate(attempts, 1):
        session, connecting, adapter = _new_session(), _ResponseCleanup(), None
        def close_session() -> None:
            session.close()
            if adapter is not None:
                adapter.release()
        try:
            if scheme == "https":
                adapter = _PinnedHTTPSAdapter(host_no_dot)
                session.mount("https://", adapter)
            rem, left = _remaining_download_time(deadline, conn_op), len(attempts) - attempt + 1
            tmo: Any = (min(DOWNLOAD_CONNECT_ATTEMPT_SECONDS, rem / left), rem) if attempt < len(attempts) else rem
            resp = _run_before_download_deadline(
                lambda: session.get(_pinned_url(p, addr), headers={"Host": host_hdr}, timeout=tmo, stream=True, allow_redirects=False),
                deadline, conn_op, dispose_abandoned=lambda late, owned=session: _close_quietly(late, owned), on_abandon=connecting.hand_off,
            )
        except BaseException as exc:
            if not connecting.handed_off:
                close_session()
            if isinstance(exc, requests.RequestException) and not isinstance(exc, DeadlineExceeded):
                _remaining_download_time(deadline, conn_op)
                if attempt < len(attempts):
                    continue
                raise requests.RequestException(f"External download request failed for {_url_for_log(url)!r} ({type(exc).__name__})") from exc
            raise
        if attempt > 1 and (cache := _RESOLVED_ADDRESSES.get()) is not None and host_no_dot in cache:
            cache[host_no_dot] = [addr] + [ip for ip in addrs if ip != addr]
        with _streamed_response_scope(resp, session) as cleanup:
            try:
                yield resp
            finally:
                if not cleanup.handed_off:
                    resp.close()
                    close_session()
        return


# === Bounded Response Streaming & XRPC Client ===

def _urllib3_has_bounded_decoding() -> bool:
    return (m := re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", _URLLIB3_VERSION)) is not None and tuple(map(int, m.groups())) >= (2, 8, 0)

class _HtmlHead(NamedTuple):
    data: bytes
    charset: Optional[str]

def _read_response_body(resp: requests.Response, max_bytes: int, *, html_head_only: bool = False) -> bytes | _HtmlHead:
    # Unstripped to match urllib3's decoder lookup (padded values receive no decoder).
    enc = resp.headers.get("Content-Encoding", "").lower()
    if enc not in DECODABLE_CONTENT_ENCODINGS:
        raise ValueError(f"Refusing remote response with undecodable Content-Encoding {enc[:MAX_ECHOED_HEADER_CHARS]!r}")
    is_encoded = enc not in ("", "identity")
    if is_encoded and not _urllib3_has_bounded_decoding():
        raise ValueError("Refusing compressed response: urllib3 2.8.0 or newer is required for bounded decompression")
    try:
        declared: Optional[int] = int(resp.headers.get("Content-Length", ""))
    except ValueError:
        declared = None
    if declared is not None:
        if declared < 0:
            raise ValueError("Remote response declares a negative Content-Length")
        if not is_encoded and declared > max_bytes and not html_head_only:
            raise ValueError(f"Remote response declares {declared} bytes, above {max_bytes} limit")

    deadline = _DOWNLOAD_DEADLINE.get()
    def tighten() -> None:
        rem = _remaining_download_time(deadline, "reading the response body")
        if (raw := getattr(resp, "raw", None)) is not None:
            sock = getattr(getattr(getattr(getattr(raw, "_fp", None), "fp", None), "raw", None), "_sock", None) or getattr(getattr(raw, "_connection", None), "sock", None)
            if (settimeout := getattr(sock, "settimeout", None)) is not None:
                try:
                    settimeout(max(0.001, rem))
                except OSError:
                    pass

    def read_stream() -> bytes | _HtmlHead:
        head = _HeadPrefix(max_bytes) if html_head_only else None
        body = None if html_head_only else bytearray()
        tighten()
        for chunk in resp.iter_content(DOWNLOAD_CHUNK_SIZE):
            if chunk:
                if head is not None:
                    if head.feed(chunk):
                        break
                else:
                    if len(body) + len(chunk) > max_bytes:
                        raise ValueError(f"Remote response exceeds {max_bytes} bytes")
                    body.extend(chunk)
            tighten()
        return _HtmlHead(head.result(), head.meta_charset) if head is not None else bytes(body)

    cleanup = _ABANDONED_RESPONSE_CLEANUP.get()
    return _run_before_download_deadline(
        read_stream, deadline, "reading the response body",
        dispose_abandoned=lambda _: cleanup.close(), on_abandon=cleanup.hand_off,
    )

_URL_AUTHORITY_REGEX = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^/?#\\]*")

def _join_url_reference(base_url: str, reference: str) -> str:
    joined = urljoin(base_url, reference)
    end = m.end() if (m := _URL_AUTHORITY_REGEX.match(joined)) is not None else 0
    return joined[:end] + re.sub(r"[^\x00-\x1f\x21-\x7f]+", lambda m: quote(m.group()), joined[end:])

def _redirect_target(resp: requests.Response, current_url: str) -> str:
    loc = (resp.headers.get("Location") or "").strip(" \t")
    if not loc:
        raise ValueError(f"Redirect from {_url_for_log(current_url)!r} missing Location header")
    if len(loc) > MAX_URL_LENGTH:
        raise ValueError(f"Redirect target exceeds {MAX_URL_LENGTH} characters")
    try:
        loc = loc.encode("latin-1").decode("utf-8")
    except UnicodeDecodeError:
        loc = quote(loc.encode("latin-1"), safe=string.printable)
    except UnicodeEncodeError:
        pass
    return _join_url_reference(current_url, loc)

def _charset_from_content_type(content_type: Optional[str]) -> Optional[str]:
    if not content_type or len(content_type) > MAX_CONTENT_TYPE_CHARS:
        return None
    hdr = _HeaderMessage()
    hdr["Content-Type"] = content_type
    charset = hdr.get_param("charset")
    return charset.strip().strip("'") or None if isinstance(charset, str) else None

def _safe_download(
    url: str, max_bytes: int, timeout: float = 10, *,
    allowed_content_types: Optional[frozenset[str]] = None, html_head_only: bool = False,
) -> tuple[bytes | _HtmlHead, str, Optional[str]]:
    with _network_deadline(timeout, subject="External download") as deadline:
        visited, cur, redirects = set(), url, 0
        while True:
            _remaining_download_time(deadline, f"fetching {_url_for_log(cur)!r}")
            if cur in visited:
                raise ValueError(f"Redirect loop detected at {_url_for_log(cur)!r}")
            visited.add(cur)
            with _open_pinned_response(cur) as resp:
                if resp.status_code in REDIRECT_STATUS_CODES:
                    if redirects >= MAX_REDIRECTS:
                        raise ValueError(f"Too many redirects (> {MAX_REDIRECTS}) following {_url_for_log(url)!r}")
                    redirects += 1
                    target = _redirect_target(resp, cur)
                    if cur.lower().startswith("https:") and _parse_url(target).scheme.lower() != "https":
                        raise ValueError(f"Refusing HTTPS-to-HTTP redirect from {_url_for_log(cur)!r} to {_url_for_log(target)!r}")
                    cur = target
                    continue
                if not 200 <= resp.status_code < 300:
                    raise requests.RequestException(f"External download returned HTTP {resp.status_code} for {_url_for_log(cur)!r}")
                mt = resp.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
                if allowed_content_types is not None and mt and mt not in allowed_content_types:
                    raise ValueError(f"Refusing {mt[:MAX_ECHOED_HEADER_CHARS]!r} response from {_url_for_log(cur)!r}")
                # Older urllib3 buffers unbounded chunk-size lines; block here, not on API writes.
                if "chunked" in resp.headers.get("Transfer-Encoding", "").lower() and not _urllib3_has_bounded_decoding():
                    raise ValueError("Refusing chunked response: urllib3 2.8.0 or newer is required to read one safely")
                return _read_response_body(resp, max_bytes, html_head_only=html_head_only), cur, resp.headers.get("Content-Type")

@contextmanager
def _open_api_response(method: str, url: str, *, timeout: float, operation: str, **request_kwargs: Any) -> Iterator[requests.Response]:
    outer, pool, origin = _DOWNLOAD_DEADLINE.get(), _API_SESSION_POOL.get(), _session_origin(url)
    with _network_deadline(timeout, subject="API request") as deadline:
        session = pool.lease(origin) if pool is not None else _new_session()
        completed, resp, connecting, cleanup = False, None, _ResponseCleanup(), None
        req_tmo = timeout
        try:
            if outer is not None:
                req_tmo = min(timeout, _remaining_download_time(deadline, operation))
            resp = _run_before_download_deadline(
                lambda: session.request(method, url, timeout=req_tmo, allow_redirects=False, stream=True, **request_kwargs),
                deadline, operation, dispose_abandoned=lambda late: _close_quietly(late, session), on_abandon=connecting.hand_off,
            )
            with _streamed_response_scope(resp, session) as cleanup:
                yield resp
            completed = True
        finally:
            if not connecting.handed_off and not (cleanup is not None and cleanup.handed_off):
                _close_quietly(resp)
                if completed and pool is not None and getattr(resp, "_content_consumed", False):
                    pool.give_back(origin, session)
                else:
                    _close_quietly(session)

class XrpcError(requests.HTTPError):
    def __init__(self, message: str, *, response: requests.Response, error_name: Optional[str], hint: Optional[str] = None):
        super().__init__(message, response=response)
        self.error_name, self.hint = error_name, hint

_SAFE_XRPC_ERRORS = {c.lower(): c for c in (
    "AuthFactorTokenRequired", "AuthenticationRequired", "AccountTakedown", "RateLimitExceeded",
    "InvalidRequest", "InvalidToken", "ExpiredToken", "InvalidPassword", "AccountNotFound",
    "RecordNotFound", "RepoNotFound", "BlobTooLarge", "InvalidMimeType", "InvalidRecord",
    "InvalidSwap", "Forbidden", "InternalServerError", "UpstreamFailure",
)}

def _raise_for_xrpc(resp: requests.Response, method: str, *, label: Optional[str] = None, hints: Optional[Dict[str, str]] = None, verbose: bool = False) -> None:
    if 300 <= resp.status_code < 400:
        raise ValueError(f"Refusing redirect from {method} request")
    # Do not use resp.ok: it treats 1xx and 600-999 as success.
    if 200 <= resp.status_code < 300:
        return
    try:
        err_body: Optional[Dict] = _json_object(resp, "error response")
    except (ValueError, requests.RequestException):
        err_body = None
    # Only allowlisted XRPC error names are rendered (servers may echo secrets in error text).
    name = _api_error_name(err_body)
    summary = f"{label or method} failed with HTTP {resp.status_code}{f' ({name})' if name else ''}."
    if verbose:
        _warn(summary)
    raise XrpcError(summary, response=resp, error_name=name, hint=(hints or {}).get((name or "").lower()))

_JSON_PUNCTUATION = re.compile(r'\\.|["{}\[\],]')

def _decode_json(body: bytes, context: str) -> Any:
    try:
        text = body.decode("utf-8-sig")
        quoted, depth, count = False, 0, 0
        for m in _JSON_PUNCTUATION.finditer(text):
            ch = m[0]
            if ch == '"':
                quoted = not quoted
            elif not quoted:
                if ch in "[{":
                    depth += 1
                    count += 1
                elif ch == ",":
                    count += 1
                elif ch in "]}":
                    depth -= 1
                if depth > 64 or count > 16_384:
                    raise ValueError("JSON structure limit exceeded")
        return json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"{context} returned a non-JSON response or exceeded JSON limits") from exc

def _decode_json_object(body: bytes, context: str) -> Dict[str, Any]:
    if not isinstance(data := _decode_json(body, context), dict):
        raise ValueError(f"{context} returned an unexpected JSON shape")
    return data

def _json_object(resp: requests.Response, context: str) -> Dict[str, Any]:
    return _decode_json_object(_read_response_body(resp, API_RESPONSE_LIMITS.get(context, MAX_API_RESPONSE_BYTES)), context)

def _api_error_name(body: Optional[Dict]) -> Optional[str]:
    name = body.get("error") if body else None
    return _SAFE_XRPC_ERRORS.get(name.lower()) if isinstance(name, str) and name.isascii() and len(name) <= MAX_ERROR_NAME_CHARS else None

LOGIN_ERROR_HINTS = {
    "authfactortokenrequired": "This account has email two-factor authentication enabled, which the account password cannot bypass. Use an APP password instead, created at https://bsky.app/settings/app-passwords.",
    "authenticationrequired": "Check ATP_AUTH_HANDLE, and that ATP_AUTH_PASSWORD is a current, unrevoked app password from https://bsky.app/settings/app-passwords.",
    "accounttakedown": "This account has been taken down by its host.",
    "ratelimitexceeded": "The PDS is rate limiting sign-ins; wait and retry.",
}

def bsky_login_session(pds_url: str, handle: str, password: str) -> Dict:
    with _open_api_response(
        "POST", _api_url(pds_url, "com.atproto.server.createSession"), timeout=30,
        operation="waiting for createSession response headers",
        json={"identifier": handle, "password": password},
    ) as resp:
        _raise_for_xrpc(resp, "createSession", label="Login", hints=LOGIN_ERROR_HINTS)
        data = _json_object(resp, "createSession")
    access_token, did = data.get("accessJwt"), data.get("did")
    refresh_token = data.get("refreshJwt")
    if not _is_bearer_token(access_token):
        problem = "missing or malformed accessJwt"
    elif refresh_token is not None and not _is_bearer_token(refresh_token):
        problem = "malformed refreshJwt"
    elif not _is_did(did):
        problem = "missing or malformed did"
    else:
        return data
    if _is_bearer_token(refresh_token):
        bsky_logout_session(pds_url, refresh_token)
    raise ValueError(f"createSession response has a {problem}")

def bsky_logout_session(pds_url: str, refresh_token: str) -> None:
    if not _is_bearer_token(refresh_token):
        _warn("warning: could not end the login session (malformed refresh token); it will expire on its own.")
        return
    try:
        with _open_api_response(
            "POST", _api_url(pds_url, "com.atproto.server.deleteSession"), timeout=10,
            operation="waiting for deleteSession response headers",
            headers={"Authorization": "Bearer " + refresh_token},
        ) as resp:
            _raise_for_xrpc(resp, "deleteSession")
    except (requests.RequestException, ValueError) as exc:
        _warn(f"warning: could not end the login session ({exc if isinstance(exc, XrpcError) else type(exc).__name__}); it will expire on its own.")

def _warn(message: str) -> None:
    sys.stderr.write(_terminal_safe(message) + "\n")


# === Concurrency & Rich-Text Facets ===

def _run_concurrently(tasks: List[Optional[Callable[[], Any]]], *, max_workers: Optional[int] = None) -> List[Any]:
    active = [i for i, t in enumerate(tasks) if t is not None]
    if len(active) <= 1:
        return [None if t is None else t() for t in tasks]
    results: List[Any] = [None] * len(tasks)
    failures: List[Optional[BaseException]] = [None] * len(tasks)
    stop, contexts, next_idx, lock = _ASSEMBLY_STOP.get(), {i: copy_context() for i in active}, iter(active), threading.Lock()

    def run() -> None:
        while True:
            if max_workers is not None and stop is not None and stop.is_set():
                return
            with lock:
                idx = next(next_idx, None)
            if idx is None:
                return
            try:
                results[idx] = contexts[idx].run(tasks[idx])
            except BaseException as exc:
                failures[idx] = exc
                if stop is not None:
                    stop.set()

    workers, threads = len(active) if max_workers is None else max(1, min(max_workers, len(active))), []
    try:
        with lock:
            try:
                for n in range(workers):
                    t = threading.Thread(target=run, name=f"bsky-task-{n}", daemon=True)
                    t.start()
                    threads.append(t)
            except BaseException:
                next_idx = iter(())
                if stop is not None:
                    stop.set()
                raise
    finally:
        for t in threads:
            t.join()
    for failure in failures:
        if failure is not None and (stop is None or not isinstance(failure, _AssemblyCancelled)):
            raise failure
    _check_assembly()
    return results

def _byte_offsets(text: str) -> List[int]:
    if text.isascii():
        return list(range(len(text) + 1))
    offsets = [0]
    for character in text:
        offsets.append(offsets[-1] + len(character.encode("UTF-8")))
    return offsets

WORD_GLUE_CHARACTERS, ZERO_WIDTH_SPACE = frozenset("\u00ad\u200c\u200d\u2060"), "\u200b"

def _has_wordlike_boundary(text: str, index: int, step: int, blocked: str = "") -> bool:
    ch: Optional[str] = None
    while 0 <= index < len(text):
        c = text[index]
        if c in WORD_GLUE_CHARACTERS or (c != ZERO_WIDTH_SPACE and unicodedata.category(c) != "Cf"):
            ch = c
            break
        if c == ZERO_WIDTH_SPACE:
            break
        index += step
    if ch is None:
        return False
    cat = unicodedata.category(ch)
    return ch in blocked or cat[0] in "LMN" or cat == "Pc" or ch in WORD_GLUE_CHARACTERS

def parse_mentions(text: str, byte_offsets: Optional[List[int]] = None) -> List[Dict]:
    offsets = _byte_offsets(text) if byte_offsets is None else byte_offsets
    out: List[Dict] = []
    for m in MENTION_REGEX.finditer(text):
        s, e = m.span(1)
        if _has_wordlike_boundary(text, s - 1, -1, "@/=") or _has_wordlike_boundary(text, e, 1, "@"):
            continue
        handle = m.group(1)[1:].rstrip(".")
        if len(handle) <= MAX_HOSTNAME_LENGTH and HANDLE_REGEX.fullmatch(handle) is not None:
            out.append({"start": offsets[s], "end": offsets[s + 1 + len(handle)], "handle": handle})
    return out

def _is_trailing_url_punctuation(ch: str) -> bool:
    if ch in URL_CLOSING_TO_OPENING:
        return False
    return (
        ch in TRAILING_URL_PUNCTUATION
        or ch in _BIDI_FORMAT_CHARACTERS
        or (not ch.isascii() and unicodedata.category(ch) in ("Pi", "Pf", "Pe", "Po"))
    )

def _trim_url_match(url: str) -> str:
    if not url or not (_is_trailing_url_punctuation(url[-1]) or url[-1] in URL_CLOSING_TO_OPENING):
        return url
    depth, unmatched = dict.fromkeys(URL_CLOSING_TO_OPENING.values(), 0), set()
    for i, ch in enumerate(url):
        if ch in depth:
            depth[ch] += 1
        elif (op := URL_CLOSING_TO_OPENING.get(ch)) is not None:
            if depth[op]:
                depth[op] -= 1
            else:
                unmatched.add(i)
    end = len(url)
    while end and (_is_trailing_url_punctuation(url[end - 1]) or end - 1 in unmatched):
        end -= 1
    return url[:end]

def parse_urls(text: str) -> List[Dict]:
    return _scan_urls(text, _byte_offsets(text))[0]

def _scan_urls(text: str, offsets: List[int]) -> tuple[List[Dict], List[tuple[int, int]]]:
    spans, url_like = [], []
    for m in URL_REGEX.finditer(text):
        s = m.start(1)
        url_like.append((offsets[s], offsets[m.end(1)]))
        if _has_wordlike_boundary(text, s - 1, -1, "/"):
            continue
        url = _trim_url_match(m.group(1))
        if s and text[s - 1] == "'" and url.endswith("'"):
            url = _trim_url_match(url[:-1])
        try:
            _parse_url(url)
        except ValueError:
            continue
        spans.append({"start": offsets[s], "end": offsets[s + len(url)], "url": url})
    return spans, url_like

def _strip_tag_trailing_punctuation(tag: str) -> str:
    end = len(tag)
    while end and unicodedata.category(tag[end - 1]).startswith("P"):
        end -= 1
    return tag[:end]

def _valid_tag_value(tag: str) -> bool:
    if (
        HASHTAG_REGEX.fullmatch("#" + tag) is None
        or len(tag.encode("UTF-8")) > MAX_TAG_BYTES
        or any(unicodedata.category(c) in ("Cc", "Cs") for c in tag)
    ):
        return False
    if len(tag) > MAX_TAG_GRAPHEMES:
        if len(_require_regex().findall(r"\X", tag)) > MAX_TAG_GRAPHEMES:
            return False
    return any(
        not "0" <= c <= "9"
        and not unicodedata.category(c).startswith("P")
        and unicodedata.category(c) != "Cf"
        for c in tag
    )

def parse_hashtags(text: str, byte_offsets: Optional[List[int]] = None) -> List[Dict]:
    offsets = _byte_offsets(text) if byte_offsets is None else byte_offsets
    spans = [
        {"start": offsets[m.start(2)], "end": offsets[m.start(2) + len(m.group(2)) + len(tag)], "tag": tag}
        for m in HASHTAG_REGEX.finditer(text) if _valid_tag_value(tag := _strip_tag_trailing_punctuation(m.group(3)))
    ] + [
        {"start": offsets[m.start(2) - 1], "end": offsets[m.end(2)], "tag": "$" + m.group(2).upper()}
        for m in CASHTAG_REGEX.finditer(text)
    ]
    occupied: List[tuple[int, int]] = []
    return [span for span in sorted(spans, key=lambda s: s["start"]) if _reserve_span(span, occupied)]

def make_facet(match: Dict, feature: Dict) -> Dict:
    return {"index": {"byteStart": match["start"], "byteEnd": match["end"]}, "features": [feature]}

def _resolve_handle(pds_url: str, handle: str) -> Optional[str]:
    try:
        with _open_api_response(
            "GET", _api_url(pds_url, "com.atproto.identity.resolveHandle"), timeout=10,
            operation="waiting for resolveHandle response headers", params={"handle": handle},
        ) as resp:
            if not 200 <= resp.status_code < 300:
                return None
            did = _json_object(resp, "resolveHandle").get("did")
    except (requests.RequestException, ValueError):
        return None
    return did if _is_did(did) else None

def _span_insert_index(start: int, end: int, occupied: List[tuple[int, int]]) -> tuple[int, bool]:
    i = bisect_left(occupied, (start, end))
    return i, (i > 0 and occupied[i - 1][1] > start) or (i < len(occupied) and end > occupied[i][0])

def _reserve_span(span: Dict, occupied: List[tuple[int, int]]) -> bool:
    s, e = span["start"], span["end"]
    if s >= e:
        return False
    i, overlaps = _span_insert_index(s, e, occupied)
    if overlaps:
        return False
    occupied.insert(i, (s, e))
    return True

def _resolve_handle_pooled(pds_url: str, handle: str) -> Optional[str]:
    _check_assembly()
    pool = _API_SESSION_POOL.get()
    return _resolve_handle(pds_url, handle) if pool is None else pool.resolve_handle(pds_url, handle, _resolve_handle)

def _resolve_handles(pds_url: str, handles: List[str]) -> Dict[str, Optional[str]]:
    if not handles:
        return {}
    with _network_deadline(MAX_MENTION_RESOLUTION_SECONDS, subject="Mention resolution"):
        dids = _run_concurrently([lambda h=h: _resolve_handle_pooled(pds_url, h) for h in handles], max_workers=MENTION_RESOLUTION_WORKERS)
    return dict(zip(handles, dids))

def parse_facets(pds_url: str, text: str) -> List[Dict]:
    offsets = _byte_offsets(text)
    links, url_like = _scan_urls(text, offsets)
    facets = [make_facet(u, {"$type": "app.bsky.richtext.facet#link", "uri": u["url"]}) for u in links]
    occupied: List[tuple[int, int]] = []
    outside = lambda s: not _span_insert_index(s["start"], s["end"], url_like)[1]  # noqa: E731
    mentions = [m for m in parse_mentions(text, offsets) if outside(m)]
    resolved = _resolve_handles(pds_url, list(dict.fromkeys(m["handle"].lower() for m in mentions)))
    if unresolved := [h for h, d in resolved.items() if d is None]:
        more = f" and {len(unresolved) - 5} more" if len(unresolved) > 5 else ""
        _warn(f"warning: could not resolve {', '.join(f'@{h}' for h in unresolved[:5])}{more}; posting as plain text without a mention link.")
    for m in mentions:
        if (did := resolved[m["handle"].lower()]) and _reserve_span(m, occupied):
            facets.append(make_facet(m, {"$type": "app.bsky.richtext.facet#mention", "did": did}))
    facets.extend(
        make_facet(h, {"$type": "app.bsky.richtext.facet#tag", "tag": h["tag"]})
        for h in parse_hashtags(text, offsets) if outside(h) and _reserve_span(h, occupied)
    )
    return sorted(facets, key=lambda f: f["index"]["byteStart"])


# === AT URI & Record Validation ===

def _validate_at_identifier(identifier: str) -> None:
    if not (_is_did(identifier) or (identifier == identifier.lower() and len(identifier) <= MAX_HOSTNAME_LENGTH and HANDLE_REGEX.fullmatch(identifier))):
        raise ValueError("AT URI authority must be a normalized DID or handle")

def _truncate_for_error(text: str) -> str:
    return text if len(text) <= MAX_ERROR_DETAIL_CHARS else _grapheme_safe_prefix(text, MAX_ERROR_DETAIL_CHARS) + "…"

def _at_uri_for_error(uri: str) -> str:
    body = uri[5:] if uri.startswith("at://") else uri
    for sep in ("?", "#"):
        if sep in body:
            body = f"{body.split(sep, 1)[0]}{sep}…"
            break
    auth, slash, rest = body.partition("/")
    if "@" in auth:
        body = f"{auth.rsplit('@', 1)[1]}/{rest}" if slash else auth.rsplit("@", 1)[1]
    return _truncate_for_error(f"at://{body}" if uri.startswith("at://") else body)

def _validate_nsid(nsid: str) -> None:
    auth, sep, _ = nsid.rpartition(".")
    if not sep or len(nsid) > 317 or len(auth) > MAX_HOSTNAME_LENGTH or NSID_REGEX.fullmatch(nsid) is None:
        raise ValueError(f"Invalid NSID in AT URI: {_truncate_for_error(nsid)!r}")

def _validate_record_key(record_key: str) -> None:
    if record_key in (".", "..") or RECORD_KEY_REGEX.fullmatch(record_key) is None:
        raise ValueError(f"Invalid record key in AT URI: {_truncate_for_error(record_key)!r}")

def parse_uri(uri: str) -> Dict:
    if not isinstance(uri, str) or not uri:
        raise ValueError("Invalid URI format")
    if len(uri) > MAX_URL_LENGTH:
        raise ValueError(f"URI exceeds {MAX_URL_LENGTH} characters")
    if URL_FORBIDDEN_CHARACTER_REGEX.search(uri):
        raise ValueError("Invalid URI format")
    try:
        p = urlparse(uri)
    except ValueError as exc:
        raise ValueError(f"Invalid URI format: {_url_for_log(uri)}") from exc
    scheme = p.scheme.lower()
    if scheme == "at":
        if not uri.isascii():
            raise ValueError("AT URI must contain only ASCII characters")
        if not uri.startswith("at://"):
            raise ValueError("AT URI must use the normalized lowercase at:// scheme")
        if p.query or p.fragment or p.params or not p.netloc or "@" in p.netloc:
            raise ValueError(f"Invalid AT URI format: {_at_uri_for_error(uri)}")
        parts = p.path.split("/")
        if len(parts) != 3 or parts[0] or not all(parts[1:]):
            raise ValueError(f"Invalid AT URI path: {_at_uri_for_error(uri)}")
        repo, collection, rkey = p.netloc, parts[1], parts[2]
        _validate_at_identifier(repo)
        _validate_nsid(collection)
        _validate_record_key(rkey)
        if uri != f"at://{repo}/{collection}/{rkey}":
            raise ValueError(f"Invalid AT URI format: {_at_uri_for_error(uri)}")
        return {"repo": repo, "collection": collection, "rkey": rkey}
    if scheme == "https" and p.hostname == "bsky.app":
        try:
            port = p.port
        except ValueError as exc:
            raise ValueError(f"Invalid Bluesky URL format: {_url_for_log(uri)}") from exc
        before_q, parts = uri.split("?", 1)[0].split("#", 1)[0], tuple(x for x in p.path.split("/") if x)
        if (
            "@" in p.netloc or port not in (None, 443) or ";" in before_q or "//" in p.path
            or not p.path or p.path.endswith("/") or len(parts) != 4 or parts[0] != "profile" or not parts[1].isascii()
        ):
            raise ValueError(f"Invalid Bluesky URL format: {_url_for_log(uri)}")
        _, repo, collection, rkey = parts
        if not repo.lower().startswith("did:"):
            repo = repo.lower()
        if (mapped := BSKY_APP_COLLECTIONS.get(collection)) is None:
            raise ValueError(f"Unsupported Bluesky record path (expected post, lists or feed): {_url_for_log(uri)}")
        _validate_at_identifier(repo)
        try:
            _validate_record_key(rkey)
        except ValueError:
            raise ValueError(f"Invalid record key in Bluesky URL: {_url_for_log(uri)}") from None
        return {"repo": repo, "collection": mapped, "rkey": rkey}
    raise ValueError(f"Unhandled URI format: {_url_for_log(uri)}")

def _require_did_at_uri(uri: Any, context: str) -> Dict:
    parts = parse_uri(uri)
    if not uri.startswith("at://") or not _is_did(parts["repo"]):
        raise ValueError(f"{context} is not an at:// URI that names its repository by DID")
    return parts

def _did_addressed_uri(pds_url: str, uri: str) -> str:
    parts = parse_uri(uri)
    repo = parts["repo"]
    if not _is_did(repo):
        if (did := _resolve_handle_pooled(pds_url, repo)) is None:
            raise ValueError(f"Could not resolve @{_terminal_safe(repo)} through the PDS")
        repo = did
    return f"at://{repo}/{parts['collection']}/{parts['rkey']}"

def _validated_record_response(data: Dict, requested: Dict, context: str) -> Dict:
    try:
        ref = record_ref(data)
    except _MissingRecordFields as exc:
        raise ValueError(f"{context} response is missing uri or cid") from exc
    except ValueError as exc:
        raise ValueError(f"{context} response contains an invalid record reference") from exc
    if ref["uri"] != f"at://{requested['repo']}/{requested['collection']}/{requested['rkey']}":
        raise ValueError(f"{context} returned a different record than was requested")
    return ref

def _fetch_record_uncached(record_service_url: str, requested: Dict[str, str]) -> Dict:
    with _open_api_response(
        "GET", _api_url(record_service_url, "com.atproto.repo.getRecord"), timeout=10,
        operation="waiting for getRecord response headers", params=requested,
    ) as resp:
        _raise_for_xrpc(resp, "getRecord")
        data = _json_object(resp, "getRecord")
    _validated_record_response(data, requested, "getRecord")
    return data

def _get_record_by_parts(record_service_url: str, requested: Dict[str, str]) -> Dict:
    if (pool := _API_SESSION_POOL.get()) is None:
        return _fetch_record_uncached(record_service_url, requested)
    canonical = f"at://{requested['repo']}/{requested['collection']}/{requested['rkey']}"
    def fetch(svc: str, _uri: str) -> Dict:
        record = _fetch_record_uncached(svc, requested)
        if _ASSEMBLY_STOP.get() is None:
            return record
        result: Dict[str, Any] = {"uri": record["uri"], "cid": record["cid"]}
        if isinstance(value := record.get("value"), dict):
            brief: Dict[str, Any] = {"$type": "app.bsky.feed.post"} if value.get("$type") == "app.bsky.feed.post" else {}
            if (reply := value.get("reply")) is not None:
                root = reply.get("root") if isinstance(reply, dict) else None
                brief["reply"] = {"root": {k: root[k] for k in ("uri", "cid") if isinstance(root.get(k), str)}} if isinstance(root, dict) else {}
            result["value"] = brief
        return result
    return pool.get_record(record_service_url, canonical, fetch)

def get_record(record_service_url: str, uri: str) -> Dict:
    return _get_record_by_parts(record_service_url, _require_did_at_uri(uri, "getRecord target"))

def _base32_cid(raw_cid: bytes) -> str:
    return "b" + base64.b32encode(raw_cid).decode("ASCII").lower().rstrip("=")

def _is_valid_sha256_cidv1(cid: Any, prefix: bytes) -> bool:
    if not isinstance(cid, str) or re.fullmatch(r"b[a-z2-7]{58}", cid) is None:
        return False
    raw = base64.b32decode(cid[1:].upper() + "======")
    return raw[:4] == prefix and _base32_cid(raw) == cid

def _is_valid_record_cid(cid: str) -> bool:
    return _is_valid_sha256_cidv1(cid, b"\x01\x71\x12\x20")

def _is_valid_blob_cid(cid: Any) -> bool:
    return _is_valid_sha256_cidv1(cid, b"\x01\x55\x12\x20")

def _checked_record_cid(cid: str) -> str:
    if not _is_valid_record_cid(cid):
        raise ValueError("Record CID is not a blessed DAG-CBOR SHA-256 CID")
    return cid

def record_ref(record: Dict) -> Dict:
    uri, cid = record.get("uri"), record.get("cid")
    if not isinstance(uri, str) or not isinstance(cid, str):
        raise _MissingRecordFields("Record is missing uri or cid")
    _require_did_at_uri(uri, "Record URI")
    return {"uri": uri, "cid": _checked_record_cid(cid)}

def _require_post_collection(parts: Dict, context: str) -> Dict:
    if parts["collection"] != "app.bsky.feed.post":
        raise ValueError(f"{context} must reference an app.bsky.feed.post record")
    return parts

def _require_post_record(record: Dict, context: str) -> Dict:
    if not isinstance(val := record.get("value"), dict) or val.get("$type") != "app.bsky.feed.post":
        raise ValueError(f"{context} is not an app.bsky.feed.post record")
    return val

def _reply_root_ref(record_service_url: str, parent_reply: Dict) -> Dict:
    root_ref = parent_reply.get("root")
    if not isinstance(root_ref, dict) or not isinstance(root_ref.get("uri"), str):
        raise ValueError("Parent reply reference is missing root.uri")
    uri = root_ref["uri"]
    _require_post_collection(_require_did_at_uri(uri, "Reply root"), "Reply root")
    if not isinstance(cid := root_ref.get("cid"), str):
        root_rec = get_record(record_service_url, uri)
        _require_post_record(root_rec, "Reply root")
        cid = root_rec["cid"]
    return {"uri": uri, "cid": _checked_record_cid(cid)}

def get_reply_refs(record_service_url: str, parent_uri: str) -> Dict:
    parent = _get_record_by_parts(record_service_url, _require_post_collection(_require_did_at_uri(parent_uri, "getRecord target"), "Reply parent"))
    parent_ref = {"uri": parent["uri"], "cid": parent["cid"]}
    parent_reply = _require_post_record(parent, "Reply parent").get("reply")
    if parent_reply is None:
        root = parent_ref
    elif isinstance(parent_reply, dict):
        root = _reply_root_ref(record_service_url, parent_reply)
    else:
        raise ValueError("Parent reply reference has an unexpected shape")
    return {"root": root, "parent": parent_ref}


# === Image Preflight, Isolated Worker & Blob Upload ===

_DIMENSION_CHECK_SOURCE = r'''def _validate_image_dimensions(width: int, height: int) -> None:
    if width <= 0 or height <= 0:
        raise ValueError(f"Image has invalid dimensions: {width}x{height}")
    if width > MAX_IMAGE_DIMENSION or height > MAX_IMAGE_DIMENSION:
        raise ValueError(f"Image dimensions exceed {MAX_IMAGE_DIMENSION}px limit: {width}x{height}")
    if (pixels := width * height) > MAX_IMAGE_PIXELS:
        raise ValueError(f"Image has too many pixels ({pixels:,}; limit is {MAX_IMAGE_PIXELS:,})")
'''
exec(_DIMENSION_CHECK_SOURCE)

def _preflight_webp_dimensions(img_bytes: bytes) -> None:
    if len(img_bytes) < 20:
        raise ValueError("Truncated WebP container")
    end = int.from_bytes(img_bytes[4:8], "little") + 8
    if not 20 <= end <= len(img_bytes):
        raise ValueError("Invalid WebP container length")
    pos, first, canvas_px, anmf, unpack = 12, True, 0, 0, struct.Struct("<4sI").unpack_from
    while pos < end:
        if end - pos < 8:
            raise ValueError("Truncated WebP chunk header")
        ctype, csize = unpack(img_bytes, pos)
        pay, nxt = pos + 8, pos + 8 + csize + (csize & 1)
        if nxt > end:
            raise ValueError("Truncated WebP chunk")
        if first:
            if ctype == b"VP8X" and csize == 10:
                w, h = 1 + int.from_bytes(img_bytes[pay + 4:pay + 7], "little"), 1 + int.from_bytes(img_bytes[pay + 7:pay + 10], "little")
            elif ctype == b"VP8 " and csize >= 10:
                if img_bytes[pay + 3:pay + 6] != b"\x9d\x01\x2a":
                    raise ValueError("Invalid WebP frame header")
                w, h = int.from_bytes(img_bytes[pay + 6:pay + 8], "little") & 0x3FFF, int.from_bytes(img_bytes[pay + 8:pay + 10], "little") & 0x3FFF
            elif ctype == b"VP8L" and csize >= 5 and img_bytes[pay] == 0x2F:
                packed = int.from_bytes(img_bytes[pay + 1:pay + 5], "little")
                w, h = 1 + (packed & 0x3FFF), 1 + ((packed >> 14) & 0x3FFF)
            else:
                raise ValueError("WebP container has no valid initial image header")
            _validate_image_dimensions(w, h)
            canvas_px, first = w * h, False
        elif ctype == b"VP8X":
            raise ValueError("WebP container has a misplaced canvas header")
        elif ctype == b"ANMF":
            anmf += 1
            if anmf > MAX_IMAGE_FRAMES:
                raise ValueError(f"Image exceeds the {MAX_IMAGE_FRAMES}-frame limit")
            if canvas_px * anmf > MAX_IMAGE_DECODED_PIXELS:
                raise ValueError("Image exceeds the total decoded-pixel limit")
        pos = nxt

def _preflight_png(img_bytes: bytes) -> None:
    end = len(img_bytes)
    if end < 33 or img_bytes[12:16] != b"IHDR" or int.from_bytes(img_bytes[8:12], "big") != 13:
        return
    w, h = int.from_bytes(img_bytes[16:20], "big"), int.from_bytes(img_bytes[20:24], "big")
    _validate_image_dimensions(w, h)
    pos, unpack = 33, struct.Struct(">I4s").unpack_from
    while pos + 12 <= end:
        clen, ctype = unpack(img_bytes, pos)
        if (nxt := pos + 12 + clen) > end:
            return
        if ctype == b"acTL" and clen == 8:
            frames = int.from_bytes(img_bytes[pos + 8:pos + 12], "big")
            if frames > MAX_IMAGE_FRAMES:
                raise ValueError(f"Image exceeds the {MAX_IMAGE_FRAMES}-frame limit")
            if frames > 0 and w * h * frames > MAX_IMAGE_DECODED_PIXELS:
                raise ValueError("Image exceeds the total decoded-pixel limit")
            return
        if ctype in (b"IDAT", b"IEND"):
            return
        pos = nxt

def _gif_image_count_exceeds(img_bytes: bytes, limit: int) -> bool:
    end = len(img_bytes)
    if end < 13:
        return False
    pos, images = 13 + (3 << ((img_bytes[10] & 7) + 1) if img_bytes[10] & 0x80 else 0), 0
    while pos < end:
        intro = img_bytes[pos]
        if intro == 0x21:
            pos += 2
        elif intro == 0x2C:
            if pos + 10 > end:
                return False
            pos += 11 + (3 << ((img_bytes[pos + 9] & 7) + 1) if img_bytes[pos + 9] & 0x80 else 0)
        else:
            return False
        while pos < end:
            size = img_bytes[pos]
            pos += 1 + size
            if size == 0:
                break
        else:
            return False
        if intro == 0x2C:
            images += 1
            if images > limit:
                return True
    return False

def _preflight_image(img_bytes: bytes) -> str:
    if not img_bytes or len(img_bytes) > MAX_IMAGE_SIZE_BYTES:
        raise ValueError(f"Image must contain 1 to {MAX_IMAGE_SIZE_BYTES:,} bytes")
    if img_bytes.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if img_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        _preflight_png(img_bytes)
        return "PNG"
    if img_bytes.startswith((b"GIF87a", b"GIF89a")):
        if _gif_image_count_exceeds(img_bytes, MAX_IMAGE_FRAMES):
            raise ValueError(f"Image exceeds the {MAX_IMAGE_FRAMES}-frame limit")
        return "GIF"
    if img_bytes[:4] == b"RIFF" and img_bytes[8:12] == b"WEBP":
        _preflight_webp_dimensions(img_bytes)
        return "WEBP"
    raise ValueError("Unsupported or invalid image format; expected JPEG, PNG, GIF, or WebP")

_IMAGE_DECODER_SOURCE = r'''def _inspect_image_decoded(img_bytes: bytes, *, image_format: str) -> Dict[str, Any]:
    from PIL import Image, ImageFile
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    importlib.import_module(IMAGE_FORMAT_PLUGINS[image_format])
    if image_format not in Image.OPEN:
        raise ValueError(f"This Pillow build cannot decode {image_format} images")
    with warnings.catch_warnings():
        warnings.simplefilter("error", Image.DecompressionBombWarning)
        img = Image.open(io.BytesIO(img_bytes), formats=[image_format])
        if type(img).verify is not ImageFile.ImageFile.verify:
            with img:
                _validate_image_dimensions(*img.size)
                img.verify()
            del img
            img = Image.open(io.BytesIO(img_bytes), formats=[image_format])
        with img:
            width, height = img.size
            _validate_image_dimensions(width, height)
            frames = 1 if image_format == "JPEG" else getattr(img, "n_frames", 1)
            if frames > MAX_IMAGE_FRAMES:
                raise ValueError(f"Image exceeds the {MAX_IMAGE_FRAMES}-frame limit")
            if width * height * frames > MAX_IMAGE_DECODED_PIXELS:
                raise ValueError("Image exceeds the total decoded-pixel limit")
            decoded_pixels, orientation = 0, 1
            for frame in range(frames):
                img.seek(frame)
                _validate_image_dimensions(*img.size)
                decoded_pixels += img.width * img.height
                if decoded_pixels > MAX_IMAGE_DECODED_PIXELS:
                    raise ValueError("Image exceeds the total decoded-pixel limit")
                img.load()
                if frame == 0:
                    orientation = img.getexif().get(274, 1)
    if orientation in (5, 6, 7, 8):
        width, height = height, width
    return {"width": width, "height": height, "mimetype": IMAGE_FORMAT_MIMETYPES[image_format]}
def _read_image_batch(stream: Any) -> Iterator[bytes]:
    count = 0
    while header := stream.read(4):
        if len(header) < 4 or count >= MAX_IMAGES_PER_POST or (size := int.from_bytes(header, "big")) > MAX_IMAGE_SIZE_BYTES:
            raise ValueError("Malformed image batch")
        image = stream.read(size)
        if len(image) < size:
            raise ValueError("Malformed image batch")
        count += 1
        yield image
        del image
    if count == 0:
        raise ValueError("Empty image batch")
def _worker_error_text(exc: Exception) -> str:
    return f"{type(exc).__name__}: {str(exc)[:300]}"
def _image_worker_main() -> None:
    try:
        if sys.argv[5:] == ["remote"]:
            import PIL
            if getattr(PIL, "__version__", None) != REMOTE_PILLOW_VERSION:
                raise ValueError("Remote thumbnails require Pillow " + REMOTE_PILLOW_VERSION)
        results, formats = [], iter(_IMAGE_FORMATS)
        for img_bytes in _read_image_batch(sys.stdin.buffer):
            try:
                results.append({"image": _inspect_image_decoded(img_bytes, image_format=next(formats))})
            except Exception as exc:
                results.append({"error": _worker_error_text(exc)})
                break
            del img_bytes
        reply: Dict[str, Any] = {"results": results}
    except Exception as exc:
        reply = {"error": _worker_error_text(exc)}
    sys.stdout.buffer.write(json.dumps(reply, ensure_ascii=True).encode("ascii"))
'''

_IMAGE_WORKER_LIMITS = """\
def _apply_worker_limits(resource, platform, requested_limits):
    for name, requested in requested_limits:
        if not hasattr(resource, name) or (name == "RLIMIT_AS" and platform == "darwin"):
            continue
        kind, limit = getattr(resource, name), requested
        for cur in resource.getrlimit(kind):
            if cur != resource.RLIM_INFINITY:
                limit = min(limit, cur)
        resource.setrlimit(kind, (limit, limit))
"""

_IMAGE_WORKER_PRELUDE_MAIN = """\
import sys
try:
    import resource
except ImportError:
    resource = None
if resource is not None:
    _apply_worker_limits(resource, sys.platform, (
        ("RLIMIT_AS", int(sys.argv[1])), ("RLIMIT_CPU", int(sys.argv[2])),
        ("RLIMIT_FSIZE", int(sys.argv[3])), ("RLIMIT_CORE", 0), ("RLIMIT_NOFILE", 64),
    ))
import json
sys.path[:] = json.loads(sys.argv[4])
"""

_IMAGE_WORKER_CONSTANTS = (
    "MAX_IMAGE_SIZE_BYTES", "MAX_IMAGE_PIXELS", "MAX_IMAGE_DIMENSION", "MAX_IMAGE_FRAMES",
    "MAX_IMAGE_DECODED_PIXELS", "MAX_IMAGES_PER_POST", "IMAGE_FORMAT_MIMETYPES",
    "IMAGE_FORMAT_PLUGINS", "REMOTE_PILLOW_VERSION",
)

def _image_worker_body(preflighted_formats: List[str]) -> str:
    return "\n".join([
        "import importlib, io, json, sys, warnings",
        *[f"{name} = {globals()[name]!r}" for name in _IMAGE_WORKER_CONSTANTS],
        f"_IMAGE_FORMATS = {preflighted_formats!r}",
        _DIMENSION_CHECK_SOURCE + _IMAGE_DECODER_SOURCE + "_image_worker_main()\n",
    ])

def _image_worker_program(body: str) -> str:
    return "from __future__ import annotations\n" + _IMAGE_WORKER_LIMITS + _IMAGE_WORKER_PRELUDE_MAIN + body

def _validated_worker_image(info: Any) -> Dict[str, Any]:
    if not isinstance(info, dict) or type(info.get("width")) is not int or type(info.get("height")) is not int:
        raise ValueError("Image decoder returned invalid dimensions")
    _validate_image_dimensions(info["width"], info["height"])
    if info.get("mimetype") not in IMAGE_FORMAT_MIMETYPES.values():
        raise ValueError("Image decoder returned an invalid MIME type")
    return info

def _worker_import_paths() -> List[str]:
    excluded: set[Path] = set()
    try:
        cwd: Optional[Path] = Path.cwd().resolve()
        excluded.add(cwd)
    except OSError:
        cwd = None
    if isinstance(sf := globals().get("__file__"), str) and sf:
        try:
            excluded.add(Path(sf).resolve().parent)
        except OSError:
            pass
    paths: List[str] = []
    for entry in sys.path:
        if entry and (cwd is not None or Path(entry).is_absolute()):
            try:
                if (resolved := Path(entry).resolve()) not in excluded:
                    paths.append(str(resolved))
            except OSError:
                pass
    return paths

def _wait_for_image_worker(proc: Any, budget: float) -> int:
    deadline, stop = time.monotonic() + budget, _ASSEMBLY_STOP.get()
    if hasattr(os, "pidfd_open") and getattr(proc, "pid", None) is not None:
        import select
        try:
            fd = os.pidfd_open(proc.pid)
            try:
                poller = select.poll()
                poller.register(fd, select.POLLIN)
                while True:
                    _check_assembly()
                    rem = deadline - time.monotonic()
                    if rem <= 0 or poller.poll(math.ceil((min(rem, _ASSEMBLY_WAIT_SLICE) if stop is not None else rem) * 1000)):
                        break
            finally:
                os.close(fd)
        except OSError:
            pass
    if stop is not None:
        import subprocess
        while deadline - time.monotonic() > _ASSEMBLY_WAIT_SLICE:
            _check_assembly()
            try:
                return proc.wait(timeout=_ASSEMBLY_WAIT_SLICE)
            except subprocess.TimeoutExpired:
                continue
    return proc.wait(timeout=max(0.0, deadline - time.monotonic()))

def _stream_images_to_worker_process(
    command: List[str], images: List[bytes], *, reply: Any, environment: Dict[str, str], worker_dir: str, budget: float,
) -> int:
    import subprocess
    _check_assembly()
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=reply, stderr=subprocess.DEVNULL, env=environment, cwd=worker_dir) as proc:
        pipe, proc.stdin = proc.stdin, None
        def feed() -> None:
            try:
                for image in images:
                    pipe.write(len(image).to_bytes(4, "big"))
                    pipe.write(image)
            except OSError:
                pass
            finally:
                _close_quietly(pipe)
        feeder, started = threading.Thread(target=feed, name="bsky-image-feeder", daemon=True), False
        try:
            try:
                feeder.start()
                started = True
            except RuntimeError as exc:
                raise ValueError("Could not start bounded image validation") from exc
            rc = _wait_for_image_worker(proc, budget)
        except subprocess.TimeoutExpired as exc:
            proc.kill()
            proc.wait()
            if started:
                feeder.join(timeout=1.0)
            raise ValueError("Image validation exceeded its time limit") from exc
        except BaseException:
            if not started:
                _close_quietly(pipe)
            proc.kill()
            proc.wait()
            raise
        feeder.join(timeout=1.0)
        return rc

def _inspect_images_in_worker(
    images: List[bytes],
    *,
    preflighted_formats: List[str],
    remote: bool = False,
) -> List[Dict[str, Any]]:
    budget = MAX_IMAGE_WORKER_STARTUP_SECONDS + MAX_IMAGE_DECODE_SECONDS * len(images)
    worker_program = _image_worker_program(_image_worker_body(preflighted_formats))
    command = [
        sys.executable, "-I", "-S", "-B", "-c", worker_program,
        str(MAX_IMAGE_WORKER_MEMORY_BYTES),
        str(max(1, math.ceil(budget))),
        str(MAX_IMAGE_WORKER_REPLY_BYTES),
        json.dumps(_worker_import_paths()),
    ]
    if remote:
        command.append("remote")
    environment = {
        key: os.environ[key]
        for key in ("PATH", "SYSTEMROOT", "WINDIR", "LANG", "LC_ALL")
        if key in os.environ
    }
    with tempfile.TemporaryDirectory() as worker_dir, tempfile.TemporaryFile() as reply:
        try:
            returncode = _stream_images_to_worker_process(
                command, images, reply=reply, environment=environment,
                worker_dir=worker_dir, budget=budget,
            )
        except OSError as exc:
            raise ValueError("Could not start bounded image validation") from exc
        if returncode != 0:
            raise ValueError("Image decoder failed or exceeded its resource limits")
        reply.seek(0)
        encoded = reply.read(MAX_IMAGE_WORKER_REPLY_BYTES + 1)

    if len(encoded) > MAX_IMAGE_WORKER_REPLY_BYTES:
        raise ValueError("Image decoder returned an oversized result")
    result = _decode_json_object(encoded, "Image decoder")
    if isinstance(result.get("error"), str):
        raise ValueError(_terminal_safe(result["error"][:MAX_WORKER_ERROR_CHARS]))
    entries = result.get("results")
    if not isinstance(entries, list) or not 1 <= len(entries) <= len(images):
        raise ValueError("Image decoder returned an invalid result")

    validated: List[Dict[str, Any]] = []
    for entry in entries:
        if isinstance(entry, dict) and isinstance(entry.get("error"), str):
            validated.append({"error": _terminal_safe(entry["error"][:MAX_WORKER_ERROR_CHARS])})
            return validated
        raw_image = entry.get("image") if isinstance(entry, dict) else None
        validated.append({"image": _validated_worker_image(raw_image)})
    if len(validated) != len(images):
        raise ValueError("Image decoder returned an incomplete result")
    return validated

def inspect_images(images: List[tuple[bytes, str]], *, remote: bool = False) -> List[Dict[str, Any]]:
    """Validate (bytes, source) pairs; the sources only label errors."""
    if not images:
        return []
    preflighted_formats: List[str] = []
    for img_bytes, source in images:
        try:
            preflighted_formats.append(_preflight_image(img_bytes))
        except ValueError as exc:
            raise ValueError(f"Invalid image {source!r}: {exc}") from exc
    try:
        results = _inspect_images_in_worker(
            [img_bytes for img_bytes, _ in images],
            preflighted_formats=preflighted_formats, remote=remote,
        )
    except (OSError, ValueError) as exc:
        noun = "image" if len(images) == 1 else "images"
        sources = ", ".join(repr(source) for _, source in images)
        raise ValueError(f"Invalid {noun} {sources}: {exc}") from exc
    infos: List[Dict[str, Any]] = []
    for (_, source), result in zip(images, results):
        if "error" in result:
            raise ValueError(f"Invalid image {source!r}: {result['error']}")
        infos.append(result["image"])
    return infos

def inspect_image(img_bytes: bytes, source: str, *, remote: bool = False) -> Dict[str, Any]:
    return inspect_images([(img_bytes, source)], remote=remote)[0]

def _upload_timeout(size: int) -> float:
    return UPLOAD_BASE_TIMEOUT_SECONDS + size / UPLOAD_MIN_BYTES_PER_SECOND

def upload_file(pds_url: str, access_token: str, img_bytes: bytes, mimetype: str, *, concurrent_bytes: Optional[int] = None) -> Dict:
    _check_assembly()
    if not _is_bearer_token(access_token):
        raise ValueError("Invalid access token")
    if mimetype not in IMAGE_FORMAT_MIMETYPES.values():
        raise ValueError(f"Unsupported image MIME type: {mimetype!r}")
    if not img_bytes or len(img_bytes) > MAX_IMAGE_SIZE_BYTES:
        raise ValueError(f"Image must contain 1 to {MAX_IMAGE_SIZE_BYTES:,} bytes")
    with _open_api_response(
        "POST", _api_url(pds_url, "com.atproto.repo.uploadBlob"),
        timeout=_upload_timeout(len(img_bytes) if concurrent_bytes is None else concurrent_bytes),
        operation="waiting for uploadBlob response headers",
        headers={"Content-Type": mimetype, "Authorization": "Bearer " + access_token}, data=img_bytes,
    ) as resp:
        _raise_for_xrpc(resp, "uploadBlob")
        blob = _json_object(resp, "uploadBlob").get("blob")
    if not isinstance(blob, dict):
        raise ValueError("uploadBlob response is missing blob")
    expected, ref = _raw_blob_cid(img_bytes), blob.get("ref")
    if (
        blob.get("$type") != "blob" or not isinstance(ref, dict) or ref.get("$link") != expected
        or blob.get("mimeType") != mimetype or type(blob.get("size")) is not int or blob["size"] != len(img_bytes)
    ):
        raise ValueError("uploadBlob response does not describe the uploaded bytes")
    return {"$type": "blob", "ref": {"$link": expected}, "mimeType": mimetype, "size": len(img_bytes)}

def _raw_blob_cid(data: bytes) -> str:
    return _base32_cid(b"\x01\x55\x12\x20" + hashlib.sha256(data).digest())

def _read_image_file(path: Path) -> bytes:
    flags = os.O_RDONLY
    for name in ("O_BINARY", "O_CLOEXEC", "O_NONBLOCK", "O_NOFOLLOW", "O_NOCTTY"):
        flags |= getattr(os, name, 0)
    have_nofollow, pre_info, fd = hasattr(os, "O_NOFOLLOW"), None, -1
    try:
        if not have_nofollow:
            pre_info = os.lstat(path)
            if stat.S_ISLNK(pre_info.st_mode):
                raise ValueError(f"Image path must not be a symbolic link: {path}")
            if not stat.S_ISREG(pre_info.st_mode):
                raise ValueError(f"Image path is not a regular file: {path}")
        fd = os.open(path, flags)
        info = os.fstat(fd)
        if pre_info is not None and (info.st_dev, info.st_ino) != (pre_info.st_dev, pre_info.st_ino):
            raise ValueError(f"Image path changed while opening: {path}")
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"Image path is not a regular file: {path}")
        if flags & getattr(os, "O_NONBLOCK", 0):
            # O_NONBLOCK only prevents open() hanging on a FIFO; restore blocking before read().
            os.set_blocking(fd, True)
        if info.st_size > MAX_IMAGE_SIZE_BYTES:
            raise ValueError(f"Image file size too large. {MAX_IMAGE_SIZE_BYTES:,} bytes maximum.")
        fh, fd = os.fdopen(fd, "rb"), -1
        with fh:
            img_bytes = fh.read(MAX_IMAGE_SIZE_BYTES + 1)
    except OSError as exc:
        if have_nofollow and exc.errno == errno.ELOOP:
            raise ValueError(f"Image path must not be a symbolic link: {path}") from exc
        raise ValueError(f"Could not read image file {path!s}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)
    if len(img_bytes) > MAX_IMAGE_SIZE_BYTES:
        raise ValueError(f"Image file size too large. {MAX_IMAGE_SIZE_BYTES:,} bytes maximum.")
    return img_bytes

PreparedImage = tuple[bytes, Dict[str, Any], str]

def prepare_images(image_paths: List[str], alt_texts: Optional[List[str]] = None) -> List[PreparedImage]:
    _validate_image_inputs(image_paths, alt_texts)
    return _prepare_validated_images(image_paths, alt_texts)

def _prepare_validated_images(image_paths: List[str], alt_texts: Optional[List[str]]) -> List[PreparedImage]:
    return _inspect_snapshots(((_read_image_file(Path(p)), p) for p in image_paths), alt_texts)

def _inspect_snapshots(snapshots: Iterator[tuple[bytes, str]], alt_texts: Optional[List[str]]) -> List[PreparedImage]:
    indices, unique, order = {}, [], []
    for data, path in snapshots:
        idx = indices.setdefault(data, len(unique))
        if idx == len(unique):
            unique.append((data, path))
        order.append(idx)
        del data
    infos = inspect_images(unique)
    return [(unique[i][0], infos[i].copy(), alt_texts[pos] if alt_texts else "") for pos, i in enumerate(order)]

def _check_prepared_images(args: argparse.Namespace) -> List[PreparedImage]:
    supplied = args.prepared_images
    if not isinstance(supplied, (list, tuple)) or not args.image or len(supplied) != len(args.image):
        raise ValueError("Prepared image count must match --image count.")
    snapshots, metadata, descriptions = [], [], []
    for path, entry in zip(args.image, supplied, strict=True):
        if not isinstance(entry, (list, tuple)) or len(entry) != 3:
            raise ValueError("Invalid prepared image entry.")
        data, info, alt = entry
        if not isinstance(data, bytes) or not 0 < len(data) <= MAX_IMAGE_SIZE_BYTES:
            raise ValueError(f"Prepared image must contain 1 to {MAX_IMAGE_SIZE_BYTES:,} bytes.")
        if not isinstance(alt, str):
            raise ValueError("Prepared image alt text must be a string.")
        snapshots.append((data, path))
        metadata.append(_validated_worker_image(info).copy())
        descriptions.append(alt)
    if getattr(args, "alt_text", None):
        if descriptions != list(args.alt_text):
            raise ValueError("Prepared image descriptions do not match --alt-text.")
    else:
        _validate_alt_texts(descriptions, getattr(args, "original_link_in_alt", False))
    verified = _inspect_snapshots(iter(snapshots), descriptions)
    if metadata != [info for _, info, _ in verified]:
        raise ValueError("Prepared image metadata does not match the image bytes.")
    return verified

def upload_images(pds_url: str, access_token: str, prepared: List[PreparedImage]) -> Dict:
    keys = [(d, i["mimetype"]) for d, i, _ in prepared]
    unique = dict.fromkeys(keys)
    total = sum(len(d) for d, _ in unique)
    blobs = _run_concurrently([
        lambda b=b, mt=mt: upload_file(pds_url, access_token, b, mt, concurrent_bytes=total if len(unique) > 1 else None)
        for b, mt in unique
    ])
    uploaded = dict(zip(unique, blobs, strict=True))
    return {
        "$type": "app.bsky.embed.images",
        "images": [
            {"alt": alt, "image": _clone_json_value(uploaded[k]), "aspectRatio": {"width": info["width"], "height": info["height"]}}
            for k, (_, info, alt) in zip(keys, prepared, strict=True)
        ],
    }


# === Link Card HTML Parsing & Charset Detection ===

_ZERO_WIDTH_JOINER = "\u200d"
_ASCII_WHITESPACE_RUN = re.compile(r"[ \t\n\r\f]+")
CARD_META_KEYS = ("og:title", "og:description", "description", "og:image")
MAX_PARSED_START_TAG_CHARS = 64 * 1024
MAX_RAW_TITLE_CHARS = (MAX_EXTERNAL_TITLE_CHARS + 1) * 40
_FAST_SKIP_START_TAG = re.compile(
    r"""<(?!(?:title|textarea)(?:[\t\n\r\f />]|$))([a-zA-Z][a-zA-Z0-9:-]*+)(?=[\t\n\r\f />])(?:\s++[a-zA-Z0-9_:-]++(?:\s*+=\s*+(?:'[^']*+'|"[^"]*+"|(?!['">\s=])[^>\s]*+(?=\s|>)))?+)*+\s*+(/?)>""",
    re.IGNORECASE,
)

def _grapheme_safe_prefix(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    if limit <= 0:
        return ""
    cut = 0
    for match in _require_regex().finditer(r"\X", text):
        if match.end() > limit:
            break
        cut = match.end()
    while cut > 0 and text[cut - 1] == _ZERO_WIDTH_JOINER:
        cut -= 1
    return text[:cut]

def _trim_card_text(value: Any, limit: int) -> str:
    return _grapheme_safe_prefix(value.strip(), limit) if isinstance(value, str) else ""

def _attach_external_thumb(card: Dict[str, Any], pds_url: str, access_token: Union[str, Callable[[], str]], page_url: str, img_url: str) -> None:
    if not img_url:
        return
    try:
        if len(img_url) > MAX_URL_LENGTH:
            raise ValueError(f"URL exceeds {MAX_URL_LENGTH} characters")
        img_url = _join_url_reference(page_url, img_url)
        if page_url.lower().startswith("https:") and not img_url.lower().startswith("https:"):
            raise ValueError("Refusing an HTTP og:image on an HTTPS page")
        img_bytes, _, _ = _safe_download(img_url, MAX_EMBED_IMAGE_BYTES)
        info = inspect_image(img_bytes, _url_for_log(img_url), remote=True)
        _check_assembly()
        card["thumb"] = upload_file(pds_url, access_token() if callable(access_token) else access_token, img_bytes, info["mimetype"])
    except (requests.RequestException, ValueError) as exc:
        detail = type(exc).__name__ if isinstance(exc, requests.RequestException) else str(exc)
        _warn(f"warning: could not embed og:image {_url_for_log(img_url)!r} ({detail}); posting the card without it.")

class _HeadBoundaryParser(HTMLParser):
    TEXT_ONLY_ELEMENTS = frozenset({"script", "style", "title", "textarea", "xmp", "iframe", "noembed", "noframes"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._window_parser, self._deadline = None, _DOWNLOAD_DEADLINE.get()

    def feed(self, data: str) -> None:
        # Python 3.11.16+/3.14+ holds small feeds in HTMLParser._pending while waiting on an
        # incomplete construct; _HeadPrefix already batches linearly, so parse each feed now.
        self.rawdata += data
        self.goahead(0)

    def _check_deadline(self) -> None:
        self._op_count += 1
        if self._op_count & 1023 == 0 and self._deadline is not None:
            _remaining_download_time(self._deadline, "parsing HTML")

    def reset(self) -> None:
        super().reset()
        self._checked_start_tag, self._op_count = None, 0

    def check_for_whole_start_tag(self, i: int) -> int:
        if (checked := self._checked_start_tag) is not None and checked[0] == i:
            return checked[1]
        window = self.rawdata[i:i + MAX_PARSED_START_TAG_CHARS + 1]
        if self._window_parser is None:
            self._window_parser = HTMLParser()
        self._window_parser.rawdata = window
        end = self._window_parser.check_for_whole_start_tag(0)
        if len(window) > MAX_PARSED_START_TAG_CHARS and (end < 0 or end > MAX_PARSED_START_TAG_CHARS):
            return i + len(window)
        return end if end < 0 else i + end

    def _wants_meta_attrs(self) -> bool:
        return False

    def parse_starttag(self, i: int) -> int:
        self._check_deadline()
        end, limit = self.check_for_whole_start_tag(i), i + MAX_PARSED_START_TAG_CHARS
        if i < end <= limit and not (self.rawdata[i + 1:i + 5].lower() == "meta" and self._wants_meta_attrs()):
            if (fast := _FAST_SKIP_START_TAG.fullmatch(self.rawdata, i, end)) is not None:
                tag = self.lasttag = fast.group(1).lower()
                if fast.group(2):
                    self.handle_startendtag(tag, ())
                else:
                    self.handle_starttag(tag, ())
                    if tag in self.CDATA_CONTENT_ELEMENTS:
                        self.set_cdata_mode(tag)
                return fast.end()
        if (end if end >= 0 else len(self.rawdata)) > limit:
            self._stop()
        self._checked_start_tag = (i, end)
        try:
            return super().parse_starttag(i)
        finally:
            self._checked_start_tag = None

    def _tick(self, _data: str) -> None:
        self._check_deadline()

    handle_data = handle_comment = handle_pi = _tick

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        if tag == "body":
            self._stop()
        if tag in self.TEXT_ONLY_ELEMENTS and tag not in self.CDATA_CONTENT_ELEMENTS:
            self.set_cdata_mode(tag)

    def handle_startendtag(self, tag: str, attrs: Any) -> None:
        if tag == "body":
            self._stop()

    def handle_endtag(self, tag: str) -> None:
        self._check_deadline()
        if tag == "head":
            self._stop()

    def _stop(self) -> None:
        raise _HeadBoundaryFound

class _HeadOffsetParser(_HeadBoundaryParser):
    def __init__(self) -> None:
        super().__init__()
        self.boundary, self.boundary_offset, self.meta_charset = None, 0, None

    def reset(self) -> None:
        super().reset()
        self._position = 0

    def updatepos(self, i: int, j: int) -> int:
        if i < j:
            self._position += j - i
        return super().updatepos(i, j)

    def _wants_meta_attrs(self) -> bool:
        return self.meta_charset is None and self._position < HTML_CHARSET_SNIFF_BYTES

    def _capture_meta(self, tag: str, attrs: Any) -> None:
        if tag == "meta" and self.meta_charset is None and self._position < HTML_CHARSET_SNIFF_BYTES:
            if self._position + len(self.get_starttag_text() or "") <= HTML_CHARSET_SNIFF_BYTES and (cs := _extract_meta_charset(attrs)):
                self.meta_charset = cs

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        self._capture_meta(tag, attrs)
        super().handle_starttag(tag, attrs)

    def handle_startendtag(self, tag: str, attrs: Any) -> None:
        self._capture_meta(tag, attrs)
        super().handle_startendtag(tag, attrs)

    def _stop(self) -> None:
        self.boundary, self.boundary_offset = self.getpos(), self._position
        super()._stop()

def _first_meta_attrs(attrs: Any, *names: str) -> tuple[Optional[str], ...]:
    found, rem = {}, len(names)
    for name, value in attrs:
        if name in names and name not in found:
            found[name] = value
            if (rem := rem - 1) == 0:
                break
    return tuple(found.get(n) for n in names)

class _CardMetadataParser(_HeadBoundaryParser):
    def __init__(self) -> None:
        super().__init__()
        self.by_property, self.by_name, self._title, self._title_chars, self._in_title = {}, {}, None, 0, False

    def _wants_meta_attrs(self) -> bool:
        return True

    def _handle_tag(self, tag: str, attrs: Any, *, self_closing: bool) -> None:
        if tag == "meta":
            content, prop, meta_name = _first_meta_attrs(attrs, "content", "property", "name")
            if isinstance(content, str) and (content := content.strip()):
                for raw_key, found in ((prop, self.by_property), (meta_name, self.by_name)):
                    if isinstance(raw_key, str) and (key := raw_key.strip().lower()) in CARD_META_KEYS and key not in found:
                        found[key] = content
            if all(k in self.by_property for k in ("og:title", "og:description", "og:image")):
                self._stop()
        elif tag == "title" and self._title is None:
            self._title, self._in_title = [], not self_closing

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        self._handle_tag(tag, attrs, self_closing=False)
        super().handle_starttag(tag, attrs)

    def handle_startendtag(self, tag: str, attrs: Any) -> None:
        self._handle_tag(tag, attrs, self_closing=True)
        super().handle_startendtag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False
        super().handle_endtag(tag)

    def handle_data(self, data: str) -> None:
        self._check_deadline()
        if not self._in_title or self._title_chars >= MAX_RAW_TITLE_CHARS:
            return
        if not self._title_chars:
            data = data.lstrip()
            if "title" not in getattr(self, "RCDATA_CONTENT_ELEMENTS", ()):
                while data.startswith("&"):
                    semi = data.find(";", 1, 35)
                    if semi < 0 or html.unescape(data[:semi + 1]).lstrip():
                        break
                    data = data[semi + 1:].lstrip()
        if data:
            data = data[:MAX_RAW_TITLE_CHARS - self._title_chars]
            self._title.append(data)
            self._title_chars += len(data)

    def title(self) -> str:
        text = "".join(self._title or ())
        return text if "title" in getattr(self, "RCDATA_CONTENT_ELEMENTS", ()) else html.unescape(text)

def _card_metadata(head_text: str) -> tuple[Dict[str, str], str]:
    parser = _CardMetadataParser()
    try:
        parser.feed(head_text)
        parser.close()
    except _HeadBoundaryFound:
        pass
    return {k: parser.by_property.get(k) or parser.by_name.get(k, "") for k in CARD_META_KEYS}, parser.title()

def _external_card_metadata(url: str, meta: Dict[str, str], title: str) -> Dict[str, Any]:
    return {
        "uri": url,
        "title": _trim_card_text(_ASCII_WHITESPACE_RUN.sub(" ", meta["og:title"] or title), MAX_EXTERNAL_TITLE_CHARS),
        "description": _trim_card_text(meta["og:description"] or meta["description"], MAX_EXTERNAL_DESCRIPTION_CHARS),
    }

_META_CHARSET_RE = re.compile(
    r"""(?:^|[ \t\n\r\f;])charset[ \t\n\r\f]*+=[ \t\n\r\f]*+(?:"([^"]*)"|'([^']*)'|(["'])|([^ \t\n\r\f;]*))""",
    re.IGNORECASE | re.ASCII,
)

def _non_wide_charset_codec(label: Optional[str]) -> Optional[codecs.CodecInfo]:
    codec = _html_charset_codec(label) if label else None
    return None if codec is None or codec.name.startswith(("utf-16", "utf-32")) else codec

def _extract_meta_charset(attrs: Any) -> Optional[str]:
    cs_attr, equiv, content = _first_meta_attrs(attrs, "charset", "http-equiv", "content")
    charset = (cs_attr or "").strip()
    if not charset and (equiv or "").strip().lower() == "content-type" and (m := _META_CHARSET_RE.search(content or "")):
        raw = m.group(1) if m.group(1) is not None else (m.group(2) if m.group(2) is not None else m.group(4))
        charset = (raw or "").strip()
    return charset if charset and _non_wide_charset_codec(charset) is not None else None

class _HeadPrefix:
    def __init__(self, max_bytes: int) -> None:
        self._max_bytes, self._parser, self._window, self._fed, self._head = max_bytes, _HeadOffsetParser(), bytearray(), 0, None

    def feed(self, chunk: bytes) -> bool:
        self._window += chunk[:self._max_bytes - len(self._window)]
        full, pending = len(self._window) >= self._max_bytes, len(self._window) - self._fed
        if pending and (full or pending >= len(getattr(self._parser, "rawdata", ""))) and self._feed_pending():
            return True
        if full:
            self._head = bytes(self._window)
            return True
        return False

    @property
    def meta_charset(self) -> Optional[str]:
        return self._parser.meta_charset

    def result(self) -> bytes:
        if self._head is None and self._fed < len(self._window):
            self._feed_pending()
        return self._head if self._head is not None else bytes(self._window)

    def _feed_pending(self) -> bool:
        start, self._fed = self._fed, len(self._window)
        try:
            self._parser.feed(codecs.decode(memoryview(self._window)[start:], "latin-1"))
        except _HeadBoundaryFound:
            self._head = self._before_boundary()
            return True
        return False

    def _before_boundary(self) -> bytes:
        line, col = self._parser.boundary
        offset = self._parser.boundary_offset
        line_start = offset - col
        if self._window.count(b"\n", 0, offset) != line - 1 or self._window.rfind(b"\n", 0, offset) + 1 != line_start:
            line_start = 0
            for _ in range(line - 1):
                line_start = self._window.index(b"\n", line_start) + 1
        return bytes(self._window[:line_start + col])

_HTML_CHARSET_ALIASES = {
    "ascii": "cp1252", "iso8859-1": "cp1252", "shift_jis": "cp932",
    "gb2312": "gb18030", "gbk": "gb18030", "euc_kr": "cp949", "big5": "big5hkscs",
}

def _html_charset_codec(label: str) -> Optional[codecs.CodecInfo]:
    try:
        codec = codecs.lookup(label)
    except (LookupError, ValueError):
        return None
    if not getattr(codec, "_is_text_encoding", True) or codec.name in NON_CHARSET_TEXT_CODECS:
        return None
    return codecs.lookup(alias) if (alias := _HTML_CHARSET_ALIASES.get(codec.name)) is not None else codec

def _decode_with(codec: codecs.CodecInfo, head: bytes, errors: str) -> Optional[str]:
    try:
        text = codec.incrementaldecoder(errors).decode(head, final=False)
    except Exception:
        return None
    return text if isinstance(text, str) else None

def _mostly_decodes(text: str) -> bool:
    if text.isascii():
        return False
    if (replaced := text.count("\ufffd")) == 0:
        return True
    needed, non_ascii = replaced * 2 + 1, 0
    for start in range(0, len(text), 65536):
        chunk = text[start:start + 65536]
        if not chunk.isascii():
            non_ascii += len(chunk) - len(chunk.encode("ascii", "ignore"))
            if non_ascii >= needed:
                return True
    return False

def _xml_declared_encoding(prefix: bytes) -> Optional[str]:
    line = prefix[:XML_DECLARATION_SNIFF_BYTES].lstrip(b" \t\n\r\x0b\x0c")
    if not line.startswith(b"<?"):
        return None
    line = line[2:].split(b"\n", 1)[0].lower()
    pos = len(line)
    while (pos := line.rfind(b"encoding=", 0, pos)) >= 0:
        start = pos + 9
        if line[start:start + 1] not in (b"'", b'"'):
            continue
        close = min((f for q in (b"'", b'"') if (f := line.find(q, start + 1)) >= 0), default=-1)
        if close >= 0 and line.find(b"?>", close + 1) >= 0:
            return line[start + 1:close].decode("ascii", "replace") or None
    return None

def _charset_detector() -> Any:
    try:
        import chardet
        return chardet
    except ImportError:
        import charset_normalizer
        return charset_normalizer

def _decode_html_head(source: _HtmlHead, content_type: Optional[str]) -> str:
    head = source.data
    for mark, enc in HTML_BYTE_ORDER_MARKS.items():
        if head.startswith(mark):
            return _decode_with(codecs.lookup(enc), head, "replace") or ""

    header_label = _charset_from_content_type(content_type)
    header_codec = _html_charset_codec(header_label) if header_label else None
    if header_codec is not None:
        text = _decode_with(header_codec, head, "strict")
        if text is not None:
            return text

    prefix = head[:HTML_CHARSET_SNIFF_BYTES]
    candidates: List[codecs.CodecInfo] = [] if header_codec is None else [header_codec]
    for codec in (_non_wide_charset_codec(source.charset), codecs.lookup("utf-8")):
        if codec is not None and all(codec.name != seen.name for seen in candidates):
            candidates.append(codec)

    def try_codecs(
        codecs_to_try: List[codecs.CodecInfo],
        *,
        skip_strict: Optional[codecs.CodecInfo] = None,
    ) -> Optional[str]:
        for codec in codecs_to_try:
            if codec is not skip_strict:
                text = _decode_with(codec, head, "strict")
                if text is not None:
                    return text
        for codec in codecs_to_try:
            text = _decode_with(codec, head, "replace")
            if text is not None and _mostly_decodes(text):
                return text
        return None

    decoded = try_codecs(candidates, skip_strict=header_codec)
    if decoded is not None:
        return decoded

    tried = {codec.name for codec in candidates}
    guessed: List[codecs.CodecInfo] = []
    xml_codec = _non_wide_charset_codec(_xml_declared_encoding(prefix))
    if xml_codec is not None and xml_codec.name not in tried:
        tried.add(xml_codec.name)
        guessed.append(xml_codec)

    if not prefix.isascii():
        guess = _charset_detector().detect(prefix)
        guessed_label = guess["encoding"]
        guessed_codec = _html_charset_codec(guessed_label) if guessed_label else None
        if guessed_codec is not None and guessed_codec.name not in tried:
            confidence = guess.get("confidence") or 0
            likely_jp = False
            if (
                0 < confidence < MIN_CHARSET_GUESS_CONFIDENCE
                and guessed_codec.name in ("cp932", "shift_jis")
            ):
                txt = _decode_with(guessed_codec, head, "replace") or ""
                required = max(8, txt.count("\ufffd") * 100)
                likely_jp = any(
                    index >= required
                    for index, _ in enumerate(re.finditer(r"[ぁ-ゖァ-ヺ]", txt), 1)
                )
            if confidence >= MIN_CHARSET_GUESS_CONFIDENCE or likely_jp:
                guessed.append(guessed_codec)

    decoded = try_codecs(guessed)
    if decoded is not None:
        return decoded
    return head.decode("windows-1252", errors="replace")

def _parse_embed_metadata(url: str, head: _HtmlHead, content_type: Optional[str]) -> tuple[Dict[str, Any], str]:
    with _network_deadline(MAX_EMBED_PARSE_SECONDS, subject="Link card") as parse_deadline:
        def parse() -> tuple[Dict[str, Any], str]:
            meta, title = _card_metadata(_decode_html_head(head, content_type))
            return _external_card_metadata(url, meta, title), meta["og:image"]
        return _run_before_download_deadline(parse, parse_deadline, "parsing the linked page and its metadata")

def fetch_embed_url_card(pds_url: str, access_token: Union[str, Callable[[], str]], url: str, *, allow_http_preview: bool = False) -> Dict:
    _api_url(pds_url, "com.atproto.repo.uploadBlob")
    if not callable(access_token) and not _is_bearer_token(access_token):
        raise ValueError("Invalid access token")
    p = _parse_url(url)
    if p.query or p.fragment:
        _warn("warning: --embed-url publishes the full URL including query and fragment.")
    if p.scheme == "http" and not allow_http_preview:
        with _network_deadline(10, subject="Checking link destination"):
            _resolve_public_url(url)
        _warn("warning: skipping the preview for a plain HTTP link.")
        return {"$type": "app.bsky.embed.external", "external": {"uri": url, "title": "", "description": ""}}
    tok = _RESOLVED_ADDRESSES.set({})
    try:
        return _fetch_embed_url_card(pds_url, access_token, url)
    finally:
        _RESOLVED_ADDRESSES.reset(tok)

def _fetch_embed_url_card(pds_url: str, access_token: Union[str, Callable[[], str]], url: str) -> Dict:
    card: Dict[str, Any] = {"uri": url, "title": "", "description": ""}
    try:
        head, final_url, ct = _safe_download(url, MAX_EMBED_HEAD_BYTES, allowed_content_types=EMBED_HTML_CONTENT_TYPES, html_head_only=True)
        card, image_url = _parse_embed_metadata(url, head, ct)
    except _DestinationRejected:
        raise
    except (requests.RequestException, ValueError, RecursionError) as exc:
        _warn(f"warning: could not read {_url_for_log(url)!r} for the link card ({type(exc).__name__}: {exc}); posting a card with the URL only.")
        return {"$type": "app.bsky.embed.external", "external": card}
    _attach_external_thumb(card, pds_url, access_token, final_url, image_url)
    return {"$type": "app.bsky.embed.external", "external": card}


# === Post Assembly & Publishing ===

def get_embed_ref(record_service_url: str, ref_uri: str) -> Dict:
    rec = get_record(record_service_url, ref_uri)
    return {"$type": "app.bsky.embed.record", "record": {"uri": rec["uri"], "cid": rec["cid"]}}

def _created_at_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

def _build_post_record(args: argparse.Namespace) -> Dict:
    post: Dict = {
        "$type": "app.bsky.feed.post",
        "text": args.text,
        "createdAt": _created_at_now(),
    }
    if getattr(args, "lang", None):
        post["langs"] = args.lang
    facets, reply = _run_concurrently([
        (lambda: parse_facets(args.pds_url, args.text)) if args.text else None,
        (lambda: get_reply_refs(args.record_service_url, _did_addressed_uri(args.pds_url, args.reply_to))) if getattr(args, "reply_to", None) else None,
    ])
    if facets:
        post["facets"] = facets
    if reply:
        post["reply"] = reply
    return post

def _build_embed(args: argparse.Namespace, access_token: Callable[[], str], prepared_images: Optional[List[PreparedImage]]) -> Optional[Dict]:
    media = (
        (lambda: upload_images(args.pds_url, access_token(), prepared_images)) if prepared_images is not None
        else (lambda: fetch_embed_url_card(args.pds_url, access_token, args.embed_url, allow_http_preview=getattr(args, "allow_http_preview", False))) if args.embed_url
        else None
    )
    rec, med = _run_concurrently([
        (lambda: get_embed_ref(args.record_service_url, _did_addressed_uri(args.pds_url, args.embed_ref))) if args.embed_ref else None,
        media,
    ])
    return {"$type": "app.bsky.embed.recordWithMedia", "record": rec, "media": med} if rec and med else (rec or med)

_MAX_TID_TIMESTAMP = (1 << 53) - 1

def _new_tid() -> str:
    import secrets
    if not 0 <= (ts := time.time_ns() // 1_000) <= _MAX_TID_TIMESTAMP:
        raise ValueError("System clock is outside the valid AT Protocol TID range")
    val = (ts << 10) | secrets.randbelow(1024)
    return "".join(TID_ALPHABET[(val >> shift) & 31] for shift in range(60, -1, -5))

def _post_record_key(did: str, rkey: str) -> Dict[str, str]:
    return {"repo": did, "collection": "app.bsky.feed.post", "rkey": rkey}

def _create_post_record(pds_url: str, access_token: str, did: str, post: Dict, rkey: str, *, verbose: bool) -> Dict:
    if not _is_bearer_token(access_token):
        raise ValueError("Invalid access token")
    req = _post_record_key(did, rkey)
    with _open_api_response(
        "POST", _api_url(pds_url, "com.atproto.repo.createRecord"), timeout=30,
        operation="waiting for createRecord response headers",
        headers={"Authorization": "Bearer " + access_token}, json=dict(req, record=post),
    ) as resp:
        try:
            _raise_for_xrpc(resp, "createRecord", verbose=verbose)
            return _validated_record_response(_json_object(resp, "createRecord"), req, "createRecord")
        except ValueError as exc:
            raise UnusableCreateResponse(str(exc)) from exc

def _existing_post(pds_url: str, did: str, rkey: str, expected: Dict) -> Optional[Dict]:
    req = _post_record_key(did, rkey)
    with _open_api_response(
        "GET", _api_url(pds_url, "com.atproto.repo.getRecord"), timeout=15,
        operation="waiting for getRecord response headers", params=req,
    ) as resp:
        try:
            _raise_for_xrpc(resp, "getRecord")
        except XrpcError as exc:
            if resp.status_code in (400, 404) and exc.error_name == "RecordNotFound":
                return None
            raise
        data = _json_object(resp, "getRecord")
    ref, value = _validated_record_response(data, req, "getRecord"), data.get("value")
    # Python equality conflates JSON true/1/1.0, so also compare canonical JSON serializations.
    if value != expected or json.dumps(value, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError(f"Cannot confirm publication: {ref['uri']} has missing or different content")
    return ref

_UNSENT_REQUEST_ERRORS = (
    requests.exceptions.InvalidJSONError, requests.exceptions.InvalidHeader,
    requests.exceptions.InvalidURL, requests.exceptions.InvalidSchema, requests.exceptions.MissingSchema,
)

def _outcome_uncertain(exc: Exception) -> bool:
    if isinstance(exc, _UNSENT_REQUEST_ERRORS):
        return False
    return (exc.response is None or exc.response.status_code >= 500) if isinstance(exc, requests.HTTPError) else True

def _publish_post(pds_url: str, access_token: str, did: str, post: Dict, *, verbose: bool) -> Dict:
    rkey, uncertain = _new_tid(), False
    try:
        for attempt in range(2):
            try:
                return _create_post_record(pds_url, access_token, did, post, rkey, verbose=verbose)
            except (requests.RequestException, UnusableCreateResponse) as exc:
                if not uncertain and not _outcome_uncertain(exc):
                    raise
                uncertain = True
                _warn(f"warning: createRecord did not complete ({type(exc).__name__}); checking whether the post was created.")
                if (existing := _existing_post(pds_url, did, rkey, post)) is not None:
                    return existing
                if attempt == 1:
                    raise
                _warn("warning: post not found yet; retrying once with the same record key.")
    except (requests.RequestException, ValueError, KeyboardInterrupt) as exc:
        if uncertain or isinstance(exc, KeyboardInterrupt):
            _warn(f"warning: the post may still have been created as at://{did}/app.bsky.feed.post/{rkey}; check before posting again.")
        raise

def _blob_download_target(endpoint: str) -> Optional[tuple[str, str]]:
    try:
        p = urlparse(normalize_service_url(endpoint, service_name="PDS"))
        if p.port not in (None, 443):
            return None
        origin = f"https://{_bracketed_host((p.hostname or '').removesuffix('.'), None)}"
        with _network_deadline(3, subject="Checking blob download host"):
            return origin, _resolve_public_url(origin)[2][0]
    except (ValueError, OSError):
        return None

def _image_embed_items(post: Dict) -> Optional[List[Dict]]:
    embed = post.get("embed", {})
    if isinstance(embed, dict) and embed.get("$type") == "app.bsky.embed.recordWithMedia":
        embed = embed.get("media", {})
    return embed["images"] if isinstance(embed, dict) and embed.get("$type") == "app.bsky.embed.images" else None

def _blob_service_url(pds_url: str, session: Dict) -> str:
    did, doc = session.get("did"), session.get("didDoc")
    if not isinstance(doc, dict) or doc.get("id") != did:
        return pds_url
    allowed_ids = ("#atproto_pds", f"{did}#atproto_pds")
    advertised: Optional[str] = None
    services = doc.get("service")
    for svc in services if isinstance(services, list) else ():
        if not isinstance(svc, dict) or svc.get("type") != "AtprotoPersonalDataServer":
            continue
        ep = svc.get("serviceEndpoint")
        if not isinstance(ep, str):
            continue
        sid = svc.get("id")
        if sid in allowed_ids:
            advertised = ep
            break
        if sid is None and advertised is None:
            advertised = ep
    target = None if advertised is None else _blob_download_target(advertised)
    return pds_url if target is None else target[0]

def _original_image_urls(pds_url: str, session: Dict, post: Dict) -> List[str]:
    if not (images := _image_embed_items(post)):
        return []
    if not _is_did(did := session.get("did")):
        raise ValueError("Session has a missing or malformed did")
    base, urls = _api_url(_blob_service_url(pds_url, session), "com.atproto.sync.getBlob"), []
    for item in images:
        ref = item.get("image", {}).get("ref", {}) if isinstance(item, dict) else {}
        if not _is_valid_blob_cid(cid := ref.get("$link") if isinstance(ref, dict) else None):
            raise ValueError("Uploaded image embed has an invalid blob CID")
        urls.append(f"{base}?{urlencode({'did': did, 'cid': cid}, safe=':')}")
    return urls

ORIGINAL_IMAGE_ALT_PREFIX = "Original image with embedded data:\n"
ORIGINAL_IMAGE_POST_PREFIX = "Use the following link to download this {format} image: "
ORIGINAL_IMAGE_FORMAT_NAMES = {"image/jpeg": "JPG", "image/png": "PNG", "image/webp": "Webp", "image/gif": "GIF"}
MIN_ORIGINAL_IMAGE_URL_CHARS = len("https://a/xrpc/com.atproto.sync.getBlob?did=did:a:b&cid=") + 59

def _original_image_curl_commands(post: Dict, image_urls: List[str]) -> List[str]:
    import secrets, shlex
    if not image_urls:
        return []
    first = urlparse(image_urls[0])
    if (target := _blob_download_target(f"{first.scheme}://{first.netloc}")) is None:
        return [""] * len(image_urls)
    origin, address = target
    host = urlparse(origin).hostname or ""
    exts = {"image/jpeg": ".jpg", "image/png": ".png", "image/webp": ".webp", "image/gif": ".gif"}
    curl = [
        "curl", "--disable", "--globoff", "--fail", "--proto", "=https", "--noproxy", "*", "--max-time", "60",
        "--max-filesize", str(MAX_IMAGE_SIZE_BYTES),
        *(["--resolve", f"{host}:443:{_bracketed_host(address, None)}"] if host != address else []),
    ]
    # Bluesky can return a 307 to its storage provider. The IP pin covers only
    # the initial host, so keep redirects disabled for third-party servers.
    if host == "bsky.social" or host.endswith(".host.bsky.network"):
        curl.extend(["--location", "--max-redirs", "1", "--proto-redir", "=https"])
    verifier = (
        f"import hashlib,sys; data=sys.stdin.buffer.read({MAX_IMAGE_SIZE_BYTES + 1}); "
        'data or sys.exit("No image data received"); '
        f'len(data)<={MAX_IMAGE_SIZE_BYTES} or sys.exit("Image too large"); '
        'hashlib.sha256(data).hexdigest()==sys.argv[1] or sys.exit("Image CID mismatch"); '
        'f=open(sys.argv[2],"xb"); f.write(data); f.close()'
    )
    commands, used = [], set()
    for item, url in zip(_image_embed_items(post) or [], image_urls, strict=True):
        while (num := secrets.randbelow(90_000_000) + 10_000_000) in used:
            pass
        used.add(num)
        cid, parsed = item["image"]["ref"]["$link"], urlparse(url)
        if not _is_valid_blob_cid(cid) or parsed.scheme != "https" or parsed.netloc != first.netloc:
            raise ValueError("Inconsistent blob download target")
        digest = base64.b32decode(cid[1:].upper() + "======")[4:].hex()
        dl_url = origin + urlunparse(parsed._replace(scheme="", netloc=""))
        commands.append(
            shlex.join([*curl, dl_url]) + " | "
            + shlex.join(["python3", "-I", "-c", verifier, digest, f"image_{num}{exts[item['image']['mimeType']]}"])
        )
    return commands

def _append_original_links_to_alt(post: Dict, image_urls: List[str]) -> None:
    images, updated = _image_embed_items(post) or [], []
    for idx, (item, url) in enumerate(zip(images, image_urls, strict=True), 1):
        suffix = ORIGINAL_IMAGE_ALT_PREFIX + url
        alt = item["alt"] + "\n\n" + suffix if item["alt"] else suffix
        if len(alt) > MAX_ALT_TEXT_CHARS:
            raise ValueError(
                f"Image {idx}: alt text including the original-image link exceeds "
                f"the {MAX_ALT_TEXT_CHARS:,}-character limit (got {len(alt):,}). "
                "Shorten --alt-text or omit --original-link-in-alt. Post not created."
            )
        updated.append(alt)
    for item, alt in zip(images, updated, strict=True):
        item["alt"] = alt

def _append_original_links_to_post(post: Dict, image_urls: List[str]) -> None:
    text = post["text"]
    byte_len, facets, parts, has_text = _utf8_byte_length(text, "Post text"), list(post.get("facets", [])), ([text] if text else []), bool(text)
    for item, url in zip(_image_embed_items(post) or [], image_urls, strict=True):
        prefix = ("\n\n" if has_text else "") + ORIGINAL_IMAGE_POST_PREFIX.format(format=ORIGINAL_IMAGE_FORMAT_NAMES[item["image"]["mimeType"]])
        start = byte_len + len(prefix)
        byte_len = start + _utf8_byte_length(url, "Post text")
        parts.extend((prefix, url))
        has_text = True
        facets.append(make_facet({"start": start, "end": byte_len}, {"$type": "app.bsky.richtext.facet#link", "uri": url}))
    full_text = "".join(parts)
    _validate_text_length(full_text, with_links=True)
    post["text"], post["facets"] = full_text, facets

def create_post(args: argparse.Namespace) -> None:
    if not args.handle or not args.password:
        raise ValueError("Both handle and password are required.")
    validate_args(args)
    _post_validated(args)

def _post_validated(args: argparse.Namespace) -> None:
    prepared: Optional[List[PreparedImage]] = None
    if getattr(args, "prepared_images", None) is not None:
        prepared = _check_prepared_images(args)
    elif args.image:
        prepared = _prepare_validated_images(args.image, getattr(args, "alt_text", None))

    pool = _ApiSessionPool()
    pool_token = _API_SESSION_POOL.set(pool)
    try:
        session: Dict = {}
        login_done = threading.Event()

        def log_in() -> None:
            # Never cancel an in-progress login with sibling stages so its refreshJwt can be revoked.
            stop_token = _ASSEMBLY_STOP.set(None)
            try:
                session.update(bsky_login_session(args.pds_url, args.handle, args.password))
            finally:
                _ASSEMBLY_STOP.reset(stop_token)
                login_done.set()

        def access_token() -> str:
            login_done.wait()
            _check_assembly()
            if not session:
                raise _AssemblyCancelled()
            return session["accessJwt"]

        def find_blob_host() -> None:
            access_token()
            _blob_download_target(_blob_service_url(args.pds_url, session))

        interrupted = False
        try:
            has_embed = bool(args.image or args.embed_url or args.embed_ref)
            overlaps = bool(
                has_embed
                or getattr(args, "reply_to", None)
                or parse_mentions(getattr(args, "text", None) or "")
            )
            if not overlaps:
                log_in()

            stop_token = _ASSEMBLY_STOP.set(threading.Event())
            address_token = _RESOLVED_ADDRESSES.set({})
            try:
                _, post, embed, _ = _run_concurrently([
                    log_in if overlaps else None,
                    lambda: _build_post_record(args),
                    (lambda: _build_embed(args, access_token, prepared)) if has_embed else None,
                    find_blob_host if args.image else None,
                ])
                del prepared
                if embed:
                    post["embed"] = embed
                image_urls = _original_image_urls(args.pds_url, session, post)
                curl_commands = _original_image_curl_commands(post, image_urls)
            finally:
                _RESOLVED_ADDRESSES.reset(address_token)
                _ASSEMBLY_STOP.reset(stop_token)

            if getattr(args, "original_link_in_alt", False) and image_urls:
                _append_original_links_to_alt(post, image_urls)
            link_in_post = bool(getattr(args, "original_link_in_post", False))
            if link_in_post and image_urls:
                _append_original_links_to_post(post, image_urls)

            print("\nCreating post:\n", file=sys.stderr)
            if args.verbose:
                print(json.dumps(post, indent=2), file=sys.stderr)
            resp_body = _publish_post(
                args.pds_url, session["accessJwt"], session["did"], post, verbose=args.verbose,
            )
            try:
                print(json.dumps(resp_body, indent=2))
                if image_urls:
                    single = len(image_urls) == 1
                    links_word, images_word = ("URL", "image") if single else ("URLs", "images")
                    notice = ""
                    if link_in_post:
                        subject = "This link" if single else "These links"
                        notice = f" ({subject} will also appear in the image post text on Bluesky)"
                    print(f"\nImportant: Use the following {links_word} to download the {images_word} from Bluesky{notice}:\n")
                    for url, cmd in zip(image_urls, curl_commands, strict=True):
                        print(url)
                        if cmd:
                            print(f"\nAlternative download option using curl:\n\n{cmd}")
                        else:
                            print("No verified curl command available for this origin.")
                        print()
                sys.stdout.flush()
            except (OSError, ValueError, KeyboardInterrupt) as exc:
                if __name__ == "__main__" and sys.stdout is sys.__stdout__:
                    _close_quietly(sys.stdout)
                msg = f"Post published as {resp_body['uri']}. Could not finish writing the receipt. Do not post again."
                if isinstance(exc, KeyboardInterrupt):
                    _warn(msg)
                    raise
                raise ValueError(msg) from exc
        except KeyboardInterrupt:
            interrupted = True
            raise
        finally:
            # Skip logout on Ctrl-C so an unreachable PDS cannot stall exit.
            refresh_token = session.get("refreshJwt")
            if not interrupted and isinstance(refresh_token, str) and refresh_token:
                bsky_logout_session(args.pds_url, refresh_token)
    finally:
        _API_SESSION_POOL.reset(pool_token)
        pool.close()


# === CLI Validation & Entry Point ===

def _env_nonblank(name: str, *, strip: bool = False) -> Optional[str]:
    val = os.environ.get(name)
    return (val.strip() if strip else val) if val and val.strip() else None

def exit_error(*lines: str) -> None:
    raise SystemExit("\n".join(_terminal_safe(line) for line in lines))

def exit_for_error(exc: Exception) -> None:
    hint = getattr(exc, "hint", None)
    exit_error(f"Error: {exc}", *([hint] if isinstance(hint, str) and hint else []))

def run_self_tests() -> None:
    import importlib.util
    path = Path(__file__).resolve().with_name("test_create_bsky_post.py")
    if not path.is_file():
        exit_error(f"Self-tests not found: {path}")
    sys.modules.setdefault("create_bsky_post", sys.modules[__name__])
    spec = importlib.util.spec_from_file_location("test_create_bsky_post", path)
    tests = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tests)
    tests.run_self_tests()

def _utf8_byte_length(value: str, label: str) -> int:
    try:
        return len(value.encode("UTF-8"))
    except UnicodeEncodeError as exc:
        raise ValueError(f"{label} is not valid UTF-8.") from exc

def _require_valid_utf8(value: str, label: str) -> None:
    _utf8_byte_length(value, label)

def _validate_image_args(args: argparse.Namespace) -> None:
    in_post, in_alt = bool(getattr(args, "original_link_in_post", False)), bool(getattr(args, "original_link_in_alt", False))
    if in_post and not args.image:
        raise ValueError("--original-link-in-post requires --image.")
    if in_alt and not args.image:
        raise ValueError("--original-link-in-alt requires --image.")
    _validate_image_inputs(args.image or [], getattr(args, "alt_text", None), in_alt)

def _validate_image_inputs(image_paths: List[str], alt_texts: Optional[List[str]], original_in_alt: bool = False) -> None:
    if len(image_paths) > MAX_IMAGES_PER_POST:
        raise ValueError(f"At most {MAX_IMAGES_PER_POST} images per post.")
    if any(not isinstance(p, str) or not p.strip() for p in image_paths):
        raise ValueError("--image was given an empty value.")
    if alt_texts and not image_paths:
        raise ValueError("--alt-text requires --image.")
    if alt_texts and len(alt_texts) != len(image_paths):
        raise ValueError("--alt-text count must match --image count.")
    if alt_texts:
        _validate_alt_texts(alt_texts, original_in_alt)

def _validate_alt_texts(alt_texts: List[str], original_in_alt: bool) -> None:
    min_suffix = len(ORIGINAL_IMAGE_ALT_PREFIX) + MIN_ORIGINAL_IMAGE_URL_CHARS
    for idx, alt in enumerate(alt_texts, 1):
        if not isinstance(alt, str):
            raise ValueError("Alt text must be a string.")
        _require_valid_utf8(alt, "Alt text")
        if len(alt) > MAX_ALT_TEXT_CHARS:
            raise ValueError(f"Alt text exceeds the {MAX_ALT_TEXT_CHARS:,}-character limit (got {len(alt):,} characters).")
        if original_in_alt and (min_len := (len(alt) + 2 if alt else 0) + min_suffix) > MAX_ALT_TEXT_CHARS:
            raise ValueError(
                f"Image {idx}: alt text including the original-image link exceeds "
                f"the {MAX_ALT_TEXT_CHARS:,}-character limit (at least {min_len:,}). "
                "Shorten --alt-text or omit --original-link-in-alt. Post not created."
            )

def _validate_text_length(text: str, *, with_links: bool = False) -> None:
    if (byte_len := _utf8_byte_length(text, "Post text")) > MAX_POST_BYTES:
        raise ValueError(f"Post text exceeds the {MAX_POST_BYTES:,}-byte limit (got {byte_len:,} bytes).")
    if len(text) <= MAX_POST_GRAPHEMES:
        return
    if len(_require_regex().findall(r"\X", text)) > MAX_POST_GRAPHEMES:
        hint = "Shorten the post or use --original-link-in-alt instead." if with_links else "Shorten the post."
        raise ValueError(f"Post text exceeds the {MAX_POST_GRAPHEMES}-character limit. {hint} Post not created.")

_BCP47_REGEX = re.compile(
    r"^(?:x(?:-[a-z0-9]{1,8}(?=-|$))++|"
    r"(?:[a-z]{2,3}(?=-|$)(?:-[a-z]{3}(?=-|$)){0,3}+|[a-z]{4,8}(?=-|$))"
    r"(?:-[a-z]{4}(?=-|$))?+(?:-(?:[a-z]{2}|[0-9]{3})(?=-|$))?+"
    r"((?:-(?:[a-z0-9]{5,8}|[0-9][a-z0-9]{3})(?=-|$))*+)"
    r"((?:-[a-wyz0-9](?=-)(?:-[a-z0-9]{2,8}(?=-|$))++)*+)"
    r"(?:-x(?:-[a-z0-9]{1,8}(?=-|$))++)?+)$"
)

def _is_valid_language_tag(language_tag: str) -> bool:
    if not isinstance(language_tag, str) or not 1 <= len(language_tag) <= 255 or not language_tag.isascii():
        return False
    norm = language_tag.lower()
    if norm in GRANDFATHERED_LANGUAGE_TAGS:
        return True
    if (m := _BCP47_REGEX.fullmatch(norm)) is None:
        return False
    variants = (m.group(1) or "").split("-")[1:]
    singletons = [t for t in (m.group(2) or "").split("-")[1:] if len(t) == 1]
    return len(variants) == len(set(variants)) and len(singletons) == len(set(singletons))

def _validate_language_args(language_tags: Optional[List[str]]) -> None:
    if not language_tags:
        return
    if len(language_tags) > MAX_LANGS:
        raise ValueError(f"At most {MAX_LANGS} language tags may be supplied.")
    for tag in language_tags:
        if not _is_valid_language_tag(tag):
            raise ValueError(f"Invalid BCP 47 language tag: {tag!r}")

NON_EMPTY_FLAGS = (
    ("--reply-to", "reply_to"), ("--embed-url", "embed_url"), ("--embed-ref", "embed_ref"),
    ("--handle", "handle"), ("--password", "password"),
)

def validate_args(args: argparse.Namespace) -> None:
    _require_regex()
    for flag, name in NON_EMPTY_FLAGS:
        if (val := getattr(args, name, None)) is not None:
            if not val.strip():
                raise ValueError(f"{flag} was given an empty value.")
            _require_valid_utf8(val, flag)
    allow_insecure = getattr(args, "allow_insecure_pds", False)
    args.pds_url = normalize_service_url(args.pds_url, service_name="PDS", allow_insecure=allow_insecure)
    if getattr(args, "record_service_url", None) is not None:
        args.record_service_url = normalize_service_url(args.record_service_url, service_name="record service", allow_insecure=allow_insecure)
    elif args.embed_ref or getattr(args, "reply_to", None):
        raise ValueError("A record service URL is required for quotes and replies.")
    _validate_image_args(args)
    if args.image and args.embed_url:
        raise ValueError("Use only one media source: --image or --embed-url. Either may be combined with --embed-ref.")
    if args.embed_url:
        _parse_url(args.embed_url)
    if args.embed_ref:
        parse_uri(args.embed_ref)
    _validate_language_args(getattr(args, "lang", None))
    if getattr(args, "reply_to", None):
        _require_post_collection(parse_uri(args.reply_to), "Reply target")
    if not getattr(args, "text", None) or not args.text.strip():
        args.text = ""
    if not (args.text or args.image or args.embed_url or args.embed_ref):
        raise ValueError("Post text or an embed is required.")
    _validate_text_length(args.text)
    if getattr(args, "original_link_in_post", False) and args.image:
        shortest = ORIGINAL_IMAGE_POST_PREFIX.format(format="JPG") + "a" * MIN_ORIGINAL_IMAGE_URL_CHARS
        _validate_text_length("\n\n".join(([args.text] if args.text else []) + [shortest] * len(args.image)), with_links=True)

def main():
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, OSError, ValueError):
        pass
    if sys.platform == "linux":
        try:
            import ctypes
            ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE = 4
        except (ImportError, OSError, AttributeError):
            pass

    parser = argparse.ArgumentParser(
        allow_abbrev=False,
        description="Create a Bluesky post with optional facets, replies, and embeds",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            'Examples:\n  %(prog)s "Hello, Bluesky!"\n'
            '  %(prog)s "Check this out!" --image photo.jpg --alt-text "A photo"\n'
            '  %(prog)s "Quoted with media" --embed-ref "at://did:plc:xxx/app.bsky.feed.post/yyy" --image photo.jpg\n'
            '  %(prog)s "Replying" --reply-to "at://did:plc:xxx/app.bsky.feed.post/yyy"'
        ),
    )
    add = parser.add_argument
    add("--pds-url", default=_env_nonblank("ATP_PDS_HOST", strip=True) or DEFAULT_PDS_URL, help=f"PDS URL (default: {DEFAULT_PDS_URL} or ATP_PDS_HOST env var)")
    add("--record-service-url", default=_env_nonblank("ATP_RECORD_SERVICE_HOST", strip=True) or DEFAULT_RECORD_SERVICE_URL, help=f"Network-wide record lookup service used for replies and quotes (default: {DEFAULT_RECORD_SERVICE_URL} or ATP_RECORD_SERVICE_HOST)")
    add("--allow-insecure-pds", action="store_true", help="Allow HTTP service URLs on localhost/loopback only")
    add("--handle", default=None, help="Bluesky handle (or ATP_AUTH_HANDLE env var)")
    add("--password", default=None, help="Bluesky app password (prefer ATP_AUTH_PASSWORD env var; values passed on the command line are visible to other local users via `ps`)")
    add("text", nargs="?", default=None, help="Post text content")
    add("--text-stdin", action="store_true", help="Read literal UTF-8 post text from stdin, including newlines")
    add("--image", action="append", metavar="PATH", help="Image file to attach (can be specified up to 4 times)")
    add("--alt-text", action="append", metavar="TEXT", help="Alt text for images (one per --image, in order)")
    add("--original-link-in-alt", action="store_true", help="Append each image's original download URL to its alt text")
    add("--original-link-in-post", action="store_true", help="Append clickable original-image download links to the post text")
    add("--lang", action="append", metavar="CODE", help="BCP 47 language tag (e.g., 'en'; at most 3)")
    add("--reply-to", metavar="URI", help="URI of post to reply to")
    add("--embed-url", metavar="URL", help="Publish the complete URL, including any signed path or query")
    add("--allow-http-preview", action="store_true", help="Allow unauthenticated HTTP card text and thumbnails")
    add("--embed-ref", metavar="URI", help="URI of post/record to quote; may be combined with image or link card")
    add("--verbose", action="store_true", help="Print the pending record and safe publication status to stderr")
    add("--self-test", "--test", action="store_true", dest="self_test", help="Run local parser/validation tests and exit")
    args = parser.parse_args()

    if args.self_test:
        run_self_tests()
        print("self-tests passed")
        return
    if args.text_stdin:
        if args.text is not None:
            exit_error("Use either --text-stdin or positional text.")
        try:
            raw = sys.stdin.buffer.read(MAX_POST_BYTES + 1)
            if len(raw) > MAX_POST_BYTES:
                exit_error(f"Post text exceeds the {MAX_POST_BYTES:,}-byte limit.")
            args.text = raw.decode("utf-8")
        except (OSError, UnicodeError):
            exit_error(f"Could not read a UTF-8 post of at most {MAX_POST_BYTES:,} bytes from stdin.")
    args.text = args.text or ""
    if not (args.text.strip() or args.image or args.embed_url is not None or args.embed_ref is not None):
        exit_error(
            "Error: Post text or an embed is required.", "",
            "Set credentials via ATP_AUTH_HANDLE and ATP_AUTH_PASSWORD (use an app",
            "password from https://bsky.app/settings/app-passwords), then run e.g.:",
            f'  $ python3 {parser.prog} "Hello, Bluesky! #greetings"',
            f'  $ python3 {parser.prog} "Sunset" --image sunset.jpg --alt-text "Orange sunset"',
            f'  $ python3 {parser.prog} "Worth a read" --embed-url "https://example.com/article"', "",
            f"Run 'python3 {parser.prog} --help' for all options.",
        )
    try:
        validate_args(args)
        cli_password = args.password is not None
        for name in ("handle", "password"):
            if getattr(args, name) is None and (val := _env_nonblank("ATP_AUTH_" + name.upper())):
                _require_valid_utf8(val, name.capitalize())
                setattr(args, name, val)
    except ValueError as e:
        exit_for_error(e)
    if cli_password:
        _warn("warning: passing --password on the command line exposes it to other local users via `ps`; prefer the ATP_AUTH_PASSWORD environment variable.")
    elif args.password:
        # CLI --pds-url cannot redirect an ATP_AUTH_PASSWORD secret to another origin.
        try:
            trusted = normalize_service_url(_env_nonblank("ATP_PDS_HOST", strip=True) or DEFAULT_PDS_URL, service_name="PDS", allow_insecure=args.allow_insecure_pds)
        except ValueError as exc:
            exit_for_error(exc)
        if trusted != args.pds_url:
            exit_error("Set ATP_PDS_HOST to the intended PDS before using ATP_AUTH_PASSWORD.")
    if not args.handle or not args.password:
        exit_error("Error: Both handle and password are required.", "Set ATP_AUTH_HANDLE and ATP_AUTH_PASSWORD environment variables,", "or use --handle and --password arguments.")
    try:
        _post_validated(args)
    except XrpcError as e:
        exit_for_error(e)
    except requests.RequestException as e:
        # Must precede ValueError: InvalidHeader subclasses both and may contain the Bearer token.
        exit_error(f"Error: API request failed: {type(e).__name__}")
    except ValueError as e:
        exit_for_error(e)

if __name__ == "__main__":
    main()
