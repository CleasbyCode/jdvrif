#!/usr/bin/env python3

"""Standalone security-hardened, feature added Bluesky posting helper.

Fork of Bryan Newbold's original create_bsky_post.py cookbook script
 https://github.com/bluesky-social/cookbook/blob/main/python-bsky-post/create_bsky_post.py
 https://gist.github.com/bnewbold/ebc172c927b6a64d536bdf46bd5c2925
 https://bsky.app/profile/bnewbold.net

Fork:
 https://github.com/CleasbyCode/jdvrif/blob/main/src/bsky/create_bsky_post.py
 https://github.com/CleasbyCode/cookbook/blob/main/python-bsky-post/create_bsky_post.py
 https://gist.github.com/CleasbyCode/1eb678ca1fa1975b1c1e20aeec33637e
 
See README.md and posting-via-the-bluesky-api.md for full usage and security notes.

Features: rich-text facets (links, @mentions, #hashtags, $cashtags), replies
(--reply-to), up to 4 images (--image / --alt-text), link cards (--embed-url),
quote records (--embed-ref), BCP 47 --lang tags, custom PDS/record service,
--verbose diagnostics, and built-in --self-test.

Original-image download links can be included as clickable post text
(--original-link-in-post, one image) or in each image's alt text
(--original-link-in-alt). Image posts also print download URLs and curl commands.

Requires Python 3.11+ and `pip install -r requirements.txt` (requests, pillow,
chardet). Authenticate via ATP_AUTH_HANDLE and ATP_AUTH_PASSWORD (use an app
password from https://bsky.app/settings/app-passwords, never your main password).

Examples:
    $ python3 create_bsky_post.py "Hello, Bluesky! #greetings"
    $ python3 create_bsky_post.py "Sunset" --image sunset.jpg --alt-text "Orange sunset"
    $ python3 create_bsky_post.py "Steg image test" --image jrif_8328829d6.jpg --alt-text "Description of the image" --original-link-in-post
    $ python3 create_bsky_post.py "Sunset" --image sunset.jpg --alt-text "Orange sunset" --original-link-in-alt
    $ python3 create_bsky_post.py "Worth a read" --embed-url "https://example.com/article"
    $ python3 create_bsky_post.py "Replying" --reply-to "at://did:plc:xxx/app.bsky.feed.post/yyy"
"""

from __future__ import annotations

import argparse
import base64
import codecs
import errno
import hashlib
import html
import importlib
import io
import ipaddress
import json
import math
import os
import queue
import re
import socket
import stat
import struct
import sys
import tempfile
import threading
import time
import unicodedata
import warnings
# Pillow, subprocess and secrets are imported where they are used: the parent
# never decodes an image (the worker does), and the others serve one step
# each, so a text-only post or a usage error loads none of them.
from bisect import bisect_left
from contextlib import contextmanager
from contextvars import ContextVar, copy_context
from datetime import datetime, timezone
from email.message import Message as _HeaderMessage
from functools import lru_cache
from http.cookiejar import DefaultCookiePolicy
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional
from urllib.parse import ParseResult, urlencode, urljoin, urlparse, urlunparse

import idna
import requests
from urllib3 import __version__ as _URLLIB3_VERSION
from requests.adapters import HTTPAdapter
from requests.certs import where as _requests_ca_bundle
from urllib3.util.ssl_ import create_urllib3_context


# === Constants, Limits & Validation Patterns ===

DEFAULT_PDS_URL = "https://bsky.social"
DEFAULT_RECORD_SERVICE_URL = "https://public.api.bsky.app"
MAX_IMAGES_PER_POST = 4
MAX_IMAGE_SIZE_BYTES = 2_000_000
MAX_POST_BYTES = 3_000
MAX_TAG_GRAPHEMES = 64
MAX_TAG_BYTES = 640
MAX_LANGS = 3
MAX_EMBED_IMAGE_BYTES = 1_000_000
MAX_API_RESPONSE_BYTES = 8_000_000
MAX_IMAGE_PIXELS = 40_000_000
MAX_IMAGE_DIMENSION = 16_384
MAX_IMAGE_DECODE_SECONDS = 5.0
MAX_IMAGE_WORKER_STARTUP_SECONDS = 15.0  # separate allowance for child interpreter + Pillow import
MAX_IMAGE_WORKER_MEMORY_BYTES = 768 * 1024 * 1024
MAX_IMAGE_WORKER_REPLY_BYTES = 16 * 1024
MAX_IMAGE_FRAMES = 100
MAX_IMAGE_DECODED_PIXELS = 80_000_000
MAX_EXTERNAL_TITLE_CHARS = 300
MAX_EXTERNAL_DESCRIPTION_CHARS = 1_000
MAX_ALT_TEXT_CHARS = 2_000  # mirrors official composer limit
MAX_ERROR_DETAIL_CHARS = 300
MAX_ERROR_NAME_CHARS = 100
MAX_ECHOED_HEADER_CHARS = 100
MAX_VERBOSE_ERROR_BODY_CHARS = 64 * 1024
MAX_WORKER_ERROR_CHARS = 512
# Escaped in remote text before printing: C0/C1 controls, DEL, line/paragraph
# separators, and Unicode BiDi controls ("Trojan Source").
TERMINAL_UNSAFE_CHARACTERS = re.compile(
    "[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]"
)
MAX_EMBED_PARSE_SECONDS = 5.0
MAX_EMBED_HEAD_BYTES = 1_000_000
HTML_BYTE_ORDER_MARKS = {
    b"\xef\xbb\xbf": "utf-8-sig",
    b"\xfe\xff": "utf-16",
    b"\xff\xfe": "utf-16",
}
# Text codecs excluded as web page charsets (incl. UTF-7 per WHATWG and Windows local code pages).
NON_CHARSET_TEXT_CODECS = frozenset({
    "charmap", "idna", "punycode", "raw-unicode-escape", "undefined",
    "unicode-escape", "utf-7", "mbcs", "oem",
})
HTML_CHARSET_SNIFF_BYTES = 64 * 1024
XML_DECLARATION_SNIFF_BYTES = 1024
MIN_CHARSET_GUESS_CONFIDENCE = 0.2  # calibrated for both chardet 5 and chardet 7
EMBED_HTML_CONTENT_TYPES = frozenset({"text/html", "application/xhtml+xml"})
MAX_MENTION_RESOLUTION_SECONDS = 20.0
MENTION_RESOLUTION_WORKERS = 8
UPLOAD_BASE_TIMEOUT_SECONDS = 30.0
UPLOAD_MIN_BYTES_PER_SECOND = 32_000  # allows 2 MB on ~256 kbit/s uplink
TID_ALPHABET = "234567abcdefghijklmnopqrstuvwxyz"
MAX_REDIRECTS = 3
API_SESSION_MAX_IDLE_SECONDS = 2.0  # safely below Node.js 5 s keep-alive timeout
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
EXTERNAL_FETCH_PORTS = {"http": 80, "https": 443}  # default web ports only (no arbitrary port probing)
MAX_DOWNLOAD_ADDRESS_ATTEMPTS = 4
DOWNLOAD_CONNECT_ATTEMPT_SECONDS = 3.0  # cap per black-holed IP when more addresses remain
USER_AGENT = "bsky-post/1.1 (+https://github.com/CleasbyCode/cookbook)"
DOWNLOAD_CHUNK_SIZE = 64 * 1024

# ASCII-only handle grammar (avoids Unicode case-folding quirks like Kelvin sign).
HANDLE_REGEX = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
    r"\.[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)
# Match full run after "@"; parse_mentions validates as one unit so invalid
# suffixes reject whole rather than backtracking to a shorter handle.
MENTION_REGEX = re.compile(r"(?<![\w@])(@[A-Za-z0-9.-]+)")
URL_REGEX = re.compile(
    r"(?<![\w/])((?:https?://)[^\s<>'\"`\u200b]+)",
    re.IGNORECASE,
)
# Mirrors official composer hashtag/cashtag boundaries.
HASHTAG_REGEX = re.compile(
    r"(^|\s)([#＃])(?!️)([^\s­⁠ ​‌‍⃢]+)"
)
CASHTAG_REGEX = re.compile(
    r"(^|\s|\()\$([A-Za-z][A-Za-z0-9]{0,4})"
    r"(?=\s|$|[.,;:!?)\"'\u2019])"
)
# Possessive quantifiers avoid backtracking; always call via _is_did (enforces MAX_DID_LENGTH).
DID_REGEX = re.compile(
    r"^did:[a-z0-9]++:"
    r"(?:[A-Za-z0-9._-]++|%[0-9A-Fa-f]{2})++"
    r"(?::(?:[A-Za-z0-9._-]++|%[0-9A-Fa-f]{2})++)*+$"
)
MAX_DID_LENGTH = 2048  # AT Protocol DID spec limit


def _is_did(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) <= MAX_DID_LENGTH
        and DID_REGEX.fullmatch(value) is not None
    )


ACCESS_TOKEN_REGEX = re.compile(r"[!-~]+")
MAX_TOKEN_CHARS = 16 * 1024


def _is_bearer_token(value: Any) -> bool:
    """Whether a session token can safely become an Authorization header."""
    return (
        isinstance(value, str)
        and len(value) <= MAX_TOKEN_CHARS
        and ACCESS_TOKEN_REGEX.fullmatch(value) is not None
    )


NSID_REGEX = re.compile(
    r"^[a-zA-Z](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+"
    r"\.[a-zA-Z][a-zA-Z0-9]{0,62}$"
)
RECORD_KEY_REGEX = re.compile(r"^[A-Za-z0-9._:~-]{1,512}$")
INVALID_PERCENT_ESCAPE_REGEX = re.compile(r"%(?![0-9A-Fa-f]{2})")
_BIDI_FORMAT_CHARACTERS = frozenset(
    "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)
URL_FORBIDDEN_CHARACTER_REGEX = re.compile(
    r"[\s\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]"
)
MAX_URL_LENGTH = 8192
MAX_HOSTNAME_LENGTH = 253
HOST_LABEL_REGEX = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")
# RFC 5646 irregular grandfathered tags (regular ones already parse as ordinary tags).
GRANDFATHERED_LANGUAGE_TAGS = frozenset(
    "en-gb-oed i-ami i-bnn i-default i-enochian i-hak i-klingon i-lux "
    "i-mingo i-navajo i-pwn i-tao i-tay i-tsu sgn-be-fr sgn-be-nl "
    "sgn-ch-de".split()
)
TRAILING_URL_PUNCTUATION = ".,;:!?"
URL_CLOSING_TO_OPENING = {")": "(", "]": "[", "}": "{"}

IMAGE_FORMAT_MIMETYPES = {
    "PNG": "image/png",
    "JPEG": "image/jpeg",
    "WEBP": "image/webp",
    "GIF": "image/gif",
}
# Per-format Pillow plugin so the worker avoids Image.init() loading every plugin.
IMAGE_FORMAT_PLUGINS = {
    "PNG": "PIL.PngImagePlugin",
    "JPEG": "PIL.JpegImagePlugin",
    "WEBP": "PIL.WebPImagePlugin",
    "GIF": "PIL.GifImagePlugin",
}
BSKY_APP_COLLECTIONS = {
    "post": "app.bsky.feed.post",
    "lists": "app.bsky.graph.list",
    "feed": "app.bsky.feed.generator",
}
# Zlib-backed codings only (optional Brotli backends can allocate unboundedly).
DECODABLE_CONTENT_ENCODINGS = frozenset({"", "identity", "gzip", "x-gzip", "deflate"})


def _terminal_safe(text: Any) -> str:
    """Escape control, line-separator, and BiDi characters before terminal output."""
    if not isinstance(text, str):
        text = str(text)
    return TERMINAL_UNSAFE_CHARACTERS.sub(
        lambda match: (
            f"\\x{ord(match.group()):02x}"
            if ord(match.group()) <= 0xFF
            else f"\\u{ord(match.group()):04x}"
        ),
        text,
    )


# === Transport, Pooling, URL Validation & Deadlines ===


class DeadlineExceeded(requests.Timeout):
    """Raised when this script's own wall-clock deadline expires.

    Distinct from requests' own ConnectTimeout/ReadTimeout because only this one
    implies a blocking call was abandoned in a daemon worker thread that may
    still be using the Session it was handed. That worker owns the Session from
    then on; the openers learn this through `on_abandon` (an interrupted wait
    abandons it the same way), not from catching this exception.
    """


class _NoRedirectSession(requests.Session):
    """Leave redirects entirely to this script, including their unread bodies.

    Requests otherwise consumes a redirect body while constructing Response.next
    even with stream=True and allow_redirects=False, before our byte limits or
    redirect policy can inspect the response.
    """

    def __init__(self) -> None:
        super().__init__()
        # Never store cookies: a Session reused through _ApiSessionPool must
        # send exactly what a fresh one would.
        self.cookies.set_policy(DefaultCookiePolicy(allowed_domains=[]))

    def resolve_redirects(self, resp, req, **kwargs):
        return iter(())


def _new_session() -> requests.Session:
    """Build a Session for one request at a time (see DeadlineExceeded)."""
    session = _NoRedirectSession()
    session.headers["User-Agent"] = USER_AGENT
    session.headers["Accept-Encoding"] = "identity"
    session.trust_env = False
    return session


def _run_deadline_job(
    action: Callable[[], Any],
    deliver: Callable[[bool, Any], bool],
) -> bool:
    try:
        value = action()
        succeeded = True
    except BaseException as exc:
        value = exc
        succeeded = False
    return deliver(succeeded, value)


class _DeadlineWorker:
    """One reusable daemon worker thread for deadline-bounded blocking ops.

    An operation that finishes on time returns this worker to its pool for
    later calls within the same create_post() run. One that is abandoned
    (DeadlineExceeded or KeyboardInterrupt) marks the worker detached so it
    finishes disposing its resources and exits rather than being reused.
    """

    def __init__(self, pool: "_ApiSessionPool") -> None:
        self._pool = pool
        self._jobs: queue.Queue[Optional[tuple[Callable[[], Any], Callable[[bool, Any], bool]]]] = (
            queue.Queue(maxsize=1)
        )
        self.thread = threading.Thread(
            target=self._loop,
            name="bsky-download-operation",
            daemon=True,
        )

    def _loop(self) -> None:
        while True:
            job = self._jobs.get()
            if job is None:
                return
            action, deliver = job
            if not _run_deadline_job(action, deliver) or not self._pool.return_worker(self):
                return

    def submit(
        self,
        action: Callable[[], Any],
        deliver: Callable[[bool, Any], bool],
    ) -> None:
        self._jobs.put_nowait((action, deliver))

    def stop(self) -> None:
        try:
            self._jobs.put_nowait(None)
        except queue.Full:
            pass


class _InFlightLookup:
    """Synchronizes concurrent callers coalescing onto one idempotent XRPC GET."""

    def __init__(self) -> None:
        self.done = threading.Event()
        self.value: Any = _UNSET
        self.error: Optional[BaseException] = None
        self.deadline_limited = False


class _ApiSessionPool:
    """Idle API Sessions by origin, reused within one create_post run.

    Reuse keeps the TCP+TLS connection warm across the run's XRPC calls to the
    PDS and the record service. A Session is leased by one request at a time
    and only given back after a request that completed cleanly; one that was
    abandoned stays its worker's, and one that failed is closed, so the
    ownership rule in DeadlineExceeded is unchanged. A Session idle longer than
    API_SESSION_MAX_IDLE_SECONDS is closed instead of reused: a server may
    drop an idle keep-alive connection (Node.js does after 5 s), and a POST
    sent into one that just closed fails rather than being retried.

    The pool also recycles idle daemon workers for _run_before_download_deadline
    during the run so each API call does not create two fresh OS threads
    (abandoned workers are never returned, and close() stops all idle workers),
    and coalesces duplicate resolveHandle and getRecord lookups across concurrent
    post-assembly stages within the same run.
    """

    _MAX_IDLE_WORKERS = MENTION_RESOLUTION_WORKERS

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._idle: Dict[str, List[tuple[float, requests.Session]]] = {}
        self._idle_workers: List[_DeadlineWorker] = []
        self._resolved_handles: Dict[tuple[str, str], Optional[str]] = {}
        self._inflight_handles: Dict[tuple[str, str], _InFlightLookup] = {}
        self._records: Dict[tuple[str, str], Dict[str, Any]] = {}
        self._inflight_records: Dict[tuple[str, str], _InFlightLookup] = {}
        self._closed = False

    def lease(self, origin: str) -> requests.Session:
        now = time.monotonic()
        cutoff = now - API_SESSION_MAX_IDLE_SECONDS
        stale: List[requests.Session] = []
        session: Optional[requests.Session] = None
        with self._lock:
            idle = self._idle.get(origin)
            if idle:
                # Entries are appended chronologically; drop all expired
                # sessions from the oldest end so stale sockets never linger
                # beneath fresher ones.
                first_fresh = 0
                while first_fresh < len(idle) and idle[first_fresh][0] < cutoff:
                    stale.append(idle[first_fresh][1])
                    first_fresh += 1
                if first_fresh:
                    del idle[:first_fresh]
                if idle:
                    _, session = idle.pop()  # most recently used first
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

    def lease_worker(self) -> Optional[_DeadlineWorker]:
        with self._lock:
            if self._idle_workers:
                return self._idle_workers.pop()
        return None

    def return_worker(self, worker: _DeadlineWorker) -> bool:
        with self._lock:
            if not self._closed and len(self._idle_workers) < self._MAX_IDLE_WORKERS:
                self._idle_workers.append(worker)
                return True
        return False

    def _coalesce_lookup(
        self,
        key: tuple[str, str],
        cache: Dict[tuple[str, str], Any],
        inflight: Dict[tuple[str, str], _InFlightLookup],
        fetcher: Callable[[], Any],
        *,
        clone: Optional[Callable[[Any], Any]] = None,
        skip_deadline_none: bool = False,
        wait_operation: Optional[str] = None,
    ) -> Any:
        with self._lock:
            if key in cache:
                cached = cache[key]
                return cached if clone is None else clone(cached)
            slot = inflight.get(key)
            if slot is None:
                slot = _InFlightLookup()
                inflight[key] = slot
                leader = True
            else:
                leader = False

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
                deadline_limited = isinstance(exc, DeadlineExceeded) and (
                    outer_deadline is not None and time.monotonic() >= outer_deadline
                )
                if isinstance(exc, Exception) and not deadline_limited:
                    with self._lock:
                        slot.error = exc
                raise
            finally:
                with self._lock:
                    inflight.pop(key, None)
                slot.done.set()

        caller_deadline = _DOWNLOAD_DEADLINE.get()
        if caller_deadline is not None:
            if wait_operation is None:
                while not slot.done.is_set():
                    remaining = caller_deadline - time.monotonic()
                    if remaining <= 0:
                        return None
                    slot.done.wait(timeout=remaining)
            else:
                while not slot.done.is_set():
                    remaining = _remaining_download_time(caller_deadline, wait_operation)
                    slot.done.wait(timeout=remaining)
        else:
            slot.done.wait()
        if slot.error is not None:
            raise slot.error
        if slot.value is not _UNSET and not slot.deadline_limited:
            return slot.value if clone is None else clone(slot.value)
        return fetcher()

    def resolve_handle(
        self,
        pds_url: str,
        handle: str,
        fetcher: Callable[[str, str], Optional[str]],
    ) -> Optional[str]:
        normalized = handle.lower()
        return self._coalesce_lookup(
            (pds_url.rstrip("/"), normalized),
            self._resolved_handles,
            self._inflight_handles,
            lambda: fetcher(pds_url, normalized),
            skip_deadline_none=True,
        )

    def get_record(
        self,
        record_service_url: str,
        uri: str,
        fetcher: Callable[[str, str], Dict[str, Any]],
    ) -> Dict[str, Any]:
        return self._coalesce_lookup(
            (record_service_url.rstrip("/"), uri),
            self._records,
            self._inflight_records,
            lambda: fetcher(record_service_url, uri),
            clone=_clone_json_value,
            wait_operation="waiting for getRecord",
        )

    def close(self) -> None:
        with self._lock:
            self._closed = True
            sessions = [session for idle in self._idle.values() for _, session in idle]
            self._idle.clear()
            workers = list(self._idle_workers)
            self._idle_workers.clear()
            self._resolved_handles.clear()
            self._records.clear()
        for worker in workers:
            worker.stop()
        _close_quietly(*sessions)


# Set by create_post for the length of one run; elsewhere every API request
# builds and closes its own Session.
_API_SESSION_POOL: ContextVar[Optional[_ApiSessionPool]] = ContextVar(
    "bsky_api_session_pool", default=None
)


def _session_origin(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def _close_quietly(*closeables: Any) -> None:
    for closeable in closeables:
        if closeable is None:
            continue
        try:
            closeable.close()
        except Exception:
            pass


_DOWNLOAD_DEADLINE: ContextVar[Optional[float]] = ContextVar(
    "_DOWNLOAD_DEADLINE",
    default=None,
)
_NETWORK_TIMEOUT_SUBJECT: ContextVar[str] = ContextVar(
    "_NETWORK_TIMEOUT_SUBJECT",
    default="External download",
)
# Validated public addresses by A-label host, for one link card: its page,
# every redirect hop (an http:// to https:// one included: the port plays no
# part in which addresses a name has) and its og:image. A host met again is
# neither looked up again nor able to answer differently within the card.
_RESOLVED_ADDRESSES: ContextVar[Optional[Dict[str, List[str]]]] = ContextVar(
    "_RESOLVED_ADDRESSES",
    default=None,
)
class _ResponseCleanup:
    """Closes one streamed response and its Session, exactly once.

    A body read abandoned by its waiter (deadline or interrupt) hands this to
    its worker and marks it handed off, so the code that opened the response
    leaves both open for the worker whatever exception, if any, reaches it.
    """

    def __init__(self, *closeables: Any):
        self._closeables = closeables
        self.handed_off = False

    def close(self) -> None:
        _close_quietly(*self._closeables)

    def hand_off(self) -> None:
        self.handed_off = True


# Set while a streamed response is open (see _ResponseCleanup).
_ABANDONED_RESPONSE_CLEANUP: ContextVar[Optional[_ResponseCleanup]] = ContextVar(
    "_ABANDONED_RESPONSE_CLEANUP",
    default=None,
)
# RFC 6052 well-known NAT64 prefix. Disjoint from the local-use 64:ff9b:1::/48.
_WELL_KNOWN_NAT64_NETWORK = ipaddress.IPv6Network("64:ff9b::/96")
def _clone_json_value(root: Any) -> Any:
    """Iteratively deep-copy decoded JSON containers without Python recursion."""
    if not isinstance(root, (dict, list)):
        return root
    cloned_root: Any = {} if isinstance(root, dict) else []
    stack: List[tuple[Any, Any]] = [(root, cloned_root)]
    while stack:
        source, target = stack.pop()
        if isinstance(source, dict):
            for key, val in source.items():
                if isinstance(val, (dict, list)):
                    child: Any = {} if isinstance(val, dict) else []
                    target[key] = child
                    stack.append((val, child))
                else:
                    target[key] = val
        else:
            for val in source:
                if isinstance(val, (dict, list)):
                    child = {} if isinstance(val, dict) else []
                    target.append(child)
                    stack.append((val, child))
                else:
                    target.append(val)
    return cloned_root


# Special-purpose ranges that no web server is reached at, refused by prefix
# because ipaddress classifies them differently from one Python release to
# the next (CVE-2024-4032 fixed some in 3.11.10 / 3.12.4; ORCHIDv2 and DRIP
# count as global on 3.13; 3fff::/20 and 5f00::/16 are newer than some
# releases' tables). Membership is False across IP versions, never an error.
_NON_PUBLIC_SPECIAL_NETWORKS = tuple(ipaddress.ip_network(network) for network in (
    "192.0.0.0/24",    # IETF protocol assignments
    "192.88.99.0/24",  # deprecated 6to4 relay anycast
    "198.18.0.0/15",   # benchmarking
    "100::/64",        # discard-only
    # IETF IPv6 protocol assignments (RFC 2928, non-globally-reachable per IANA):
    # covers Teredo (2001::/32), local/anycast PCP/TURN/SRP (2001:1::/32),
    # benchmarking (2001:2::/48), AMT (2001:3::/32), ORCHID/ORCHIDv2
    # (2001:10::/28, 2001:20::/28), and DRIP (2001:30::/28).
    "2001::/23",
    "3fff::/20",       # documentation (RFC 9637)
    "5f00::/16",       # SRv6 SIDs
    "::ffff:0:0/96",   # IPv4-mapped (DNS answers are converted to IPv4 first)
    "::ffff:0:0:0/96", # IPv4-translated (SIIT)
    "64:ff9b:1::/48",  # local-use IPv4/IPv6 translation
    # 6to4: whether ipaddress counts 2002::/16 as private depends on the
    # Python release (3.10 and early 3.11 do not).
    "2002::/16",
))
_NON_PUBLIC_IPV4_NETWORKS = tuple(
    network for network in _NON_PUBLIC_SPECIAL_NETWORKS if network.version == 4
)
_NON_PUBLIC_IPV6_NETWORKS = tuple(
    network for network in _NON_PUBLIC_SPECIAL_NETWORKS if network.version == 6
)


def _bracketed_host(host: str, port: Optional[int]) -> str:
    """A URL authority: an IPv6 literal goes in brackets, then any port."""
    authority = f"[{host}]" if ":" in host else host
    return authority if port is None else f"{authority}:{port}"


def _api_url(pds_url: str, method: str) -> str:
    base = normalize_service_url(
        pds_url, service_name="API service", allow_insecure=True
    )
    return f"{base}/xrpc/{method}"


def _url_for_log(url: str) -> str:
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
        port = parsed.port
    except (TypeError, ValueError):
        return "<redacted URL>"
    # Requests ends the authority at a backslash, urlparse does not, so text
    # after one ("https://cdn.example\\token/x") would print as the "host".
    if not parsed.scheme or not hostname or "\\" in parsed.netloc:
        return "<redacted URL>"
    if len(hostname) > MAX_HOSTNAME_LENGTH:  # no real host: keep the log short
        hostname = hostname[:MAX_HOSTNAME_LENGTH] + "…"
    authority = _bracketed_host(hostname, port)
    suffix = "/…" if parsed.path not in ("", "/") else parsed.path
    # Escaped here, so every caller can print it: urlparse keeps C1 controls
    # and bidi overrides in a host ("https://evil\x9b2J\u202e.com/").
    return _terminal_safe(f"{parsed.scheme.lower()}://{authority}{suffix}")


def _parse_url(url: str) -> ParseResult:
    """Parse and check an http(s) URL; every URL the script uses is one."""
    if len(url) > MAX_URL_LENGTH:
        raise ValueError(f"URL exceeds {MAX_URL_LENGTH} characters")
    if (
        not url
        or URL_FORBIDDEN_CHARACTER_REGEX.search(url)
        or INVALID_PERCENT_ESCAPE_REGEX.search(url)
    ):
        raise ValueError("Invalid URL")
    try:
        parsed = urlparse(url)
    except ValueError as exc:
        raise ValueError("Invalid URL") from exc
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("URL must use one of these schemes: http, https")
    # urlparse ends the authority only at "/", "?" or "#", but requests and
    # urllib3 also end it at a backslash: "http://evil.com\.localhost" would
    # be checked as host "evil.com\.localhost" yet sent to evil.com.
    if "\\" in parsed.netloc:
        raise ValueError("URL authority must not contain a backslash")
    if not parsed.hostname:
        raise ValueError("URL has no host")
    if len(parsed.hostname.removesuffix(".")) > MAX_HOSTNAME_LENGTH:
        raise ValueError(f"URL host exceeds {MAX_HOSTNAME_LENGTH} characters")
    # An empty DNS label ("https://.../x", "a..b", ".a") names no host; one
    # trailing root dot is fine. IP literals contain no empty labels either.
    if not all(parsed.hostname.removesuffix(".").split(".")):
        raise ValueError("URL has an invalid host")
    # Any userinfo, even an empty one ("https://@host", "https://:@host"):
    # username and password are "" then, which a truthiness test misses.
    if "@" in parsed.netloc:
        raise ValueError("URL must not include credentials")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("URL has an invalid port") from exc
    if port == 0:  # urlparse already refuses anything above 65535
        raise ValueError("URL has an invalid port")
    return parsed


def _is_loopback_hostname(hostname: str) -> bool:
    """Whether plain HTTP to this host can only reach this machine.

    Only a loopback IP literal, or "localhost" exactly, which the system's
    hosts file answers. Anything else goes to the resolver, which may ask
    DNS: "127.0.0.1." is no IP literal to getaddrinfo, and neither
    "localhost." nor "pds.localhost" is in a standard hosts file, so a rogue
    DNS answer could send the app password, in clear text, anywhere.
    """
    if hostname.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def _normalize_service_url_uncached(
    service_url: str,
    service_name: str,
    allow_insecure: bool,
) -> str:
    # Service URLs are operator-supplied, never chosen by post content, so
    # they deliberately skip the public-address SSRF check. HTTPS is required
    # unless explicitly opted out for loopback.
    cleaned = service_url.strip()
    parsed = _parse_url(cleaned)
    if "%" in (parsed.hostname or ""):
        raise ValueError(f"Invalid {service_name} URL host")
    # urlparse drops empty ";", "?", and "#" delimiters, so check raw too.
    if (
        parsed.path not in ("", "/")
        or any(sep in cleaned for sep in (";", "?", "#"))
    ):
        raise ValueError(
            f"{service_name} URL must be only a scheme and host, "
            "without path/query/fragment"
        )
    hostname = _ascii_hostname(parsed.hostname or "")
    scheme = parsed.scheme.lower()
    if scheme != "https" and not allow_insecure:
        raise ValueError(
            f"Refusing to use a non-HTTPS {service_name} URL "
            "(use --allow-insecure-pds only for local testing)"
        )
    if scheme != "https" and not _is_loopback_hostname(hostname):
        raise ValueError(
            f"Insecure {service_name} URLs are limited to localhost or loopback IPs"
        )
    # Rebuilt from the host that was checked, not echoed from the input:
    # "127。0。0。1" (ideographic full stops) is checked as 127.0.0.1, and every
    # later request must name that same host.
    return f"{scheme}://{_bracketed_host(hostname, parsed.port)}"


@lru_cache(maxsize=64)
def _normalize_service_url_cached(
    service_url: str,
    service_name: str,
    allow_insecure: bool,
) -> str:
    return _normalize_service_url_uncached(service_url, service_name, allow_insecure)


def normalize_service_url(
    service_url: str,
    *,
    service_name: str,
    allow_insecure: bool = False,
) -> str:
    if isinstance(service_url, str) and _ascii_hostname is _DEFAULT_ASCII_HOSTNAME:
        return _normalize_service_url_cached(service_url, service_name, bool(allow_insecure))
    return _normalize_service_url_uncached(service_url, service_name, bool(allow_insecure))


def _remaining_download_time(
    deadline: float,
    operation: str,
    *,
    subject: Optional[str] = None,
) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        label = _NETWORK_TIMEOUT_SUBJECT.get() if subject is None else subject
        raise DeadlineExceeded(f"{label} timed out while {operation}")
    return remaining


@contextmanager
def _network_deadline(timeout: float, *, subject: str) -> Iterator[float]:
    """Scope one network operation to a wall-clock deadline.

    An inner call never extends an outer one: the effective deadline is the
    earlier of the two, so a link-card fetch cannot outlive the budget of the
    operation that started it. Both context variables are restored on exit.
    """
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError(f"{subject} timeout must be a positive finite number")
    outer_deadline = _DOWNLOAD_DEADLINE.get()
    requested_deadline = time.monotonic() + timeout
    deadline = (
        requested_deadline
        if outer_deadline is None
        else min(requested_deadline, outer_deadline)
    )
    deadline_token = _DOWNLOAD_DEADLINE.set(deadline)
    subject_token = _NETWORK_TIMEOUT_SUBJECT.set(subject)
    try:
        yield deadline
    finally:
        _NETWORK_TIMEOUT_SUBJECT.reset(subject_token)
        _DOWNLOAD_DEADLINE.reset(deadline_token)


def _run_before_download_deadline(
    action: Callable[[], Any],
    deadline: float,
    operation: str,
    *,
    dispose_abandoned: Optional[Callable[[Any], None]] = None,
    on_abandon: Optional[Callable[[], None]] = None,
) -> Any:
    """Run one blocking operation without allowing it past the total deadline.

    On timeout the blocking call is abandoned in its daemon worker thread while
    the caller raises DeadlineExceeded. The abandoned worker keeps whatever
    Session it was handed, and because a Session serves one request at a time
    and an abandoned one is never reused (_new_session, _ApiSessionPool), it
    cannot interfere with any later request. Callers may
    therefore catch a timeout and continue; they must only avoid closing the
    Session the worker was given. The worker is abandoned on DeadlineExceeded
    and also when the wait itself is interrupted (KeyboardInterrupt or any
    other BaseException in the calling thread). Whenever it is, `on_abandon`
    runs first, synchronously, before anything propagates, so the caller knows
    the worker's resources are no longer its to close; and `dispose_abandoned`
    runs exactly once: with the worker's result (or None if it failed) as soon
    as the worker is done, so those resources are released only when nothing
    is still using them.
    """
    def dispose(succeeded: bool, value: Any) -> None:
        if dispose_abandoned is not None:
            try:
                dispose_abandoned(value if succeeded else None)
            except Exception:
                pass

    # Do not launch work when an inherited deadline has already expired. The
    # caller treats this like any other DeadlineExceeded and leaves cleanup to
    # `dispose_abandoned`, so run it here: no worker will.
    try:
        _remaining_download_time(deadline, operation)
    except DeadlineExceeded:
        if on_abandon is not None:
            on_abandon()
        dispose(False, None)
        raise

    outcome: queue.Queue[tuple[bool, Any]] = queue.Queue(maxsize=1)
    state_lock = threading.Lock()
    abandoned = False

    def abandon_pending_outcome() -> None:
        nonlocal abandoned
        if on_abandon is not None:
            on_abandon()
        with state_lock:
            abandoned = True
            try:
                late_outcome = outcome.get_nowait()
            except queue.Empty:
                return
        # The worker already finished, so it will not dispose of anything.
        dispose(*late_outcome)

    def deliver(succeeded: bool, value: Any) -> bool:
        with state_lock:
            if not abandoned:
                outcome.put_nowait((succeeded, value))
                return True
        dispose(succeeded, value)
        return False

    context = copy_context()

    def run_in_context() -> Any:
        return context.run(action)

    pool = _API_SESSION_POOL.get()
    pooled_worker = pool.lease_worker() if pool is not None else None
    thread: Optional[threading.Thread] = None
    submitted = False
    try:
        if pooled_worker is not None:
            pooled_worker.submit(run_in_context, deliver)
            submitted = True
        elif pool is not None:
            fresh_worker = _DeadlineWorker(pool)
            thread = fresh_worker.thread
            fresh_worker.submit(run_in_context, deliver)
            # Started inside the try: thread.start() itself blocks until the
            # thread is running, and an interrupt there leaves a live worker.
            thread.start()
            submitted = True
        else:
            thread = threading.Thread(
                target=_run_deadline_job,
                args=(run_in_context, deliver),
                name="bsky-download-operation",
                daemon=True,
            )
            thread.start()
            submitted = True
        succeeded, value = outcome.get(
            timeout=_remaining_download_time(deadline, operation)
        )
    except queue.Empty as exc:
        abandon_pending_outcome()
        raise DeadlineExceeded(
            f"{_NETWORK_TIMEOUT_SUBJECT.get()} timed out while {operation}"
        ) from exc
    except BaseException as exc:
        if not submitted:
            if pooled_worker is not None:
                # Interrupted between lease_worker() and submit(): stop the
                # leased worker and keep resource ownership with the caller.
                pooled_worker.stop()
                raise
            # If thread.start() failed before launching an OS thread (e.g.
            # RuntimeError / EAGAIN), no worker exists to run dispose_abandoned:
            # leave ownership with the caller so it cleans up synchronously.
            if isinstance(exc, Exception) and thread is not None and thread.ident is None:
                raise
        # Our own deadline expired (DeadlineExceeded), or the wait (or
        # thread.start() after spawning) was interrupted: the worker keeps
        # running, so hand its resources over.
        abandon_pending_outcome()
        raise

    if not succeeded:
        raise value
    return value


# === SSRF Protection & Pinned HTTPS ===


def _isatap_ipv4_address(
    address: ipaddress.IPv6Address,
) -> Optional[ipaddress.IPv4Address]:
    """The IPv4 address an ISATAP address tunnels to, if it is one.

    ISATAP (RFC 5214) interface ID: ::0:5efe:a.b.c.d or ::200:5efe:a.b.c.d
    (the u bit). IPv4-mapped and -translated addresses, 6to4 and Teredo are
    refused by prefix, and NAT64 judged by its own IPv4, before this is asked.
    """
    if (int(address) >> 32) & 0xFDFFFFFF != 0x00005EFE:
        return None
    return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)


def _is_public_unicast_address(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    special = (
        _NON_PUBLIC_IPV6_NETWORKS
        if isinstance(address, ipaddress.IPv6Address)
        else _NON_PUBLIC_IPV4_NETWORKS
    )
    if any(address in network for network in special):
        return False
    if isinstance(address, ipaddress.IPv6Address):
        # A zone ("%eth0") names a local interface: only meaningful for
        # link-local scope, and never part of a public destination.
        if address.scope_id is not None:
            return False
        if address in _WELL_KNOWN_NAT64_NETWORK:
            # On a DNS64/NAT64 network every public host resolves into this
            # prefix, and Python reports the whole /96 as is_reserved -- which
            # would refuse every link-card and og:image fetch on IPv6-only
            # networks. Such an address *is* its embedded IPv4, so judge it by
            # that instead, which keeps 64:ff9b::169.254.169.254 refused.
            return _is_public_unicast_address(
                ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
            )
    excluded = (
        address.is_private,
        address.is_loopback,
        address.is_link_local,
        address.is_multicast,
        address.is_reserved,
        address.is_unspecified,
        getattr(address, "is_site_local", False),
    )
    if not address.is_global or any(excluded):
        return False
    if isinstance(address, ipaddress.IPv6Address):
        tunnelled = _isatap_ipv4_address(address)
        return tunnelled is None or _is_public_unicast_address(tunnelled)
    return True


def _resolve_public_url(url: str) -> tuple[ParseResult, str, List[str]]:
    """Parse, normalize, and resolve a URL to validated public IP targets."""
    parsed = _parse_url(url)
    # "%" only ever starts an IPv6 zone ("[fe80::1%eth0]") or a percent-escape
    # in a host; neither names a public host, and a zone would go out in Host.
    if "%" in (parsed.hostname or ""):
        raise ValueError(f"Refusing to fetch {_url_for_log(url)!r}: invalid host")
    scheme = parsed.scheme.lower()
    port = EXTERNAL_FETCH_PORTS[scheme]
    if parsed.port not in (None, port):
        raise ValueError(
            f"Refusing to fetch port {parsed.port} of {_url_for_log(url)!r}: "
            f"only the {scheme} default port {port} is fetched"
        )
    # Resolve the same A-label that TLS sends as SNI and authenticates. The raw
    # Unicode name would go through CPython's IDNA2003 codec, which encodes
    # some labels ('ß', ZWJ) differently.
    hostname = _ascii_hostname(parsed.hostname or "")
    try:
        literal_ip: Optional[ipaddress.IPv4Address | ipaddress.IPv6Address] = (
            ipaddress.ip_address(hostname)
        )
    except ValueError:
        literal_ip = None
    if literal_ip is not None:
        if not _is_public_unicast_address(literal_ip):
            raise ValueError(
                f"Refusing to fetch non-public address {literal_ip} for host {hostname!r}"
            )
        return parsed, hostname, [str(literal_ip)]

    # "example.com." and "example.com" are one host within a card.
    cache_key = hostname.removesuffix(".")
    cache = _RESOLVED_ADDRESSES.get()
    cached = None if cache is None else cache.get(cache_key)
    if cached is not None:
        return parsed, hostname, list(cached)

    def resolve() -> Any:
        return socket.getaddrinfo(
            hostname,
            port,
            type=socket.SOCK_STREAM,
        )

    try:
        deadline = _DOWNLOAD_DEADLINE.get()
        infos = (
            resolve()
            if deadline is None
            else _run_before_download_deadline(
                resolve,
                deadline,
                f"resolving {hostname!r}",
            )
        )
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve {hostname!r}: {exc}") from exc

    addresses: List[str] = []
    for info in infos:
        address = info[4][0]
        ip = ipaddress.ip_address(address)
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if not _is_public_unicast_address(ip):
            raise ValueError(
                f"Refusing to fetch non-public address {ip} for host {hostname!r}"
            )
        normalized = str(ip)
        if normalized not in addresses:
            addresses.append(normalized)
    if not addresses:
        raise ValueError(f"Could not resolve {hostname!r} to an IP address")
    addresses = _interleave_address_families(addresses)
    if cache is not None:
        cache[cache_key] = list(addresses)
    return parsed, hostname, addresses


def _public_url_addresses(url: str) -> tuple[ParseResult, List[str]]:
    """Resolve a URL once and return only validated public connection targets."""
    parsed, _, addresses = _resolve_public_url(url)
    return parsed, addresses


_DEFAULT_PUBLIC_URL_ADDRESSES = _public_url_addresses


def _interleave_address_families(addresses: List[str]) -> List[str]:
    """Alternate IPv6 and IPv4, keeping the resolver's order within each.

    The family the resolver listed first stays first (RFC 8305, section 4), so
    a broken family costs one connect timeout rather than every attempt:
    only the first MAX_DOWNLOAD_ADDRESS_ATTEMPTS addresses are ever tried.
    """
    first_is_v6 = bool(addresses) and ":" in addresses[0]
    primary = [address for address in addresses if (":" in address) == first_is_v6]
    secondary = [address for address in addresses if (":" in address) != first_is_v6]
    interleaved: List[str] = []
    for index in range(max(len(primary), len(secondary))):
        interleaved += primary[index:index + 1] + secondary[index:index + 1]
    return interleaved


def _ascii_hostname(hostname: str) -> str:
    # A DNS name never exceeds 253 characters, whatever its script. Refusing
    # longer input first keeps attacker-chosen hostnames (redirect targets,
    # og:image URLs) away from the resolver, from error messages, and from
    # idna's slow paths on over-long input (CVE-2024-3651, CVE-2026-45409).
    # Only one trailing dot (the DNS root) is free; rstrip(".") would let
    # "ü" + "." * 500_000 slip past the cap into idna and the error message.
    if len(hostname.removesuffix(".")) > MAX_HOSTNAME_LENGTH:
        raise ValueError(f"Hostname exceeds {MAX_HOSTNAME_LENGTH} characters")
    try:
        return str(ipaddress.ip_address(hostname))
    except ValueError:
        pass
    # Leave already-ASCII hostnames untouched: the stdlib "idna" codec is
    # IDNA2003 and rejects perfectly resolvable names (e.g. underscore labels
    # used by some CDNs), so only internationalized names are A-label encoded.
    # Use the IDNA2008 `idna` package (a transitive dependency of requests) and
    # surface a clear error instead of a cryptic UnicodeError on bad input.
    if hostname.isascii():
        # Only DNS labels reach the resolver: urlparse lets "!$&'()*+,;=" and
        # the like through in a host, and getaddrinfo might try anything.
        if not all(
            HOST_LABEL_REGEX.fullmatch(label)
            for label in hostname.removesuffix(".").split(".")
        ):
            raise ValueError(f"Invalid hostname: {hostname!r}")
        return hostname
    try:
        return idna.encode(hostname, uts46=True).decode("ascii")
    except idna.IDNAError as exc:
        raise ValueError(f"Invalid internationalized hostname: {hostname!r}") from exc


_DEFAULT_ASCII_HOSTNAME = _ascii_hostname


def _pinned_url(parsed: ParseResult, address: str) -> str:
    """Replace the URL authority with a previously validated IP literal."""
    return urlunparse(parsed._replace(netloc=_bracketed_host(address, parsed.port)))


class _PinnedSslContextPool:
    """Idle SSLContexts for pinned adapters, keyed by CA bundle path.

    Loading the CA bundle (about 150 certificates) takes about 8 ms, and every
    address attempt on every redirect hop builds an adapter. A context is
    leased to one adapter at a time and comes back only when that adapter is
    done with it, so live and abandoned adapters never share one.
    """

    def __init__(self, max_idle: int = 2):
        self._lock = threading.Lock()
        self._idle: Dict[str, List[Any]] = {}
        self._max_idle = max_idle

    def lease(self, ca_bundle: str) -> Any:
        with self._lock:
            idle = self._idle.get(ca_bundle)
            if idle:
                return idle.pop()
        context = create_urllib3_context()
        context.load_verify_locations(ca_bundle)
        return context

    def give_back(self, ca_bundle: str, context: Any) -> None:
        with self._lock:
            idle = self._idle.setdefault(ca_bundle, [])
            if len(idle) < self._max_idle:
                idle.append(context)


_PINNED_SSL_CONTEXTS = _PinnedSslContextPool()


class _PinnedHTTPSAdapter(HTTPAdapter):
    """Connect to an IP literal while authenticating the URL's original hostname.

    The whole SSRF pinning scheme rests on urllib3 honouring two pool options:
    `server_hostname` (the SNI name sent in the TLS handshake) and
    `assert_hostname` (the name the presented certificate is verified against).
    Passing these via `connection_pool_kw` is supported by urllib3 >= 2, which
    requirements.txt pins; older releases handle them differently, so the pin is
    load-bearing rather than cosmetic.

    Each adapter also brings its own SSLContext. Without one, requests >= 2.32
    hands every pool its process-wide `_preloaded_ssl_context`, and urllib3
    sets `check_hostname = False` on whatever context it gets once
    `assert_hostname` is set: that would switch OpenSSL's own hostname check
    off for every later API request, and mutate a context shared with
    abandoned workers. A private context is touched by this adapter alone:
    it is leased from _PINNED_SSL_CONTEXTS, and only `release()`, called once
    the adapter's Session closed with no abandoned worker left using it, makes
    it available to a later adapter. It trusts the same CA bundle that
    requests' default context loads.
    """

    def __init__(self, hostname: str, *, _prevalidated: bool = False):
        # _ascii_hostname keeps a DNS root dot; urllib3 strips it from SNI but
        # not from assert_hostname, so no certificate would match "host.".
        self._hostname = (
            hostname if _prevalidated else _ascii_hostname(hostname).removesuffix(".")
        )
        self._ca_bundle = _requests_ca_bundle()
        self._ssl_context: Optional[Any] = _PINNED_SSL_CONTEXTS.lease(self._ca_bundle)
        # One pinned address serves one request, so one connection suffices.
        super().__init__(pool_connections=1, pool_maxsize=1)

    def release(self) -> None:
        """Return the context for reuse; only once nothing can still use it."""
        context, self._ssl_context = self._ssl_context, None
        if context is not None:
            _PINNED_SSL_CONTEXTS.give_back(self._ca_bundle, context)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs["ssl_context"] = self._ssl_context
        pool_kwargs["assert_hostname"] = self._hostname
        pool_kwargs["server_hostname"] = self._hostname
        super().init_poolmanager(connections, maxsize, block, **pool_kwargs)


_DEFAULT_PINNED_HTTPS_ADAPTER = _PinnedHTTPSAdapter


@contextmanager
def _streamed_response_scope(
    response: requests.Response,
    session: requests.Session,
) -> Iterator[_ResponseCleanup]:
    """Bind _ABANDONED_RESPONSE_CLEANUP for one open streamed response."""
    cleanup = _ResponseCleanup(response, session)
    token = _ABANDONED_RESPONSE_CLEANUP.set(cleanup)
    try:
        yield cleanup
    finally:
        _ABANDONED_RESPONSE_CLEANUP.reset(token)


@contextmanager
def _open_pinned_response(
    url: str,
    timeout: float,
) -> Iterator[requests.Response]:
    """Open one response using one of a bounded set of validated addresses."""
    if _public_url_addresses is _DEFAULT_PUBLIC_URL_ADDRESSES:
        parsed, hostname, addresses = _resolve_public_url(url)
    else:
        parsed, addresses = _public_url_addresses(url)
        hostname = _ascii_hostname(parsed.hostname or "")
    deadline = _DOWNLOAD_DEADLINE.get()
    attempts = addresses[:MAX_DOWNLOAD_ADDRESS_ATTEMPTS]
    scheme = parsed.scheme.lower()
    hostname_no_dot = hostname.removesuffix(".")
    host_port = None if parsed.port == EXTERNAL_FETCH_PORTS.get(scheme) else parsed.port
    host_header = _bracketed_host(hostname_no_dot, host_port)
    connecting_to = f"connecting to {_url_for_log(url)!r}"
    for attempt, address in enumerate(attempts, start=1):
        session = _new_session()
        connecting = _ResponseCleanup()
        adapter: Optional[_PinnedHTTPSAdapter] = None

        def close_session() -> None:
            session.close()
            if adapter is not None:
                adapter.release()

        try:
            if scheme == "https":
                adapter = (
                    _PinnedHTTPSAdapter(hostname_no_dot, _prevalidated=True)
                    if _PinnedHTTPSAdapter is _DEFAULT_PINNED_HTTPS_ADAPTER
                    else _PinnedHTTPSAdapter(hostname_no_dot)
                )
                session.mount("https://", adapter)
            remaining = (
                timeout
                if deadline is None
                else _remaining_download_time(deadline, connecting_to)
            )
            left = len(attempts) - attempt + 1
            request_timeout: Any = (
                (min(DOWNLOAD_CONNECT_ATTEMPT_SECONDS, remaining / left), remaining)
                if attempt < len(attempts)
                else remaining
            )

            def request() -> requests.Response:
                return session.get(
                    _pinned_url(parsed, address),
                    headers={"Host": host_header},
                    timeout=request_timeout,
                    stream=True,
                    allow_redirects=False,
                )

            response = (
                request()
                if deadline is None
                else _run_before_download_deadline(
                    request,
                    deadline,
                    connecting_to,
                    dispose_abandoned=(
                        lambda late_response, owned=session: _close_quietly(
                            late_response, owned
                        )
                    ),
                    on_abandon=connecting.hand_off,
                )
            )
        except DeadlineExceeded:
            if not connecting.handed_off:
                close_session()
            raise
        except requests.RequestException as exc:
            close_session()
            if deadline is not None:
                _remaining_download_time(deadline, connecting_to)
            if attempt < len(attempts):
                continue
            raise requests.RequestException(
                "External download request failed for "
                f"{_url_for_log(url)!r} ({type(exc).__name__})"
            ) from exc
        except BaseException:
            if not connecting.handed_off:
                close_session()
            raise

        with _streamed_response_scope(response, session) as cleanup:
            try:
                yield response
            finally:
                if not cleanup.handed_off:
                    response.close()
                    close_session()
        return


# === Bounded Response Streaming & XRPC Client ===


def _urllib3_has_bounded_decoding() -> bool:
    # Fail closed on older/unrecognized versions (GHSA-gh4c-6fx4-qh6g fixed in 2.8.0).
    version = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", _URLLIB3_VERSION)
    return version is not None and tuple(map(int, version.groups())) >= (2, 8, 0)


def _set_response_socket_timeout(resp: requests.Response, timeout: float) -> None:
    """Best-effort tighten the live socket timeout to match remaining budget."""
    raw = getattr(resp, "raw", None)
    if raw is None:
        return
    fp = getattr(raw, "_fp", None)
    buffered = getattr(fp, "fp", None)
    sock = getattr(getattr(buffered, "raw", None), "_sock", None)
    if sock is None:
        sock = getattr(getattr(raw, "_connection", None), "sock", None)
    settimeout = getattr(sock, "settimeout", None)
    if settimeout is not None:
        try:
            settimeout(max(0.001, timeout))
        except OSError:
            pass


_UNSET = object()


def _read_response_body(
    resp: requests.Response,
    max_bytes: int,
    *,
    html_head_only: bool = False,
    meta_charset_out: Optional[List[Optional[str]]] = None,
) -> bytes:
    """Read a response body of at most `max_bytes` (or just the HTML head)."""
    # Unstripped to match urllib3's decoder lookup (padded values get no decoder).
    content_encoding = resp.headers.get("Content-Encoding", "").lower()
    if content_encoding not in DECODABLE_CONTENT_ENCODINGS:
        raise ValueError(
            "Refusing remote response with undecodable Content-Encoding "
            f"{content_encoding[:MAX_ECHOED_HEADER_CHARS]!r}"
        )
    is_encoded = content_encoding not in ("", "identity")
    if is_encoded and not _urllib3_has_bounded_decoding():
        raise ValueError(
            "Refusing compressed response: urllib3 2.8.0 or newer is required "
            "for bounded decompression"
        )

    try:
        declared: Optional[int] = int(resp.headers.get("Content-Length", ""))
    except ValueError:
        declared = None
    if declared is not None and declared < 0:
        raise ValueError("Remote response declares a negative Content-Length")
    if (
        declared is not None
        and not is_encoded
        and declared > max_bytes
        and not html_head_only
    ):
        raise ValueError(
            f"Remote response declares {declared} bytes, above {max_bytes} limit"
        )

    deadline = _DOWNLOAD_DEADLINE.get()
    timeout_subject = _NETWORK_TIMEOUT_SUBJECT.get()

    def tighten_socket_deadline() -> None:
        if deadline is not None:
            remaining = _remaining_download_time(
                deadline, "reading the response body", subject=timeout_subject
            )
            _set_response_socket_timeout(resp, remaining)

    def read_head() -> bytes:
        head = _HeadPrefix(max_bytes)
        if deadline is not None:
            head.set_deadline(deadline, subject=timeout_subject)
        tighten_socket_deadline()
        for chunk in resp.iter_content(DOWNLOAD_CHUNK_SIZE):
            if chunk and head.feed(chunk):
                break
            tighten_socket_deadline()
        result = head.result()
        if meta_charset_out is not None:
            meta_charset_out[:] = [head.meta_charset]
        return result

    def read_body() -> bytes:
        body = bytearray()
        tighten_socket_deadline()
        for chunk in resp.iter_content(DOWNLOAD_CHUNK_SIZE):
            if not chunk:
                tighten_socket_deadline()
                continue
            if len(body) + len(chunk) > max_bytes:
                raise ValueError(f"Remote response exceeds {max_bytes} bytes")
            body.extend(chunk)
            tighten_socket_deadline()
        return bytes(body)

    reader = read_head if html_head_only else read_body
    if deadline is None:
        return reader()
    cleanup = _ABANDONED_RESPONSE_CLEANUP.get()
    return _run_before_download_deadline(
        reader,
        deadline,
        "reading the response body",
        dispose_abandoned=(
            None if cleanup is None else lambda _late_body: cleanup.close()
        ),
        on_abandon=None if cleanup is None else cleanup.hand_off,
    )


def _redirect_target(resp: requests.Response, current_url: str) -> str:
    # http.client keeps trailing whitespace in a header value; HTTP says the
    # optional whitespace (space, tab) around it is not part of the URL.
    location = (resp.headers.get("Location") or "").strip(" \t")
    if not location:
        raise ValueError(
            f"Redirect from {_url_for_log(current_url)!r} missing Location header"
        )
    # Before urljoin, as for og:image: collapsing "../" segments is slow.
    if len(location) > MAX_URL_LENGTH:
        raise ValueError(f"Redirect target exceeds {MAX_URL_LENGTH} characters")
    return urljoin(current_url, location)


# Real Content-Type values are a few dozen characters. Python's email header
# parser is quadratic in the ";"s inside an unclosed quote, and a server may
# send many Content-Type headers that urllib3 joins into one multi-megabyte
# value: hours of CPU, in a parse the deadline cannot stop.
MAX_CONTENT_TYPE_CHARS = 1024


def _charset_from_content_type(content_type: Optional[str]) -> Optional[str]:
    """Extract a charset label from a Content-Type header, if it declares one.

    An implausibly long header declares nothing; the page's own <meta> or
    the later candidates decide instead.
    """
    if not content_type or len(content_type) > MAX_CONTENT_TYPE_CHARS:
        return None
    # The email parser honours quoted-strings, so a ";" or "charset=" inside
    # another parameter's quoted value is not mistaken for this one, and the
    # first charset wins, as in browsers.
    header = _HeaderMessage()
    header["Content-Type"] = content_type
    charset = header.get_param("charset")
    if not isinstance(charset, str):  # absent, or an RFC 2231 tuple
        return None
    return charset.strip().strip("'") or None


def _safe_download(
    url: str,
    max_bytes: int,
    timeout: float = 10,
    *,
    allowed_content_types: Optional[frozenset[str]] = None,
    html_head_only: bool = False,
    meta_charset_out: Optional[List[Optional[str]]] = None,
) -> tuple[bytes, str, Optional[str]]:
    """Fetch a URL through pinned public addresses and return (body, final_url, content_type)."""
    with _network_deadline(timeout, subject="External download") as deadline:
        visited: set[str] = set()
        current = url
        redirects_followed = 0
        while True:
            _remaining_download_time(
                deadline,
                f"fetching {_url_for_log(current)!r}",
            )
            if current in visited:
                raise ValueError(
                    f"Redirect loop detected at {_url_for_log(current)!r}"
                )
            visited.add(current)
            with _open_pinned_response(current, timeout) as resp:
                status_code = resp.status_code
                if status_code in REDIRECT_STATUS_CODES:
                    if redirects_followed >= MAX_REDIRECTS:
                        raise ValueError(
                            f"Too many redirects (> {MAX_REDIRECTS}) "
                            f"following {_url_for_log(url)!r}"
                        )
                    redirects_followed += 1
                    redirect_url = _redirect_target(resp, current)
                    if (
                        current.lower().startswith("https:")
                        and _parse_url(redirect_url).scheme.lower() != "https"
                    ):
                        raise ValueError(
                            "Refusing HTTPS-to-HTTP redirect from "
                            f"{_url_for_log(current)!r} to "
                            f"{_url_for_log(redirect_url)!r}"
                        )
                    current = redirect_url
                    continue
                if not 200 <= status_code < 300:
                    raise requests.RequestException(
                        "External download returned HTTP "
                        f"{status_code} for {_url_for_log(current)!r}"
                    )
                media_type = (
                    resp.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
                )
                if (
                    allowed_content_types is not None
                    and media_type
                    and media_type not in allowed_content_types
                ):
                    raise ValueError(
                        f"Refusing {media_type[:MAX_ECHOED_HEADER_CHARS]!r} response from "
                        f"{_url_for_log(current)!r}"
                    )
                return (
                    _read_response_body(
                        resp,
                        max_bytes,
                        html_head_only=html_head_only,
                        meta_charset_out=meta_charset_out,
                    ),
                    current,
                    resp.headers.get("Content-Type"),
                )


@contextmanager
def _open_api_response(
    method: str,
    url: str,
    *,
    timeout: float,
    operation: str,
    **request_kwargs: Any,
) -> Iterator[requests.Response]:
    """Open and close one streamed API response under a wall-clock deadline."""
    outer_deadline = _DOWNLOAD_DEADLINE.get()
    pool = _API_SESSION_POOL.get()
    origin = _session_origin(url)
    with _network_deadline(timeout, subject="API request") as deadline:
        session = pool.lease(origin) if pool is not None else _new_session()
        completed = False
        response: Optional[requests.Response] = None
        connecting = _ResponseCleanup()
        cleanup: Optional[_ResponseCleanup] = None
        request_timeout = timeout

        def request() -> requests.Response:
            return session.request(
                method,
                url,
                timeout=request_timeout,
                allow_redirects=False,
                stream=True,
                **request_kwargs,
            )

        try:
            if outer_deadline is not None:
                request_timeout = min(
                    timeout, _remaining_download_time(deadline, operation)
                )
            response = _run_before_download_deadline(
                request,
                deadline,
                operation,
                dispose_abandoned=(
                    lambda late_response: _close_quietly(late_response, session)
                ),
                on_abandon=connecting.hand_off,
            )
            with _streamed_response_scope(response, session) as cleanup:
                yield response
            completed = True
        finally:
            if not connecting.handed_off and not (
                cleanup is not None and cleanup.handed_off
            ):
                if response is not None:
                    _close_quietly(response)
                if (
                    completed
                    and pool is not None
                    and getattr(response, "_content_consumed", False)
                ):
                    pool.give_back(origin, session)
                else:
                    _close_quietly(session)


class XrpcError(requests.HTTPError):
    """An XRPC call answered with an error status; keeps the server's error name."""

    def __init__(
        self,
        message: str,
        *,
        response: requests.Response,
        error_name: Optional[str],
        hint: Optional[str] = None,
    ):
        super().__init__(message, response=response)
        self.error_name = error_name
        self.hint = hint


def _print_verbose_error_body(body: Any) -> None:
    """Print an error body for --verbose: compact, iterative, and bounded in size."""
    if body is None:
        print("<error body could not be read>", file=sys.stderr)
        return
    limit = MAX_VERBOSE_ERROR_BODY_CHARS
    count_limit = limit * 4
    parts: List[str] = []
    kept = omitted = 0
    stopped_early = False

    def emit(piece: str) -> bool:
        nonlocal kept, omitted, stopped_early
        if kept < limit:
            take = limit - kept
            parts.append(piece[:take])
            kept += min(len(piece), take)
            omitted += max(0, len(piece) - take)
        else:
            omitted += len(piece)
        if omitted > count_limit:
            stopped_early = True
            return False
        return True

    # Stack entries: (0, value), (1, literal), (2, iter, is_dict, is_first)
    stack: List[Any] = [(0, body)]
    try:
        while stack:
            frame = stack.pop()
            kind = frame[0]
            if kind == 1:
                if not emit(frame[1]):
                    break
            elif kind == 2:
                iterator, is_dict, is_first = frame[1], frame[2], frame[3]
                item = next(iterator, _UNSET)
                if item is _UNSET:
                    if not emit("}" if is_dict else "]"):
                        break
                else:
                    stack.append((2, iterator, is_dict, False))
                    if is_dict:
                        key, val = item
                        stack.extend(((0, val), (1, ": "), (0, key if isinstance(key, str) else str(key))))
                    else:
                        stack.append((0, item))
                    if not is_first:
                        stack.append((1, ", "))
            else:
                value = frame[1]
                if isinstance(value, (list, tuple)):
                    if not emit("["):
                        break
                    stack.append((2, iter(value), False, True))
                elif isinstance(value, dict):
                    if not emit("{"):
                        break
                    stack.append((2, iter(value.items()), True, True))
                elif isinstance(value, str) and len(value) > count_limit:
                    emit(json.dumps(value[:limit]))
                    stopped_early = True
                    break
                elif not emit(json.dumps(value)):
                    break
    except (TypeError, ValueError, RecursionError):
        print("<error body too deeply nested to print>", file=sys.stderr)
        return
    text = "".join(parts)
    if stopped_early:
        text = f"{text}… (truncated)"
    elif omitted:
        text = f"{text}… ({omitted:,} more characters)"
    print(text, file=sys.stderr)


def _raise_for_xrpc(
    resp: requests.Response,
    method: str,
    *,
    label: Optional[str] = None,
    hints: Optional[Dict[str, str]] = None,
    verbose: bool = False,
) -> None:
    """Refuse a redirected or failed API response, reporting what the server said.

    A 3xx is never followed: the request may carry credentials or a blob.
    Errors are raised with the XRPC error name and message; `hints` maps
    lower-cased error names to a remedy, kept as the error's `hint`.
    """
    if 300 <= resp.status_code < 400:
        raise ValueError(f"Refusing redirect from {method} request")
    # Not resp.ok: that passes 1xx (e.g. 101) and 600-999 as success.
    if 200 <= resp.status_code < 300:
        return
    body = _error_response_body(resp, keep_raw=verbose)
    if verbose:
        _print_verbose_error_body(body)
    error_name = _api_error_name(body)
    hint = (hints or {}).get((error_name or "").lower())
    # _api_error_summary already sanitizes the server's text.
    raise XrpcError(
        f"{label or method} failed with HTTP {resp.status_code}"
        f"{_api_error_summary(body)}.",
        response=resp,
        error_name=error_name,
        hint=hint,
    )


def _decode_json(body: bytes, context: str) -> Any:
    # The byte cap does not bound nesting depth: a few tens of KB of brackets
    # exhaust the recursion limit, so that failure is reported like any other
    # malformed body. (JSONDecodeError and UnicodeDecodeError are ValueErrors.)
    try:
        return json.loads(body)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"{context} returned a non-JSON response") from exc


def _decode_json_object(body: bytes, context: str) -> Dict[str, Any]:
    data = _decode_json(body, context)
    if not isinstance(data, dict):
        raise ValueError(f"{context} returned an unexpected JSON shape")
    return data


def _json_object(resp: requests.Response, context: str) -> Dict[str, Any]:
    return _decode_json_object(
        _read_response_body(resp, MAX_API_RESPONSE_BYTES), context
    )


def _error_response_body(resp: requests.Response, *, keep_raw: bool = False) -> Any:
    """Best-effort body of an error response; never hides the status itself.

    A body that is not JSON is decoded as text only with `keep_raw` (--verbose
    prints it); nothing else reads it.
    """
    # The status line already arrived, so a body that cannot be read (cut
    # off, undecodable, timed out) must not turn a definite 4xx into a
    # transport error: createRecord would retry a rejected post, and
    # getRecord's 404 would no longer mean "not found". A timed-out read
    # marks its response handed off, so the opener will not close it.
    try:
        body = _read_response_body(resp, MAX_API_RESPONSE_BYTES)
    except (ValueError, requests.RequestException):
        return None
    try:
        return _decode_json(body, "error response")
    except ValueError:
        if not keep_raw:
            return None
        # Decode only a bounded prefix for --verbose so an 8 MB non-JSON error
        # body is never decoded and JSON-escaped in full just to print 64 KiB.
        sample = body[:MAX_VERBOSE_ERROR_BODY_CHARS + 1]
        return {"raw": sample.decode("UTF-8", errors="replace")}


def _api_error_name(body: Any) -> Optional[str]:
    if not isinstance(body, dict):
        return None
    error_name = body.get("error")
    return error_name if isinstance(error_name, str) and error_name else None


def _api_error_summary(body: Any) -> str:
    """Render an XRPC error body as a short ` (Name: message)` suffix."""
    error_name = _api_error_name(body)
    if error_name is None:
        return ""
    safe_name = _terminal_safe(_grapheme_safe_prefix(error_name, MAX_ERROR_NAME_CHARS))
    message = body.get("message")  # a dict: _api_error_name found an error name
    message = message.strip() if isinstance(message, str) else ""
    if message:
        detail = _terminal_safe(_grapheme_safe_prefix(message, MAX_ERROR_DETAIL_CHARS))
        return f" ({safe_name}: {detail})"
    return f" ({safe_name})"


# Login failures are the most common thing a first-time user hits, and the raw
# XRPC error name rarely explains the fix.
LOGIN_ERROR_HINTS = {
    "authfactortokenrequired": (
        "This account has email two-factor authentication enabled, which the "
        "account password cannot bypass. Use an APP password instead, created "
        "at https://bsky.app/settings/app-passwords."
    ),
    "authenticationrequired": (
        "Check ATP_AUTH_HANDLE, and that ATP_AUTH_PASSWORD is a current, "
        "unrevoked app password from https://bsky.app/settings/app-passwords."
    ),
    "accounttakedown": "This account has been taken down by its host.",
    "ratelimitexceeded": "The PDS is rate limiting sign-ins; wait and retry.",
}


def bsky_login_session(pds_url: str, handle: str, password: str) -> Dict:
    with _open_api_response(
        "POST",
        _api_url(pds_url, "com.atproto.server.createSession"),
        timeout=30,
        operation="waiting for createSession response headers",
        json={"identifier": handle, "password": password},
    ) as resp:
        # Surface what the PDS actually said. Without this an expired app
        # password and an account needing a 2FA code look identical.
        _raise_for_xrpc(resp, "createSession", label="Login", hints=LOGIN_ERROR_HINTS)
        data = _json_object(resp, "createSession")
    access_token, did = data.get("accessJwt"), data.get("did")
    # The tokens become Authorization headers and the DID the repo that
    # createRecord writes to, which its answer and any recovery getRecord
    # lookup are checked against, so a blank or malformed token or a non-DID
    # value is refused here rather than sent on or echoed. None is quoted: two
    # are credentials. A missing refresh token only means no logout.
    if not _is_bearer_token(access_token):
        raise ValueError("createSession response has a missing or malformed accessJwt")
    if data.get("refreshJwt") is not None and not _is_bearer_token(data["refreshJwt"]):
        raise ValueError("createSession response has a malformed refreshJwt")
    if not _is_did(did):
        raise ValueError("createSession response has a missing or malformed did")
    return data


def bsky_logout_session(pds_url: str, refresh_token: str) -> None:
    """Revoke the login's refresh token so it does not outlive this run.

    Best effort: a failure only means the session expires on the PDS's own
    schedule, which is exactly what happened before this call existed.
    """
    if not _is_bearer_token(refresh_token):
        _warn("warning: could not end the login session (malformed refresh token); "
              "it will expire on its own.")
        return
    try:
        with _open_api_response(
            "POST",
            _api_url(pds_url, "com.atproto.server.deleteSession"),
            timeout=10,
            operation="waiting for deleteSession response headers",
            headers={"Authorization": "Bearer " + refresh_token},
        ) as resp:
            _raise_for_xrpc(resp, "deleteSession")
    except (requests.RequestException, ValueError) as exc:
        # The request carries the refresh token in a header, and errors about
        # header values (Requests' InvalidHeader, http.client's ValueError)
        # quote them: only the server's own (already sanitized) explanation
        # and transport errors are shown.
        quotes_headers = isinstance(exc, (requests.exceptions.InvalidHeader, ValueError))
        detail = type(exc).__name__ if quotes_headers else f"{type(exc).__name__}: {exc}"
        _warn(f"warning: could not end the login session ({detail}); it will expire on its own.")


def _warn(message: str) -> None:
    """Print one terminal-safe warning line from any thread.

    Post assembly runs its stages concurrently; print() issues the text and
    the newline as separate writes, so two warnings could interleave.
    """
    sys.stderr.write(_terminal_safe(message) + "\n")


# === Concurrency & Rich-Text Facets ===


def _run_concurrently(
    tasks: List[Optional[Callable[[], Any]]],
    *,
    max_workers: Optional[int] = None,
) -> List[Any]:
    """Run independent network tasks at once; return their results in order.

    A None task has no work and yields None; when at most one task has work,
    it runs in the caller's thread.

    Each task runs inside its own copy of the caller's context, so deadlines
    and labels set by the caller still apply, on at most `max_workers` daemon
    threads (one per task by default). Every task is waited for, then the
    first failure in task order is raised, so the error reported does not
    depend on which task happened to fail first. Daemon threads (not a
    ThreadPoolExecutor, whose exit hook joins its workers) keep Ctrl-C prompt:
    an interrupted wait leaves the tasks to their own deadlines and never
    delays exit.
    """
    active = [index for index, task in enumerate(tasks) if task is not None]
    if len(active) <= 1:
        # Nothing to overlap: run it here, without a thread.
        return [None if task is None else task() for task in tasks]
    results: List[Any] = [None] * len(tasks)
    failures: List[Optional[BaseException]] = [None] * len(tasks)
    contexts = {index: copy_context() for index in active}
    next_index = iter(active)
    index_lock = threading.Lock()

    def run() -> None:
        while True:
            with index_lock:
                index = next(next_index, None)
            if index is None:
                return
            try:
                results[index] = contexts[index].run(tasks[index])
            except BaseException as exc:  # re-raised in the caller's thread
                failures[index] = exc

    workers = len(active) if max_workers is None else max(1, min(max_workers, len(active)))
    threads = []
    for number in range(workers):
        thread = threading.Thread(target=run, name=f"bsky-task-{number}", daemon=True)
        thread.start()
        threads.append(thread)
    for thread in threads:
        thread.join()
    for failure in failures:
        if failure is not None:
            raise failure
    return results


def _byte_offsets(text: str) -> List[int]:
    if text.isascii():
        return list(range(len(text) + 1))
    offsets = [0]
    for character in text:
        offsets.append(offsets[-1] + len(character.encode("UTF-8")))
    return offsets


# Invisible format characters that glue the text on both sides into one word.
WORD_GLUE_CHARACTERS = frozenset("\u00ad\u200c\u200d\u2060")
# A zero-width space is a break opportunity: it ends a word as a space would.
ZERO_WIDTH_SPACE = "\u200b"


def _visible_neighbour(text: str, index: int, step: int) -> Optional[str]:
    """The character at `index`, looking past invisible marks in direction `step`.

    BiDi marks, a stray BOM and other format characters are transparent (an
    RTL post routinely puts U+200E before a link), so the character beyond
    them decides; a joiner is returned itself, and a zero-width space or the
    end of the text gives None, a boundary.
    """
    while 0 <= index < len(text):
        character = text[index]
        if character in WORD_GLUE_CHARACTERS:
            return character
        if character == ZERO_WIDTH_SPACE:
            return None
        if unicodedata.category(character) != "Cf":
            return character
        index += step
    return None


def _is_wordlike(character: Optional[str]) -> bool:
    if character is None:
        return False
    category = unicodedata.category(character)
    return (
        category[0] in ("L", "M", "N")
        or category == "Pc"
        or character in WORD_GLUE_CHARACTERS
    )


def _has_wordlike_boundary(text: str, index: int, step: int, blocked: str = "") -> bool:
    neighbour = _visible_neighbour(text, index, step)
    return (neighbour is not None and neighbour in blocked) or _is_wordlike(neighbour)


def parse_mentions(text: str, byte_offsets: Optional[List[int]] = None) -> List[Dict]:
    if byte_offsets is None:
        byte_offsets = _byte_offsets(text)
    mentions: List[Dict] = []
    for match in MENTION_REGEX.finditer(text):
        start, end = match.span(1)
        if _has_wordlike_boundary(text, start - 1, -1, "@") or _has_wordlike_boundary(text, end, 1, "@"):
            continue
        # Only sentence punctuation is trimmed; anything else invalid in the
        # candidate rejects it whole rather than shortening it to another handle.
        handle = match.group(1)[1:].rstrip(".")
        end = start + 1 + len(handle)
        if len(handle) > MAX_HOSTNAME_LENGTH or HANDLE_REGEX.fullmatch(handle) is None:
            continue
        mentions.append(
            {
                "start": byte_offsets[start],
                "end": byte_offsets[end],
                "handle": handle,
            }
        )
    return mentions


def _is_trailing_url_punctuation(character: str) -> bool:
    if character in TRAILING_URL_PUNCTUATION or character in _BIDI_FORMAT_CHARACTERS:
        return True
    # Typographic quotes (“…”, «…», ‘…’), non-ASCII closing brackets
    # (）」】), and non-ASCII sentence punctuation (… 。 、 ！ ？) wrap or end
    # a link in prose; they are never its last character.
    category = unicodedata.category(character)
    return not character.isascii() and category in ("Pi", "Pf", "Pe", "Po")


def _trim_url_match(url: str) -> str:
    # Nothing to trim unless the URL ends in punctuation or a closing bracket.
    if not url or not (
        _is_trailing_url_punctuation(url[-1]) or url[-1] in URL_CLOSING_TO_OPENING
    ):
        return url
    # A closing bracket stays only when it closes a bracket opened inside the
    # URL. Matching is left to right, so whether a closer is matched never
    # depends on what follows it, and trimming the tail cannot change it.
    depth = dict.fromkeys(URL_CLOSING_TO_OPENING.values(), 0)
    unmatched_closers = set()
    for index, character in enumerate(url):
        if character in depth:
            depth[character] += 1
        elif (opening := URL_CLOSING_TO_OPENING.get(character)) is not None:
            if depth[opening]:
                depth[opening] -= 1
            else:
                unmatched_closers.add(index)
    end = len(url)
    while end and (
        _is_trailing_url_punctuation(url[end - 1]) or end - 1 in unmatched_closers
    ):
        end -= 1
    return url[:end]


def parse_urls(text: str) -> List[Dict]:
    return _scan_urls(text, _byte_offsets(text))[0]


def _scan_urls(
    text: str,
    byte_offsets: List[int],
) -> tuple[List[Dict], List[tuple[int, int]]]:
    """Link spans, and the byte spans of every URL-shaped run, in one pass.

    Nothing inside a URL-shaped run, valid link or not, is a mention or tag:
    a rejected URL such as "https://example.com/50%/@alice.bsky.social" must
    stay plain text, not lose its link and gain a mention of the handle in
    its path. Every link lies inside its own run.
    """
    spans: List[Dict] = []
    url_like: List[tuple[int, int]] = []
    for match in URL_REGEX.finditer(text):
        url_like.append((byte_offsets[match.start(1)], byte_offsets[match.end(1)]))
        if _has_wordlike_boundary(text, match.start(1) - 1, -1, "/"):
            continue
        url = _trim_url_match(match.group(1))
        try:
            _parse_url(url)
        except ValueError:
            continue
        start = match.start(1)
        spans.append(
            {"start": byte_offsets[start], "end": byte_offsets[start + len(url)], "url": url}
        )
    return spans, url_like


def _strip_tag_trailing_punctuation(tag: str) -> str:
    end = len(tag)
    while end and unicodedata.category(tag[end - 1]).startswith("P"):
        end -= 1
    return tag[:end]


def _valid_tag_value(tag: str) -> bool:
    if (
        not tag
        # U+FE0F only as the first character, as in the official composer
        # ("#\u2764\ufe0flove" stays a tag).
        or tag[0] == "\ufe0f"
        or len(tag.encode("UTF-8")) > MAX_TAG_BYTES
        # HASHTAG_REGEX already ends a tag at U+20E2 and at the format and
        # space characters (soft hyphen, word joiner, zero-width ones) that
        # the categories catch; this keeps direct callers to the same rule.
        or "\u20e2" in tag
        or any(
            unicodedata.category(character).startswith(("C", "Z"))
            for character in tag
        )
    ):
        return False
    # Only nonspacing/enclosing marks can safely be discounted here. Spacing
    # marks (Mc) include exceptions such as U+102B that start new graphemes.
    # With controls/separators excluded above, Mn/Me join the preceding cluster;
    # a leading run of marks still counts once. Other multi-codepoint clusters
    # (flags, Hangul, emoji modifiers) remain conservatively overcounted.
    grapheme_upper_bound = sum(
        unicodedata.category(character) not in ("Mn", "Me")
        for character in tag
    ) + int(unicodedata.category(tag[0]) in ("Mn", "Me"))
    if grapheme_upper_bound > MAX_TAG_GRAPHEMES:
        return False
    # Only ASCII 0-9 count as digits here, as in the official composer's regex:
    # str.isdigit() would also reject tags such as "#²".
    return any(
        not "0" <= character <= "9"
        and not unicodedata.category(character).startswith("P")
        for character in tag
    )


def parse_hashtags(text: str, byte_offsets: Optional[List[int]] = None) -> List[Dict]:
    if byte_offsets is None:
        byte_offsets = _byte_offsets(text)
    spans: List[Dict] = []
    for match in HASHTAG_REGEX.finditer(text):
        tag = _strip_tag_trailing_punctuation(match.group(3))
        if not _valid_tag_value(tag):
            continue
        start_character = match.start(2)
        end_character = start_character + len(match.group(2)) + len(tag)
        spans.append(
            {
                "start": byte_offsets[start_character],
                "end": byte_offsets[end_character],
                "tag": tag,
            }
        )

    for match in CASHTAG_REGEX.finditer(text):
        # Two intentional asymmetries with hashtags (whose byte span covers the
        # leading '#' but whose tag value omits it, per the Bluesky convention):
        # cashtags keep the leading '$' in both the span and the stored value,
        # and the ticker is upper-cased to match the official composer, so
        # "$tsla" is stored as "$TSLA". The span still covers the text as
        # typed -- the regex is ASCII-only, so case folding cannot change the
        # byte length and the offsets stay exact.
        ticker = match.group(2).upper()
        start_character = match.start(2) - 1
        end_character = match.end(2)
        spans.append(
            {
                "start": byte_offsets[start_character],
                "end": byte_offsets[end_character],
                "tag": "$" + ticker,
            }
        )
    # A cashtag can sit inside a hashtag ("#foo($TSLA)"); facets must never
    # overlap, so the earlier span wins (the hashtag, on a tie: stable sort).
    occupied: List[tuple[int, int]] = []
    return [
        span
        for span in sorted(spans, key=lambda span: span["start"])
        if _reserve_span(span, occupied)
    ]


def make_facet(match: Dict, feature: Dict) -> Dict:
    return {
        "index": {"byteStart": match["start"], "byteEnd": match["end"]},
        "features": [feature],
    }


def _resolve_handle(pds_url: str, handle: str) -> Optional[str]:
    try:
        with _open_api_response(
            "GET",
            _api_url(pds_url, "com.atproto.identity.resolveHandle"),
            timeout=10,
            operation="waiting for resolveHandle response headers",
            params={"handle": handle},
        ) as resp:
            # A redirect is never followed, and an error means "unresolved".
            if not 200 <= resp.status_code < 300:
                return None
            data = _json_object(resp, "resolveHandle")
    except (requests.RequestException, ValueError):
        # An unresolvable handle stays plain text, timeouts included.
        return None
    did = data.get("did")
    return did if _is_did(did) else None


def _span_insert_index(
    start: int,
    end: int,
    occupied: List[tuple[int, int]],
) -> tuple[int, bool]:
    index = bisect_left(occupied, (start, end))
    overlaps = (
        (index > 0 and occupied[index - 1][1] > start)
        or (index < len(occupied) and end > occupied[index][0])
    )
    return index, overlaps


def _reserve_span(span: Dict, occupied: List[tuple[int, int]]) -> bool:
    start, end = span["start"], span["end"]
    if start >= end:
        return False
    index, overlaps = _span_insert_index(start, end, occupied)
    if overlaps:
        return False
    occupied.insert(index, (start, end))
    return True


def _resolve_handle_pooled(pds_url: str, handle: str) -> Optional[str]:
    pool = _API_SESSION_POOL.get()
    if pool is None:
        return _resolve_handle(pds_url, handle)
    return pool.resolve_handle(pds_url, handle, lambda pds, h: _resolve_handle(pds, h))


def _resolve_handles(pds_url: str, handles: List[str]) -> Dict[str, Optional[str]]:
    """Resolve distinct handles concurrently under one overall deadline.

    Each task runs in a copy of the caller's context, so every lookup inherits
    the shared deadline; _network_deadline never lets an inner call outlive
    it. Once it passes, lookups still pending fail fast and resolve to None.
    """
    if not handles:
        return {}
    with _network_deadline(
        MAX_MENTION_RESOLUTION_SECONDS,
        subject="Mention resolution",
    ):
        # Daemon threads, as for every concurrent stage: Ctrl-C during the
        # lookups exits at once instead of waiting out their timeouts.
        dids = _run_concurrently(
            [lambda handle=handle: _resolve_handle_pooled(pds_url, handle) for handle in handles],
            max_workers=MENTION_RESOLUTION_WORKERS,
        )
    return dict(zip(handles, dids))


def parse_facets(pds_url: str, text: str) -> List[Dict]:
    byte_offsets = _byte_offsets(text)
    links, url_like = _scan_urls(text, byte_offsets)
    # Links need no reservation: no two URL-shaped runs overlap, and mentions
    # and tags are kept out of every run.
    facets = [
        make_facet(u, {"$type": "app.bsky.richtext.facet#link", "uri": u["url"]})
        for u in links
    ]
    occupied: List[tuple[int, int]] = []

    def outside_urls(span: Dict) -> bool:
        return not _span_insert_index(span["start"], span["end"], url_like)[1]

    # Handles are case-insensitive, so each distinct one is looked up once.
    mentions = [m for m in parse_mentions(text, byte_offsets) if outside_urls(m)]
    resolved_handles = _resolve_handles(
        pds_url,
        list(dict.fromkeys(m["handle"].lower() for m in mentions)),
    )
    unresolved = [
        handle for handle, did in resolved_handles.items() if did is None
    ]
    if unresolved:
        shown = ", ".join(f"@{handle}" for handle in unresolved[:5])
        more = f" and {len(unresolved) - 5} more" if len(unresolved) > 5 else ""
        _warn(
            f"warning: could not resolve {shown}{more}; "
            "posting as plain text without a mention link."
        )
    for m in mentions:
        did = resolved_handles[m["handle"].lower()]
        if did and _reserve_span(m, occupied):
            facets.append(
                make_facet(
                    m,
                    {"$type": "app.bsky.richtext.facet#mention", "did": did},
                )
            )
    facets.extend(
        make_facet(h, {"$type": "app.bsky.richtext.facet#tag", "tag": h["tag"]})
        for h in parse_hashtags(text, byte_offsets)
        if outside_urls(h) and _reserve_span(h, occupied)
    )
    return sorted(facets, key=lambda facet: facet["index"]["byteStart"])


# === AT URI & Record Validation ===


def _validate_at_identifier(identifier: str) -> None:
    if _is_did(identifier):
        return
    if (
        identifier == identifier.lower()
        and len(identifier) <= MAX_HOSTNAME_LENGTH
        and HANDLE_REGEX.fullmatch(identifier)
    ):
        return
    raise ValueError("AT URI authority must be a normalized DID or handle")


def _truncate_for_error(text: str, limit: int = MAX_ERROR_DETAIL_CHARS) -> str:
    if len(text) <= limit:
        return text
    return _grapheme_safe_prefix(text, limit) + "…"


def _at_uri_for_error(uri: str) -> str:
    """Bounded, credential-redacted snippet of an invalid at:// URI for errors."""
    body = uri[5:] if uri.startswith("at://") else uri
    for sep in ("?", "#"):
        if sep in body:
            head, _ = body.split(sep, 1)
            body = f"{head}{sep}…"
            break
    authority, slash, rest = body.partition("/")
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
        body = f"{authority}/{rest}" if slash else authority
    rendered = f"at://{body}" if uri.startswith("at://") else body
    return _truncate_for_error(rendered)


def _validate_nsid(nsid: str) -> None:
    authority, separator, _name = nsid.rpartition(".")
    if (
        not separator
        or len(nsid) > 317
        or len(authority) > MAX_HOSTNAME_LENGTH
        or NSID_REGEX.fullmatch(nsid) is None
    ):
        raise ValueError(f"Invalid NSID in AT URI: {_truncate_for_error(nsid)!r}")


def _validate_record_key(record_key: str) -> None:
    if (
        record_key in (".", "..")
        or RECORD_KEY_REGEX.fullmatch(record_key) is None
    ):
        raise ValueError(
            f"Invalid record key in AT URI: {_truncate_for_error(record_key)!r}"
        )


def _parse_at_uri(parsed: ParseResult, uri: str) -> Dict:
    # parse_uri has capped the length at MAX_URL_LENGTH (8 KiB of ASCII).
    if not uri.isascii():
        raise ValueError("AT URI must contain only ASCII characters")
    if not uri.startswith("at://"):
        raise ValueError("AT URI must use the normalized lowercase at:// scheme")
    if (
        parsed.query
        or parsed.fragment
        or parsed.params
        or not parsed.netloc
        or "@" in parsed.netloc
    ):
        raise ValueError(f"Invalid AT URI format: {_at_uri_for_error(uri)}")
    path_parts = parsed.path.split("/")
    if len(path_parts) != 3 or path_parts[0] or not all(path_parts[1:]):
        raise ValueError(f"Invalid AT URI path: {_at_uri_for_error(uri)}")
    repo, collection, rkey = parsed.netloc, path_parts[1], path_parts[2]
    _validate_at_identifier(repo)
    _validate_nsid(collection)
    _validate_record_key(rkey)
    # urlparse drops an empty "?" or "#" (query and fragment both read ""), and
    # record_ref passes the URI on verbatim into replies and quote embeds, so
    # only the exact canonical spelling of the parsed parts is accepted.
    if uri != f"at://{repo}/{collection}/{rkey}":
        raise ValueError(f"Invalid AT URI format: {_at_uri_for_error(uri)}")
    return {"repo": repo, "collection": collection, "rkey": rkey}


def _parse_bsky_app_uri(parsed: ParseResult, uri: str) -> Dict:
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid Bluesky URL format: {_url_for_log(uri)}") from exc
    # An explicit ":443" is the https default and appears in URLs copied out of
    # some clients; any other port would change where the record is looked up.
    # Empty userinfo and an empty ";" parameter parse as "", so test the raw
    # authority/path before "?" or "#": neither "@" in netloc nor ";" path
    # parameters belong in a bsky.app record link, while query/fragment strings
    # (such as share parameters) may carry ";".
    before_query = uri.split("?", 1)[0].split("#", 1)[0]
    if (
        "@" in parsed.netloc
        or port not in (None, 443)
        or ";" in before_query
        or "//" in parsed.path
        or not parsed.path
        or parsed.path.endswith("/")
    ):
        raise ValueError(f"Invalid Bluesky URL format: {_url_for_log(uri)}")
    parts = tuple(part for part in parsed.path.split("/") if part)
    if len(parts) != 4 or parts[0] != "profile":
        raise ValueError(f"Invalid Bluesky URL format: {_url_for_log(uri)}")
    _, repo, collection, rkey = parts
    # Handles are case-insensitive and links copied by hand may be mixed-case;
    # DIDs are case-sensitive and must be left exactly as written; a "DID:"
    # prefix in any case is left alone too, so it is refused (DIDs use a
    # lowercase scheme) rather than folded into some other, lowercased DID.
    # Non-ASCII is refused before lower(), which would otherwise fold some of
    # it into ASCII ("\u212aate" -> "kate") and name a different account.
    if not repo.isascii():
        raise ValueError(f"Invalid Bluesky URL format: {_url_for_log(uri)}")
    if not repo.lower().startswith("did:"):
        repo = repo.lower()
    # Unlike an AT URI, a web link's path is not quoted back: the collection
    # and record key segments are only named, never echoed.
    mapped_collection = BSKY_APP_COLLECTIONS.get(collection)
    if mapped_collection is None:
        raise ValueError(
            "Unsupported Bluesky record path (expected post, lists or feed): "
            f"{_url_for_log(uri)}"
        )
    _validate_at_identifier(repo)
    try:
        _validate_record_key(rkey)
    except ValueError:
        raise ValueError(
            f"Invalid record key in Bluesky URL: {_url_for_log(uri)}"
        ) from None
    return {
        "repo": repo,
        "collection": mapped_collection,
        "rkey": rkey,
    }


def parse_uri(uri: str) -> Dict:
    if not isinstance(uri, str) or not uri:
        raise ValueError("Invalid URI format")
    # A reply's root URI comes from the parent post, which anyone could have
    # written; check the length cap before scanning with a regex.
    if len(uri) > MAX_URL_LENGTH:
        raise ValueError(f"URI exceeds {MAX_URL_LENGTH} characters")
    if URL_FORBIDDEN_CHARACTER_REGEX.search(uri):
        raise ValueError("Invalid URI format")
    try:
        parsed = urlparse(uri)
    except ValueError as exc:
        raise ValueError(f"Invalid URI format: {_url_for_log(uri)}") from exc
    if parsed.scheme.lower() == "at":
        return _parse_at_uri(parsed, uri)
    if parsed.scheme.lower() == "https" and parsed.hostname == "bsky.app":
        return _parse_bsky_app_uri(parsed, uri)
    raise ValueError(f"Unhandled URI format: {_url_for_log(uri)}")


def _require_did_at_uri(uri: Any, context: str) -> Dict:
    """Parse a record URI that must be at://<DID>/<collection>/<rkey>.

    A handle can be re-pointed at another account at any time, and a
    bsky.app link names one, so neither may stand in for a record in a stored
    reference or in a lookup whose answer is checked against the request.
    """
    parts = parse_uri(uri)
    if not uri.startswith("at://") or not _is_did(parts["repo"]):
        raise ValueError(f"{context} is not an at:// URI that names its repository by DID")
    return parts


def _did_addressed_uri(pds_url: str, uri: str) -> str:
    """The at://<DID>/... form of a reply or quote target given on the command line.

    A handle is resolved by the user's own PDS, not by the record service
    (which is not authenticated and can be any host): the record service is
    then asked for, and checked against, that exact DID, so it cannot answer
    with another account's post of the same record key.
    """
    parts = parse_uri(uri)
    repo = parts["repo"]
    if not _is_did(repo):
        did = _resolve_handle_pooled(pds_url, repo)
        if did is None:
            raise ValueError(f"Could not resolve @{_terminal_safe(repo)} through the PDS")
        repo = did
    return f"at://{repo}/{parts['collection']}/{parts['rkey']}"


def _validated_record_response(data: Dict, requested: Dict, context: str) -> Dict:
    """Return {uri, cid} from a response that must name the requested record.

    Every request names its repository by DID, and record_ref accepts only
    the canonical spelling of a URI, so the strings match exactly or the
    answer names another record.
    """
    if not isinstance(data.get("uri"), str) or not isinstance(data.get("cid"), str):
        raise ValueError(f"{context} response is missing uri or cid")
    try:
        ref = record_ref(data)
    except ValueError as exc:
        raise ValueError(
            f"{context} response contains an invalid record reference"
        ) from exc
    if ref["uri"] != (
        f"at://{requested['repo']}/{requested['collection']}/{requested['rkey']}"
    ):
        raise ValueError(f"{context} returned a different record than was requested")
    return ref


def _fetch_record_uncached(record_service_url: str, requested: Dict[str, str]) -> Dict:
    with _open_api_response(
        "GET",
        _api_url(record_service_url, "com.atproto.repo.getRecord"),
        timeout=10,
        operation="waiting for getRecord response headers",
        params=requested,
    ) as resp:
        _raise_for_xrpc(resp, "getRecord")
        data = _json_object(resp, "getRecord")
    _validated_record_response(data, requested, "getRecord")
    return data


def _get_record_by_parts(
    record_service_url: str, requested: Dict[str, str]
) -> Dict:
    pool = _API_SESSION_POOL.get()
    if pool is None:
        return _fetch_record_uncached(record_service_url, requested)
    canonical_uri = f"at://{requested['repo']}/{requested['collection']}/{requested['rkey']}"
    return pool.get_record(
        record_service_url,
        canonical_uri,
        lambda svc, _u: _fetch_record_uncached(svc, requested),
    )


def get_record(record_service_url: str, uri: str) -> Dict:
    requested = _require_did_at_uri(uri, "getRecord target")
    return _get_record_by_parts(record_service_url, requested)


_DEFAULT_GET_RECORD = get_record


def _base32_cid(raw_cid: bytes) -> str:
    """The multibase base32 (lower-case, unpadded) string form of a CID."""
    return "b" + base64.b32encode(raw_cid).decode("ASCII").lower().rstrip("=")


def _is_valid_sha256_cidv1(cid: Any, prefix: bytes) -> bool:
    # A 36-byte CIDv1 is 58 base32 characters, which take 6 "=" of padding.
    if not isinstance(cid, str) or re.fullmatch(r"b[a-z2-7]{58}", cid) is None:
        return False
    # Never a binascii.Error: the regex admits only base32 letters.
    raw_cid = base64.b32decode(cid[1:].upper() + "======")
    # The round trip refuses non-zero trailing bits, which decoding ignores.
    return raw_cid[:4] == prefix and _base32_cid(raw_cid) == cid


def _is_valid_record_cid(cid: str) -> bool:
    return _is_valid_sha256_cidv1(cid, b"\x01\x71\x12\x20")


def _is_valid_blob_cid(cid: Any) -> bool:
    return _is_valid_sha256_cidv1(cid, b"\x01\x55\x12\x20")


def _checked_record_cid(cid: str) -> str:
    if not _is_valid_record_cid(cid):
        raise ValueError("Record CID is not a blessed DAG-CBOR SHA-256 CID")
    return cid


def record_ref(record: Dict) -> Dict:
    uri = record.get("uri")
    cid = record.get("cid")
    if not isinstance(uri, str) or not isinstance(cid, str):
        raise ValueError("Record is missing uri or cid")
    _require_did_at_uri(uri, "Record URI")
    return {"uri": uri, "cid": _checked_record_cid(cid)}


def _require_post_collection(parts: Dict, context: str) -> Dict:
    if parts["collection"] != "app.bsky.feed.post":
        raise ValueError(f"{context} must reference an app.bsky.feed.post record")
    return parts


def _require_post_record(record: Dict, context: str) -> Dict:
    """The value of a record get_record returned for an app.bsky.feed.post URI.

    get_record has already checked that the answer names exactly the URI
    asked for, so only the record's own $type is left to check.
    """
    value = record.get("value")
    if not isinstance(value, dict) or value.get("$type") != "app.bsky.feed.post":
        raise ValueError(f"{context} is not an app.bsky.feed.post record")
    return value


def _reply_root_ref(record_service_url: str, parent_reply: Dict) -> Dict:
    root_ref = parent_reply.get("root")
    if not isinstance(root_ref, dict) or not isinstance(root_ref.get("uri"), str):
        raise ValueError("Parent reply reference is missing root.uri")
    # Taken from the parent post's own content, which anyone could have written.
    uri = root_ref["uri"]
    _require_post_collection(_require_did_at_uri(uri, "Reply root"), "Reply root")
    cid = root_ref.get("cid")
    if not isinstance(cid, str):
        # get_record checks that the answer names exactly this URI.
        root_record = get_record(record_service_url, uri)
        _require_post_record(root_record, "Reply root")
        cid = root_record["cid"]
    return {"uri": uri, "cid": _checked_record_cid(cid)}


def get_reply_refs(record_service_url: str, parent_uri: str) -> Dict:
    parts = _require_post_collection(parse_uri(parent_uri), "Reply parent")
    if get_record is _DEFAULT_GET_RECORD:
        if not parent_uri.startswith("at://") or not _is_did(parts["repo"]):
            raise ValueError(
                "getRecord target is not an at:// URI that names its repository by DID"
            )
        parent = _get_record_by_parts(record_service_url, parts)
        parent_ref = {"uri": parent["uri"], "cid": parent["cid"]}
    else:
        parent = get_record(record_service_url, parent_uri)
        parent_ref = record_ref(parent)
    value = _require_post_record(parent, "Reply parent")
    parent_reply = value.get("reply")
    if parent_reply is None:
        root = parent_ref
    elif isinstance(parent_reply, dict):
        root = _reply_root_ref(record_service_url, parent_reply)
    else:
        raise ValueError("Parent reply reference has an unexpected shape")
    return {"root": root, "parent": parent_ref}


# === Image Preflight, Isolated Worker & Blob Upload ===

# Single source of truth for functions running both in-process and inside the
# resource-bounded worker subprocess (no inspect.getsource disk reads).
_IMAGE_WORKER_FUNCTIONS_SOURCE = r'''
def _validate_image_dimensions(width: int, height: int) -> None:
    if width <= 0 or height <= 0:
        raise ValueError(f"Image has invalid dimensions: {width}x{height}")
    if width > MAX_IMAGE_DIMENSION or height > MAX_IMAGE_DIMENSION:
        raise ValueError(
            f"Image dimensions exceed {MAX_IMAGE_DIMENSION}px limit: {width}x{height}"
        )
    pixels = width * height
    if pixels > MAX_IMAGE_PIXELS:
        raise ValueError(
            f"Image has too many pixels ({pixels:,}; limit is {MAX_IMAGE_PIXELS:,})"
        )


def _preflight_webp_dimensions(img_bytes: bytes) -> None:
    if len(img_bytes) < 20:
        raise ValueError("Truncated WebP container")
    container_end = int.from_bytes(img_bytes[4:8], "little") + 8
    if container_end < 20 or container_end > len(img_bytes):
        raise ValueError("Invalid WebP container length")
    position = 12
    first_chunk = True
    canvas_pixels = anmf_frames = 0
    read_chunk_header = struct.Struct("<4sI").unpack_from
    while position < container_end:
        if container_end - position < 8:
            raise ValueError("Truncated WebP chunk header")
        chunk_type, chunk_size = read_chunk_header(img_bytes, position)
        payload = position + 8
        next_position = payload + chunk_size + (chunk_size & 1)
        if next_position > container_end:
            raise ValueError("Truncated WebP chunk")
        if first_chunk:
            if chunk_type == b"VP8X" and chunk_size == 10:
                width = 1 + int.from_bytes(img_bytes[payload + 4:payload + 7], "little")
                height = 1 + int.from_bytes(img_bytes[payload + 7:payload + 10], "little")
            elif chunk_type == b"VP8 " and chunk_size >= 10:
                if img_bytes[payload + 3:payload + 6] != b"\x9d\x01\x2a":
                    raise ValueError("Invalid WebP frame header")
                width = int.from_bytes(img_bytes[payload + 6:payload + 8], "little") & 0x3FFF
                height = int.from_bytes(img_bytes[payload + 8:payload + 10], "little") & 0x3FFF
            elif chunk_type == b"VP8L" and chunk_size >= 5 and img_bytes[payload] == 0x2F:
                packed = int.from_bytes(img_bytes[payload + 1:payload + 5], "little")
                width = 1 + (packed & 0x3FFF)
                height = 1 + ((packed >> 14) & 0x3FFF)
            else:
                raise ValueError("WebP container has no valid initial image header")
            _validate_image_dimensions(width, height)
            canvas_pixels = width * height
            first_chunk = False
        elif chunk_type == b"VP8X":
            raise ValueError("WebP container has a misplaced canvas header")
        elif chunk_type == b"ANMF":
            anmf_frames += 1
            if anmf_frames > MAX_IMAGE_FRAMES:
                raise ValueError(f"Image exceeds the {MAX_IMAGE_FRAMES}-frame limit")
            if canvas_pixels * anmf_frames > MAX_IMAGE_DECODED_PIXELS:
                raise ValueError("Image exceeds the total decoded-pixel limit")
        position = next_position


def _preflight_png(img_bytes: bytes) -> None:
    end = len(img_bytes)
    if end < 33 or img_bytes[12:16] != b"IHDR":
        return
    ihdr_len = int.from_bytes(img_bytes[8:12], "big")
    if ihdr_len != 13:
        return
    width = int.from_bytes(img_bytes[16:20], "big")
    height = int.from_bytes(img_bytes[20:24], "big")
    _validate_image_dimensions(width, height)
    position = 8 + 12 + ihdr_len
    read_chunk_header = struct.Struct(">I4s").unpack_from
    while position + 12 <= end:
        chunk_len, chunk_type = read_chunk_header(img_bytes, position)
        payload = position + 8
        next_position = payload + chunk_len + 4
        if next_position > end:
            return
        if chunk_type == b"acTL" and chunk_len == 8:
            frames = int.from_bytes(img_bytes[payload:payload + 4], "big")
            if frames > MAX_IMAGE_FRAMES:
                raise ValueError(f"Image exceeds the {MAX_IMAGE_FRAMES}-frame limit")
            if frames > 0 and width * height * frames > MAX_IMAGE_DECODED_PIXELS:
                raise ValueError("Image exceeds the total decoded-pixel limit")
            return
        if chunk_type in (b"IDAT", b"IEND"):
            return
        position = next_position


def _gif_image_count_exceeds(img_bytes: bytes, limit: int) -> bool:
    end = len(img_bytes)
    if end < 13:
        return False
    flags = img_bytes[10]
    position = 13 + (3 << ((flags & 7) + 1) if flags & 0x80 else 0)
    images = 0
    while position < end:
        introducer = img_bytes[position]
        if introducer == 0x21:
            position += 2
        elif introducer == 0x2C:
            if position + 10 > end:
                return False
            flags = img_bytes[position + 9]
            position += 11 + (3 << ((flags & 7) + 1) if flags & 0x80 else 0)
        else:
            return False
        while True:
            if position >= end:
                return False
            size = img_bytes[position]
            position += 1 + size
            if size == 0:
                break
        if introducer == 0x2C:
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


def _inspect_image_decoded(
    img_bytes: bytes,
    *,
    preflighted_format: Optional[str] = None,
) -> Dict[str, Any]:
    from PIL import Image, ImageFile

    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    if preflighted_format is not None and preflighted_format in IMAGE_FORMAT_PLUGINS:
        image_format = preflighted_format
    else:
        image_format = _preflight_image(img_bytes)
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
            frame_count = getattr(img, "n_frames", 1)
            if frame_count > MAX_IMAGE_FRAMES:
                raise ValueError(f"Image exceeds the {MAX_IMAGE_FRAMES}-frame limit")
            if width * height * frame_count > MAX_IMAGE_DECODED_PIXELS:
                raise ValueError("Image exceeds the total decoded-pixel limit")
            decoded_pixels = 0
            orientation = 1
            for frame in range(frame_count):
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
    while True:
        header = stream.read(4)
        if not header:
            if count == 0:
                raise ValueError("Empty image batch")
            return
        if len(header) < 4 or count >= MAX_IMAGES_PER_POST:
            raise ValueError("Malformed image batch")
        size = int.from_bytes(header, "big")
        if size > MAX_IMAGE_SIZE_BYTES:
            raise ValueError("Malformed image batch")
        image = stream.read(size)
        if len(image) < size:
            raise ValueError("Malformed image batch")
        count += 1
        yield image
        del image


def _worker_error_text(exc: Exception) -> str:
    return f"{type(exc).__name__}: {str(exc)[:300]}"


def _image_worker_main() -> None:
    try:
        results: List[Dict[str, Any]] = []
        index = 0
        for img_bytes in _read_image_batch(sys.stdin.buffer):
            preflighted = (
                _PREFLIGHTED_FORMATS[index]
                if _PREFLIGHTED_FORMATS is not None and index < len(_PREFLIGHTED_FORMATS)
                else None
            )
            index += 1
            try:
                results.append(
                    {"image": _inspect_image_decoded(img_bytes, preflighted_format=preflighted)}
                )
            except Exception as exc:
                results.append({"error": _worker_error_text(exc)})
                break
            del img_bytes
        reply: Dict[str, Any] = {"results": results}
    except Exception as exc:
        reply = {"error": _worker_error_text(exc)}
    sys.stdout.buffer.write(json.dumps(reply, ensure_ascii=True).encode("ascii"))
'''

_PREFLIGHTED_FORMATS: Optional[List[str]] = None


def _compact_worker_source(source: str) -> str:
    """Strip blank and comment-only lines so -c argv stays compact on Windows."""
    return "\n".join(
        line for line in source.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )


# Each image in a worker batch is framed by a 4-byte big-endian length.
def _encode_image_batch(images: List[bytes]) -> bytes:
    if len(images) == 1:
        image = images[0]
        return len(image).to_bytes(4, "big") + image
    parts: List[bytes] = []
    for image in images:
        parts += (len(image).to_bytes(4, "big"), image)
    return b"".join(parts)


# Installs soft+hard rlimits (never loosening inherited limits) before imports.
# Bounds DoS on Linux/POSIX (macOS skips RLIMIT_AS; Windows lacks `resource`);
# not a syscall or filesystem sandbox.
_IMAGE_WORKER_LIMITS = """\
def _apply_worker_limits(resource, platform, requested_limits):
    for name, requested in requested_limits:
        if not hasattr(resource, name):
            continue
        if name == "RLIMIT_AS" and platform == "darwin":
            continue
        kind = getattr(resource, name)
        limit = requested
        for current in resource.getrlimit(kind):
            if current != resource.RLIM_INFINITY:
                limit = min(limit, current)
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
        ("RLIMIT_AS", int(sys.argv[1])),
        ("RLIMIT_CPU", int(sys.argv[2])),
        ("RLIMIT_FSIZE", int(sys.argv[3])),
        ("RLIMIT_CORE", 0),
        ("RLIMIT_NOFILE", 64),
    ))
import json
sys.path[:] = json.loads(sys.argv[4])
"""

_IMAGE_WORKER_CONSTANTS = (
    "MAX_IMAGE_SIZE_BYTES", "MAX_IMAGE_PIXELS", "MAX_IMAGE_DIMENSION",
    "MAX_IMAGE_FRAMES", "MAX_IMAGE_DECODED_PIXELS", "MAX_IMAGES_PER_POST",
    "IMAGE_FORMAT_MIMETYPES", "IMAGE_FORMAT_PLUGINS",
)

_IMAGE_WORKER_FUNCTION_NAMES = (
    "_validate_image_dimensions",
    "_preflight_webp_dimensions",
    "_preflight_png",
    "_gif_image_count_exceeds",
    "_preflight_image",
    "_inspect_image_decoded",
    "_read_image_batch",
    "_worker_error_text",
    "_image_worker_main",
)

_IMAGE_WORKER_LOAD_LOCK = threading.Lock()
_IMAGE_WORKER_LOADED = False
_LOADED_WORKER_FUNCTIONS: Dict[str, Callable[..., Any]] = {}
_LAZY_WORKER_STUBS: Dict[str, Callable[..., Any]] = {}
_IMAGE_WORKER_PRELUDE = ""
_WORKER_BODY_PREFIX = ""
_WORKER_BODY_SUFFIX = ""
_DEFAULT_WORKER_PROGRAM_SOURCE = ""


def _ensure_image_worker_loaded() -> None:
    """Compile image preflight/worker helpers on first image or worker use."""
    global _IMAGE_WORKER_LOADED, _IMAGE_WORKER_PRELUDE
    global _WORKER_BODY_PREFIX, _WORKER_BODY_SUFFIX, _DEFAULT_WORKER_PROGRAM_SOURCE
    if _IMAGE_WORKER_LOADED:
        return
    with _IMAGE_WORKER_LOAD_LOCK:
        if _IMAGE_WORKER_LOADED:
            return
        namespace: Dict[str, Any] = {}
        exec(
            compile(
                "from __future__ import annotations\n" + _IMAGE_WORKER_FUNCTIONS_SOURCE,
                "<bsky-image-worker>",
                "exec",
            ),
            globals(),
            namespace,
        )
        for name, fn in namespace.items():
            _LOADED_WORKER_FUNCTIONS[name] = fn
            if globals().get(name) is _LAZY_WORKER_STUBS.get(name):
                globals()[name] = fn
        compact_functions = _compact_worker_source(_IMAGE_WORKER_FUNCTIONS_SOURCE)
        _IMAGE_WORKER_PRELUDE = _compact_worker_source(
            "from __future__ import annotations\n"
            + _IMAGE_WORKER_LIMITS
            + _IMAGE_WORKER_PRELUDE_MAIN
        ) + "\n"
        _WORKER_BODY_PREFIX = "\n".join([
            "import importlib, io, json, struct, sys, warnings",
            *[f"{name} = {globals()[name]!r}" for name in _IMAGE_WORKER_CONSTANTS],
        ]) + "\n"
        _WORKER_BODY_SUFFIX = "\n" + compact_functions + "\n_image_worker_main()\n"
        _DEFAULT_WORKER_PROGRAM_SOURCE = (
            f"{_IMAGE_WORKER_PRELUDE}{_WORKER_BODY_PREFIX}"
            f"_PREFLIGHTED_FORMATS = None{_WORKER_BODY_SUFFIX}"
        )
        _IMAGE_WORKER_LOADED = True


def _make_lazy_worker_fn(name: str) -> Callable[..., Any]:
    def stub(*args: Any, **kwargs: Any) -> Any:
        _ensure_image_worker_loaded()
        current = globals()[name]
        target = _LOADED_WORKER_FUNCTIONS[name] if current is stub else current
        return target(*args, **kwargs)

    stub.__name__ = name
    return stub


for _worker_fn_name in _IMAGE_WORKER_FUNCTION_NAMES:
    _stub = _make_lazy_worker_fn(_worker_fn_name)
    _LAZY_WORKER_STUBS[_worker_fn_name] = _stub
    globals()[_worker_fn_name] = _stub
del _worker_fn_name, _stub


def _image_worker_body(preflighted_formats: Optional[List[str]] = None) -> str:
    """Source of the worker's own code, without the limits prelude."""
    _ensure_image_worker_loaded()
    return f"{_WORKER_BODY_PREFIX}_PREFLIGHTED_FORMATS = {preflighted_formats!r}{_WORKER_BODY_SUFFIX}"


def _image_worker_program(body: Optional[str] = None) -> str:
    """The worker's -c program: install the limits, then run `body`."""
    _ensure_image_worker_loaded()
    if body is None:
        return _DEFAULT_WORKER_PROGRAM_SOURCE
    return _IMAGE_WORKER_PRELUDE + body


_DEFAULT_IMAGE_WORKER_PROGRAM = _image_worker_program


def _validated_worker_image(info: Any) -> Dict[str, Any]:
    if not isinstance(info, dict) or type(info.get("width")) is not int or type(info.get("height")) is not int:
        raise ValueError("Image decoder returned invalid dimensions")
    _validate_image_dimensions(info["width"], info["height"])
    if info.get("mimetype") not in IMAGE_FORMAT_MIMETYPES.values():
        raise ValueError("Image decoder returned an invalid MIME type")
    return info


def _worker_reported_error(text: str) -> str:
    return _terminal_safe(text[:MAX_WORKER_ERROR_CHARS])


_STDLIB_PATH_CWD = Path.cwd
_STDLIB_PATH_RESOLVE = Path.resolve
_WORKER_IMPORT_PATHS_CACHE_LOCK = threading.Lock()
_WORKER_IMPORT_PATHS_CACHE: Optional[tuple[tuple[str, str, tuple[str, ...]], List[str]]] = None


def _compute_worker_import_paths() -> List[str]:
    excluded: set[Path] = set()
    try:
        working_directory: Optional[Path] = Path.cwd().resolve()
    except OSError:
        working_directory = None
    else:
        excluded.add(working_directory)
    script_file = globals().get("__file__")
    if isinstance(script_file, str) and script_file:
        try:
            excluded.add(Path(script_file).resolve().parent)
        except OSError:
            pass
    paths: List[str] = []
    for entry in sys.path:
        if not entry:
            continue
        candidate = Path(entry)
        if working_directory is None and not candidate.is_absolute():
            continue
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved in excluded:
            continue
        paths.append(str(resolved))
    return paths


def _worker_import_paths() -> List[str]:
    global _WORKER_IMPORT_PATHS_CACHE
    if Path.cwd is not _STDLIB_PATH_CWD or Path.resolve is not _STDLIB_PATH_RESOLVE:
        return _compute_worker_import_paths()
    try:
        script_file = globals().get("__file__")
        key = (
            os.getcwd(),
            script_file if isinstance(script_file, str) else "",
            tuple(sys.path),
        )
    except OSError:
        return _compute_worker_import_paths()
    with _WORKER_IMPORT_PATHS_CACHE_LOCK:
        cached = _WORKER_IMPORT_PATHS_CACHE
        if cached is not None and cached[0] == key:
            return list(cached[1])
    computed = _compute_worker_import_paths()
    with _WORKER_IMPORT_PATHS_CACHE_LOCK:
        _WORKER_IMPORT_PATHS_CACHE = (key, computed)
    return list(computed)


def _stream_images_to_worker_process(
    subprocess_mod: Any,
    command: List[str],
    images: List[bytes],
    *,
    reply: Any,
    environment: Dict[str, str],
    worker_dir: str,
    budget: float,
) -> int:
    """Stream framed images directly into the worker's stdin without an 8 MB copy."""
    with subprocess_mod.Popen(
        command,
        stdin=subprocess_mod.PIPE,
        stdout=reply,
        stderr=subprocess_mod.DEVNULL,
        env=environment,
        cwd=worker_dir,
    ) as proc:
        stdin_pipe = proc.stdin
        proc.stdin = None
        if stdin_pipe is None:
            proc.kill()
            proc.wait()
            raise ValueError("Could not start bounded image validation")

        def feed_stdin() -> None:
            try:
                for image in images:
                    stdin_pipe.write(len(image).to_bytes(4, "big"))
                    stdin_pipe.write(image)
            except OSError:
                # Worker exited early after reporting an invalid image; reply holds why.
                pass
            finally:
                _close_quietly(stdin_pipe)

        feeder = threading.Thread(target=feed_stdin, name="bsky-image-feeder", daemon=True)
        started_feeder = False
        try:
            try:
                feeder.start()
                started_feeder = True
            except RuntimeError as exc:
                raise ValueError("Could not start bounded image validation") from exc
            returncode = proc.wait(timeout=budget)
        except subprocess_mod.TimeoutExpired as exc:
            proc.kill()
            proc.wait()
            if started_feeder:
                feeder.join(timeout=1.0)
            raise ValueError("Image validation exceeded its time limit") from exc
        except BaseException:
            if not started_feeder:
                _close_quietly(stdin_pipe)
            proc.kill()
            proc.wait()
            raise
        feeder.join(timeout=1.0)
        return returncode


def _inspect_images_in_worker(
    images: List[bytes],
    *,
    preflighted_formats: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Decode a whole batch in one bounded process."""
    if not images:
        return []
    if len(images) > MAX_IMAGES_PER_POST:
        raise ValueError(f"At most {MAX_IMAGES_PER_POST} images per post.")
    budget = MAX_IMAGE_WORKER_STARTUP_SECONDS + MAX_IMAGE_DECODE_SECONDS * len(images)
    import_paths = _worker_import_paths()
    if preflighted_formats is not None and _image_worker_program is _DEFAULT_IMAGE_WORKER_PROGRAM:
        worker_program = _image_worker_program(_image_worker_body(preflighted_formats))
    else:
        worker_program = _image_worker_program()
    command = [
        sys.executable, "-I", "-S", "-B", "-c", worker_program,
        str(MAX_IMAGE_WORKER_MEMORY_BYTES),
        str(max(1, math.ceil(budget))), str(MAX_IMAGE_WORKER_REPLY_BYTES),
        json.dumps(import_paths),
    ]
    # The child needs Python's installation settings, not posting credentials
    # or the parent process's other application secrets.
    environment = {
        key: os.environ[key]
        for key in ("PATH", "SYSTEMROOT", "WINDIR", "LANG", "LC_ALL")
        if key in os.environ
    }
    # A regular anonymous file permits RLIMIT_FSIZE to bound the child's reply;
    # stderr is discarded rather than accumulating native decoder diagnostics,
    # and an empty private working directory keeps the worker out of the
    # caller's current directory.
    import subprocess

    with tempfile.TemporaryDirectory() as worker_dir, tempfile.TemporaryFile() as reply:
        if getattr(subprocess.run, "__module__", None) == "subprocess":
            try:
                returncode = _stream_images_to_worker_process(
                    subprocess,
                    command,
                    images,
                    reply=reply,
                    environment=environment,
                    worker_dir=worker_dir,
                    budget=budget,
                )
            except OSError as exc:
                raise ValueError("Could not start bounded image validation") from exc
        else:
            try:
                completed = subprocess.run(
                    command, input=_encode_image_batch(images), stdout=reply,
                    stderr=subprocess.DEVNULL, env=environment, cwd=worker_dir,
                    timeout=budget, check=False,
                )
            except subprocess.TimeoutExpired as exc:
                raise ValueError("Image validation exceeded its time limit") from exc
            except OSError as exc:
                raise ValueError("Could not start bounded image validation") from exc
            returncode = completed.returncode
        if returncode != 0:
            raise ValueError("Image decoder failed or exceeded its resource limits")
        reply.seek(0)
        encoded = reply.read(MAX_IMAGE_WORKER_REPLY_BYTES + 1)
    if len(encoded) > MAX_IMAGE_WORKER_REPLY_BYTES:
        raise ValueError("Image decoder returned an oversized result")
    result = _decode_json_object(encoded, "Image decoder")
    if isinstance(result.get("error"), str):
        raise ValueError(_worker_reported_error(result["error"]))
    entries = result.get("results")
    if not isinstance(entries, list) or not 1 <= len(entries) <= len(images):
        raise ValueError("Image decoder returned an invalid result")
    validated: List[Dict[str, Any]] = []
    for entry in entries:
        if isinstance(entry, dict) and isinstance(entry.get("error"), str):
            validated.append({"error": _worker_reported_error(entry["error"])})
            return validated
        validated.append({"image": _validated_worker_image(
            entry.get("image") if isinstance(entry, dict) else None
        )})
    if len(validated) != len(images):
        raise ValueError("Image decoder returned an incomplete result")
    return validated


def inspect_images(images: List[tuple[bytes, str]]) -> List[Dict[str, Any]]:
    """Validate (bytes, source) pairs; the sources only label errors."""
    if not images:
        return []
    preflighted_formats: List[str] = []
    for img_bytes, source in images:
        try:
            # This check runs before even starting a native decoder process.
            preflighted_formats.append(_preflight_image(img_bytes))
        except ValueError as exc:
            raise ValueError(f"Invalid image {source!r}: {exc}") from exc
    try:
        results = _inspect_images_in_worker(
            [img_bytes for img_bytes, _ in images],
            preflighted_formats=preflighted_formats,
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


def inspect_image(img_bytes: bytes, source: str) -> Dict[str, Any]:
    return inspect_images([(img_bytes, source)])[0]


def _upload_timeout(size: int) -> float:
    return UPLOAD_BASE_TIMEOUT_SECONDS + size / UPLOAD_MIN_BYTES_PER_SECOND


def upload_file(
    pds_url: str,
    access_token: str,
    img_bytes: bytes,
    mimetype: str,
    *,
    concurrent_bytes: Optional[int] = None,
) -> Dict:
    """Upload one blob.

    `concurrent_bytes` is the total of all uploads sharing the uplink at once:
    each then gets the budget for that total, since it may only receive a
    share of the bandwidth.
    """
    # The mimetype is always the one Pillow decoded from the bytes themselves.
    # Guessing it from a filename or URL extension would let a remote page pick
    # the Content-Type of a blob we vouch for, so no such fallback exists.
    if not _is_bearer_token(access_token):
        raise ValueError("Invalid access token")
    if mimetype not in IMAGE_FORMAT_MIMETYPES.values():
        raise ValueError(f"Unsupported image MIME type: {mimetype!r}")
    if not img_bytes or len(img_bytes) > MAX_IMAGE_SIZE_BYTES:
        raise ValueError(f"Image must contain 1 to {MAX_IMAGE_SIZE_BYTES:,} bytes")
    with _open_api_response(
        "POST",
        _api_url(pds_url, "com.atproto.repo.uploadBlob"),
        timeout=_upload_timeout(
            len(img_bytes) if concurrent_bytes is None else concurrent_bytes
        ),
        operation="waiting for uploadBlob response headers",
        headers={
            "Content-Type": mimetype,
            "Authorization": "Bearer " + access_token,
        },
        data=img_bytes,
    ) as resp:
        _raise_for_xrpc(resp, "uploadBlob")
        data = _json_object(resp, "uploadBlob")
    blob = data.get("blob")
    if not isinstance(blob, dict):
        raise ValueError("uploadBlob response is missing blob")
    # The answer must describe exactly the bytes sent: a PDS (or anything
    # between) cannot swap in another blob, relabel its type, or add fields
    # that would be published in the post. Only the four checked ones are.
    expected = _raw_blob_cid(img_bytes)
    ref = blob.get("ref")
    if (
        blob.get("$type") != "blob"
        or not isinstance(ref, dict)
        or ref.get("$link") != expected
        or blob.get("mimeType") != mimetype
        or type(blob.get("size")) is not int
        or blob["size"] != len(img_bytes)
    ):
        raise ValueError("uploadBlob response does not describe the uploaded bytes")
    return {"$type": "blob", "ref": {"$link": expected}, "mimeType": mimetype, "size": len(img_bytes)}


def _raw_blob_cid(data: bytes) -> str:
    """The CID a PDS stores a blob under: CIDv1, raw codec, SHA-256, base32."""
    return _base32_cid(b"\x01\x55\x12\x20" + hashlib.sha256(data).digest())


def _read_image_file(path: Path) -> bytes:
    flags = os.O_RDONLY
    # O_BINARY: keep Windows CRT descriptors in binary mode so \r\n translation
    # and 0x1A EOF (byte 7 of every PNG header) never truncate or corrupt reads.
    # O_NOCTTY: a terminal device is refused below, but opening one could
    # first make it the controlling terminal of a process that has none.
    for flag_name in ("O_BINARY", "O_CLOEXEC", "O_NONBLOCK", "O_NOFOLLOW", "O_NOCTTY"):
        flags |= getattr(os, flag_name, 0)
    have_nofollow = hasattr(os, "O_NOFOLLOW")
    pre_open_info: Optional[os.stat_result] = None
    file_descriptor = -1
    try:
        if not have_nofollow:
            # No O_NOFOLLOW on this platform, so the open() below would follow a
            # symlink. Reject any symlink up front, then re-check after opening
            # that we got the very inode we lstat'd. Comparing (st_dev, st_ino)
            # closes the lstat->open TOCTOU window: if the path was swapped for a
            # symlink (or anything else) in between, the identity check fails.
            pre_open_info = os.lstat(path)
            if stat.S_ISLNK(pre_open_info.st_mode):
                raise ValueError(f"Image path must not be a symbolic link: {path}")
            # Such platforms typically lack O_NONBLOCK too, so opening a named
            # pipe or device could block: refuse anything but a regular file
            # before open(); the identity check below still catches a swap.
            if not stat.S_ISREG(pre_open_info.st_mode):
                raise ValueError(f"Image path is not a regular file: {path}")
        file_descriptor = os.open(path, flags)
        file_info = os.fstat(file_descriptor)
        if pre_open_info is not None and (
            file_info.st_dev != pre_open_info.st_dev
            or file_info.st_ino != pre_open_info.st_ino
        ):
            raise ValueError(f"Image path changed while opening: {path}")
        if not stat.S_ISREG(file_info.st_mode):
            raise ValueError(f"Image path is not a regular file: {path}")
        # O_NONBLOCK was only there so open() cannot hang on a FIFO. Reads must
        # block: on a FUSE or network file a non-blocking read can fail with
        # EAGAIN, which a buffered read turns into None or a silently short
        # result rather than an error.
        if flags & getattr(os, "O_NONBLOCK", 0):
            os.set_blocking(file_descriptor, True)
        if file_info.st_size > MAX_IMAGE_SIZE_BYTES:
            raise ValueError(
                f"Image file size too large. {MAX_IMAGE_SIZE_BYTES:,} bytes maximum."
            )
        image_file = os.fdopen(file_descriptor, "rb")
        file_descriptor = -1
        with image_file:
            img_bytes = image_file.read(MAX_IMAGE_SIZE_BYTES + 1)
    except OSError as exc:
        if have_nofollow and exc.errno == errno.ELOOP:
            # O_NOFOLLOW reports a symlinked final component as ELOOP, whose
            # stock message ("Too many levels of symbolic links") reads like a
            # broken filesystem rather than the actual, fixable problem.
            raise ValueError(
                f"Image path must not be a symbolic link: {path}"
            ) from exc
        raise ValueError(f"Could not read image file {path!s}: {exc}") from exc
    finally:
        if file_descriptor >= 0:
            os.close(file_descriptor)
    if len(img_bytes) > MAX_IMAGE_SIZE_BYTES:
        raise ValueError(
            f"Image file size too large. {MAX_IMAGE_SIZE_BYTES:,} bytes maximum."
        )
    return img_bytes


# (unchanged upload bytes, validated image info, alt text)
PreparedImage = tuple[bytes, Dict[str, Any], str]


def prepare_images(
    image_paths: List[str],
    alt_texts: Optional[List[str]] = None,
) -> List[PreparedImage]:
    """Read and validate every image locally, in one bounded worker.

    main() runs this before logging in, so a missing or malformed file fails
    before any network request is made or any blob is written.
    """
    if len(image_paths) > MAX_IMAGES_PER_POST:
        raise ValueError(f"At most {MAX_IMAGES_PER_POST} images per post.")
    if any(not isinstance(path, str) or not path.strip() for path in image_paths):
        raise ValueError("--image was given an empty value.")
    if alt_texts:
        if len(alt_texts) != len(image_paths):
            raise ValueError("--alt-text count must match --image count.")
        for alt_text in alt_texts:
            _require_valid_utf8(alt_text, "Alt text")
            if len(alt_text) > MAX_ALT_TEXT_CHARS:
                raise ValueError(
                    f"Alt text exceeds the {MAX_ALT_TEXT_CHARS:,}-character limit "
                    f"(got {len(alt_text):,} characters)."
                )
    images = [(_read_image_file(Path(path)), path) for path in image_paths]
    infos = inspect_images(images)
    alts = list(alt_texts) if alt_texts else [""] * len(images)
    return [
        (img_bytes, info, alt)
        for (img_bytes, _), info, alt in zip(images, infos, alts, strict=True)
    ]


def upload_images(
    pds_url: str,
    access_token: str,
    prepared: List[PreparedImage],
) -> Dict:
    # Uploaded concurrently, in input order. Blobs left unreferenced by a
    # failure are garbage collected by the PDS.
    total_bytes = sum(len(img_bytes) for img_bytes, _, _ in prepared)
    blobs = _run_concurrently([
        lambda img_bytes=img_bytes, mimetype=image_info["mimetype"]: upload_file(
            pds_url,
            access_token,
            img_bytes,
            mimetype,
            concurrent_bytes=total_bytes if len(prepared) > 1 else None,
        )
        for img_bytes, image_info, _ in prepared
    ])
    images = [
        {
            "alt": alt,
            "image": blob,
            "aspectRatio": {"width": image_info["width"], "height": image_info["height"]},
        }
        for blob, (_, image_info, alt) in zip(blobs, prepared)
    ]
    return {"$type": "app.bsky.embed.images", "images": images}


# === Link Card HTML Parsing & Charset Detection ===


_ZERO_WIDTH_JOINER = "\u200d"


def _grapheme_safe_prefix(text: str, limit: int) -> str:
    """Return at most `limit` code points with best-effort boundary adjustments.

    The stdlib has no UAX #29 grapheme segmentation, so this only avoids the
    obviously broken boundaries: before a mark (category M*, which includes
    the variation selectors), which attaches to the character before it, and
    after a zero-width joiner, which joins the next one. It can still split
    emoji modifier sequences, joined emoji, and regional-indicator flags.
    """
    if len(text) <= limit:
        return text
    cut = limit
    while cut > 0 and (
        unicodedata.category(text[cut]).startswith("M")
        or text[cut - 1] == _ZERO_WIDTH_JOINER
    ):
        cut -= 1
    return text[:cut]


def _trim_card_text(value: Any, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    return _grapheme_safe_prefix(value.strip(), limit)


# Every <meta> key a link card reads; _card_metadata finds them in one pass.
CARD_META_KEYS = ("og:title", "og:description", "description", "og:image")


# Pillow 13.0.0 fixes JPEG buffer overflows and APNG bomb bypasses reachable
# when decoding untrusted remote og:image thumbnails (see requirements.txt).
MIN_RECOMMENDED_PILLOW_VERSION = (13, 0, 0)
_WARNED_OLD_PILLOW = False


def _installed_pillow_version() -> Optional[str]:
    import importlib.metadata

    for dist_name in ("pillow", "Pillow"):
        try:
            return importlib.metadata.version(dist_name)
        except importlib.metadata.PackageNotFoundError:
            continue
    return None


def _pillow_version_is_current(version_str: Optional[str]) -> bool:
    if not version_str:
        return False
    match = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", version_str)
    if match is None:
        return False
    parts = (int(match.group(1)), int(match.group(2)), int(match.group(3) or 0))
    return parts >= MIN_RECOMMENDED_PILLOW_VERSION


def _warn_if_old_pillow() -> None:
    global _WARNED_OLD_PILLOW
    if _WARNED_OLD_PILLOW:
        return
    version_str = _installed_pillow_version()
    if version_str is not None and not _pillow_version_is_current(version_str):
        _WARNED_OLD_PILLOW = True
        min_ver = ".".join(map(str, MIN_RECOMMENDED_PILLOW_VERSION))
        _warn(
            f"warning: installed Pillow {version_str} is older than {min_ver}; "
            "upgrade Pillow before decoding untrusted remote og:image thumbnails."
        )


def _attach_external_thumb(
    card: Dict[str, Any],
    pds_url: str,
    access_token: str,
    page_url: str,
    img_url: str,
) -> None:
    if not img_url:
        return
    try:
        # Before urljoin, which takes ~85 ms to collapse a 1 MB "../../..".
        if len(img_url) > MAX_URL_LENGTH:
            raise ValueError(f"URL exceeds {MAX_URL_LENGTH} characters")
        img_url = urljoin(page_url, img_url)
        # As for a redirect: an HTTPS page's thumbnail is never fetched over
        # plain HTTP, where anyone on the path could choose the image that
        # gets uploaded and published.
        if (
            page_url.lower().startswith("https:")
            and not img_url.lower().startswith("https:")
        ):
            raise ValueError("Refusing an HTTP og:image on an HTTPS page")
        img_bytes, _, _ = _safe_download(img_url, MAX_EMBED_IMAGE_BYTES)
        _warn_if_old_pillow()
        # The URL only labels errors, which reach stderr: redact it like every
        # other logged URL, since a query string can carry a signed token.
        image_info = inspect_image(img_bytes, _url_for_log(img_url))
        card["thumb"] = upload_file(
            pds_url,
            access_token,
            img_bytes,
            image_info["mimetype"],
        )
    except (requests.RequestException, ValueError) as exc:
        # A failed thumbnail (download, validation, or a rejected or timed-out
        # upload) never aborts the post: the card goes without it.
        _warn(
            f"warning: could not embed og:image {_url_for_log(img_url)!r} "
            f"({type(exc).__name__}: {exc}); "
            "posting the card without it."
        )


class _HeadBoundaryFound(Exception):
    pass


# A start tag longer than this ends the head. Real tags are far shorter,
# and html.parser lists every attribute (about 200 bytes each) before any
# handler sees the tag. 64 KiB leaves room for the config blobs some heads
# carry in a <meta>.
MAX_PARSED_START_TAG_CHARS = 64 * 1024

# html.parser finds the end of a start tag with this regex. Its backtracking
# state grows about 200 bytes per attribute, all held until the match ends:
# one 1 MB <meta> of short attributes held over 200 MB. Nothing after the
# attribute loop can fail, so the engine never backtracks into an earlier
# attribute; matching one attribute at a time therefore ends exactly where
# the whole regex does, in constant memory. That is done only where the
# installed html.parser uses exactly this pattern (the suite compares the
# two); elsewhere the regex runs over a bounded window instead.
_HTML_PARSER_START_TAG_END = r"""
  <[a-zA-Z][^\t\n\r\f />\x00]*       # tag name
  (?:[\s/]*                          # optional whitespace before attribute name
    (?:(?<=['"\s/])[^\s/>][^\s/=>]*  # attribute name
      (?:\s*=+\s*                    # value indicator
        (?:'[^']*'                   # LITA-enclosed value
          |"[^"]*"                   # LIT-enclosed value
          |(?!['"])[^>\s]*           # bare value
         )
        \s*                          # possibly followed by a space
       )?(?:\s|/(?!>))*
     )*
   )?
  \s*                                # trailing whitespace
"""
_installed_start_tag_end = getattr(html.parser, "locatestarttagend_tolerant", None)
EXACT_START_TAG_SCAN = (
    _installed_start_tag_end is not None
    and _installed_start_tag_end.pattern == _HTML_PARSER_START_TAG_END
    and _installed_start_tag_end.flags == re.compile("", re.VERBOSE).flags
)
_START_TAG_NAME = re.compile(r"<[a-zA-Z][^\t\n\r\f />\x00]*")
_START_TAG_LEAD = re.compile(r"[\s/]*")
_START_TAG_ATTRIBUTE = re.compile(r"""
    (?<=['"\s/])[^\s/>][^\s/=>]*
    (?:\s*=+\s*(?:'[^']*'|"[^"]*"|(?!['"])[^>\s]*)\s*)?(?:\s|/(?!>))*
""", re.VERBOSE)
_TRAILING_SPACE = re.compile(r"\s*")


# Possessive fast-path regex for ordinary, well-formed start tags: matches a
# strict, unambiguous subset of _HTML_PARSER_START_TAG_END right up to ">" or
# "/>" with zero backtracking state (O(1) memory even on huge tags). Unusual
# or malformed tags fall through to the attribute-by-attribute loop below.
_SIMPLE_START_TAG = re.compile(
    r"""<[a-zA-Z][^\t\n\r\f />\x00]*+(?:(?:\s++[a-zA-Z0-9_:-]++(?:\s*+=\s*+(?:'[^']*+'|"[^"]*+"|(?!['">\s=])[^>\s]*+(?=\s|>)))?+)++\s*+(?=/?>)|[\s/]*+(?=>))"""
)

# Start tags whose attributes no head parser needs (excludes <title>/<textarea>
# so Python 3.14's RCDATA_CONTENT_ELEMENTS escapable mode runs unchanged).
_FAST_SKIP_START_TAG = re.compile(
    r"""<(?!(?:title|textarea)(?:[\t\n\r\f />]|$))([a-zA-Z][a-zA-Z0-9:-]*+)(?:\s++[a-zA-Z0-9_:-]++(?:\s*+=\s*+(?:'[^']*+'|"[^"]*+"|(?!['">\s=])[^>\s]*+(?=\s|>)))?+)*+\s*+(/?)>""",
    re.IGNORECASE,
)


def _start_tag_match_end(rawdata: str, i: int, limit: Optional[int] = None) -> int:
    """Where html.parser's start-tag regex match at `i` ends, one attribute at a time.

    With `limit`, gives up (returning a position past it) once the tag is
    known to be longer than `limit`.
    """
    fast_end = len(rawdata) if limit is None else min(len(rawdata), i + limit + 2)
    simple = _SIMPLE_START_TAG.match(rawdata, i, fast_end)
    if simple is not None and (limit is None or simple.end() - i <= limit):
        return simple.end()
    name = _START_TAG_NAME.match(rawdata, i)
    if name is None:
        raise AssertionError("not a start tag")  # html.parser's own reaction
    position = _START_TAG_LEAD.match(rawdata, name.end()).end()
    while limit is None or position - i <= limit:
        attribute = _START_TAG_ATTRIBUTE.match(rawdata, position)
        if attribute is None or attribute.end() == position:
            break
        position = attribute.end()
    return _TRAILING_SPACE.match(rawdata, position).end()


class _HeadBoundaryParser(HTMLParser):
    """Stop at the first real </head> end tag or <body> start tag.

    A tokenizer, not a byte search: the same text inside a comment, an
    attribute value, or the contents of <script>, <style>, <title> and the
    other text-only elements is not a tag and must neither end the head early
    (dropping its og: tags) nor be skipped over into the body.
    """

    # Elements whose contents are text up to their own end tag. html.parser
    # itself only knows script and style before Python 3.14.
    TEXT_ONLY_ELEMENTS = frozenset(
        {"script", "style", "title", "textarea", "xmp", "iframe", "noembed", "noframes"}
    )

    def __init__(self) -> None:
        # convert_charrefs must stay on: with it off, html.parser stops
        # tokenizing at a malformed reference such as "&#;" and never reaches
        # the </head> after it.
        super().__init__(convert_charrefs=True)
        # Runs check_for_whole_start_tag on windows, for an unknown html.parser.
        self._window_parser: Optional[HTMLParser] = None
        self._deadline: Optional[float] = None
        self._deadline_subject: str = "Link card"
        self._op_count = 0

    def set_deadline(self, deadline: Optional[float], *, subject: str = "Link card") -> None:
        self._deadline = deadline
        self._deadline_subject = subject

    def _check_deadline(self) -> None:
        self._op_count += 1
        if (
            (self._op_count & 1023) == 0
            and self._deadline is not None
            and time.monotonic() >= self._deadline
        ):
            raise DeadlineExceeded(
                f"{self._deadline_subject} timed out while parsing HTML"
            )

    def reset(self) -> None:
        super().reset()
        # (position, answer) of the start tag parse_starttag has just checked.
        self._checked_start_tag: Optional[tuple[int, int]] = None
        self._op_count = 0

    def check_for_whole_start_tag(self, i: int) -> int:
        """html.parser's answer, found without its memory-hungry regex match."""
        checked = self._checked_start_tag
        if checked is not None and checked[0] == i:
            return checked[1]  # html.parser asking again for the tag just checked
        if not EXACT_START_TAG_SCAN:
            return self._windowed_start_tag_check(i)
        # html.parser's own logic from here (Python 3.11 to 3.13).
        rawdata = self.rawdata
        j = _start_tag_match_end(rawdata, i, MAX_PARSED_START_TAG_CHARS)
        if j - i > MAX_PARSED_START_TAG_CHARS:
            return j  # longer than any real tag: parse_starttag ends the head here
        # CPython's branches, without the ones it can never reach: the name
        # matched, so j > i, and the match takes every "/" not before a ">".
        following = rawdata[j:j + 1]
        if following == ">":
            return j + 1
        if rawdata.startswith("/>", j):
            return j + 2
        if not following or following in "abcdefghijklmnopqrstuvwxyz=ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            return -1  # end of input in or before an attribute value
        return j

    def _windowed_start_tag_check(self, i: int) -> int:
        """For an html.parser this script does not know: its own check over a
        window of at most MAX_PARSED_START_TAG_CHARS, so its regex stays
        bounded; a tag still open at the end of the window is treated as
        ending there (parse_starttag then ends the head at it)."""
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
        if self._deadline is not None:
            self._check_deadline()
        end = self.check_for_whole_start_tag(i)
        length = (end if end >= 0 else len(self.rawdata)) - i
        if length > MAX_PARSED_START_TAG_CHARS:
            # A tag no real page writes: the head ends where it starts, so
            # only what precedes it is used, never anything after.
            self._stop()
        if end > i:
            fast = _FAST_SKIP_START_TAG.fullmatch(self.rawdata, i, end)
            if fast is not None:
                tag = fast.group(1).lower()
                if tag != "meta" or not self._wants_meta_attrs():
                    self.lasttag = tag
                    if fast.group(2):
                        self.handle_startendtag(tag, ())
                    else:
                        self.handle_starttag(tag, ())
                        if tag in self.CDATA_CONTENT_ELEMENTS:
                            self.set_cdata_mode(tag)
                    return end
        # html.parser's parse_starttag begins by asking the same question;
        # it gets this answer rather than a second scan of the tag.
        self._checked_start_tag = (i, end)
        try:
            return super().parse_starttag(i)
        finally:
            self._checked_start_tag = None

    def handle_data(self, data: str) -> None:
        if self._deadline is not None:
            self._check_deadline()

    def handle_comment(self, data: str) -> None:
        if self._deadline is not None:
            self._check_deadline()

    def handle_pi(self, data: str) -> None:
        if self._deadline is not None:
            self._check_deadline()

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        if tag == "body":
            self._stop()
        if tag in self.TEXT_ONLY_ELEMENTS:
            self.set_cdata_mode(tag)

    def handle_startendtag(self, tag: str, attrs: Any) -> None:
        # Not handle_starttag: "<script src=x />" has no contents as
        # html.parser reads it, so entering text-only mode here would
        # swallow the rest of the page and its </head>.
        if tag == "body":
            self._stop()

    def handle_endtag(self, tag: str) -> None:
        if self._deadline is not None:
            self._check_deadline()
        if tag == "head":
            self._stop()

    def _stop(self) -> None:
        raise _HeadBoundaryFound


class _HeadOffsetParser(_HeadBoundaryParser):
    """_HeadBoundaryParser that also records where the boundary was found
    and captures the first <meta charset> within HTML_CHARSET_SNIFF_BYTES.

    Only _HeadPrefix needs the position; the parsers that read <meta> tags
    and the title skip the per-token bookkeeping.
    """

    def __init__(self) -> None:
        super().__init__()
        self.boundary: Optional[tuple[int, int]] = None
        self.boundary_offset = 0
        self.meta_charset: Optional[str] = None

    def reset(self) -> None:
        super().reset()
        # Characters consumed so far. html.parser moves its position only
        # through updatepos, a span at a time, and trims its buffer only up
        # to that position, so summing the spans gives an absolute offset
        # without the line/column arithmetic getpos() needs.
        self._position = 0

    def updatepos(self, i: int, j: int) -> int:
        if i < j:
            self._position += j - i
        return super().updatepos(i, j)

    def _wants_meta_attrs(self) -> bool:
        return self.meta_charset is None and self._position < HTML_CHARSET_SNIFF_BYTES

    def _capture_meta_charset(self, attrs: Any) -> None:
        if self.meta_charset is not None or self._position >= HTML_CHARSET_SNIFF_BYTES:
            return
        tag_text = self.get_starttag_text() or ""
        if self._position + len(tag_text) > HTML_CHARSET_SNIFF_BYTES:
            return
        charset = _extract_meta_charset(attrs)
        if charset:
            self.meta_charset = charset

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        if tag == "meta":
            self._capture_meta_charset(attrs)
        super().handle_starttag(tag, attrs)

    def handle_startendtag(self, tag: str, attrs: Any) -> None:
        if tag == "meta":
            self._capture_meta_charset(attrs)
        super().handle_startendtag(tag, attrs)

    def _stop(self) -> None:
        self.boundary = self.getpos()
        self.boundary_offset = self._position
        super()._stop()


def _first_meta_attrs(attrs: Any, *names: str) -> tuple[Optional[str], ...]:
    """First value of each named attribute on a <meta> tag in O(1) memory."""
    found: Dict[str, Optional[str]] = {}
    remaining = len(names)
    for name, value in attrs:
        if name in names and name not in found:
            found[name] = value
            remaining -= 1
            if remaining == 0:
                break
    return tuple(found.get(name) for name in names)


# The most raw <title> text kept: enough for MAX_EXTERNAL_TITLE_CHARS
# characters even were every one written as a long character reference.
MAX_RAW_TITLE_CHARS = (MAX_EXTERNAL_TITLE_CHARS + 1) * 40


class _CardMetadataParser(_HeadBoundaryParser):
    """Read a link card's metadata from a page head in one streaming pass.

    Nothing is built: each <meta> is read as it is tokenized and then
    forgotten, and only the first <title>'s text is kept, at most
    MAX_RAW_TITLE_CHARS of it. A tree builder holds every element, so a head
    of hostile markup cost hundreds of megabytes in the (unlimited) parent
    process. <title> is raw text with character references, as in browsers
    (and html.parser from Python 3.14): markup inside it is part of the title.

    The <meta> rule: the first non-blank content wins, property= before
    name=, so an empty duplicate never hides a real one later in the head.
    Keys match case-insensitively (real pages emit property="OG:Title"), and
    values are stripped, so a whitespace-only og:title still falls back to
    <title> and an og:image padded with newlines is still a fetchable URL.
    Of a repeated attribute the first counts, as in browsers.
    """

    def __init__(
        self,
        keys: tuple[str, ...],
        *,
        stop_when_card_complete: bool = False,
    ) -> None:
        super().__init__()
        self._wanted = frozenset(key.lower() for key in keys)
        self._stop_when_card_complete = stop_when_card_complete
        self.by_property: Dict[str, str] = {}
        self.by_name: Dict[str, str] = {}
        self._title: Optional[List[str]] = None  # None until the first <title>
        self._title_chars = 0
        self._in_title = False

    def _wants_meta_attrs(self) -> bool:
        return True

    def _check_complete(self) -> None:
        if (
            self._stop_when_card_complete
            and "og:title" in self.by_property
            and "og:description" in self.by_property
            and "og:image" in self.by_property
        ):
            self._stop()
        if (
            len(self.by_property) == len(self._wanted)
            and self._title is not None
            and (not self._in_title or self._title_chars >= MAX_RAW_TITLE_CHARS)
        ):
            self._stop()

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        if tag == "meta":
            self._read_meta(attrs)
            self._check_complete()
        elif tag == "title" and self._title is None:
            self._title = []
            self._in_title = True
        super().handle_starttag(tag, attrs)

    def handle_startendtag(self, tag: str, attrs: Any) -> None:
        if tag == "meta":
            self._read_meta(attrs)
            self._check_complete()
        elif tag == "title" and self._title is None:
            self._title = []  # <title/>: the page's title is empty
            self._check_complete()
        super().handle_startendtag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False
            self._check_complete()
        super().handle_endtag(tag)

    def handle_data(self, data: str) -> None:
        if self._deadline is not None:
            self._check_deadline()
        # _in_title is only ever set together with a fresh _title list.
        # html.parser up to 3.13 hands the whole <title> over in one call;
        # 3.14 may split it at character references, so stop once it is full
        # rather than append an empty string for every later piece.
        if not self._in_title or self._title_chars >= MAX_RAW_TITLE_CHARS:
            return
        if not self._title_chars:
            data = data.lstrip()  # leading whitespace never uses up the allowance
            if "title" not in getattr(self, "RCDATA_CONTENT_ELEMENTS", ()):
                while data.startswith("&"):
                    semi = data.find(";", 1, 35)
                    if semi < 0 or html.unescape(data[: semi + 1]).lstrip():
                        break
                    data = data[semi + 1 :].lstrip()
        if not data:
            return
        data = data[: MAX_RAW_TITLE_CHARS - self._title_chars]
        self._title.append(data)
        self._title_chars += len(data)
        if self._title_chars >= MAX_RAW_TITLE_CHARS:
            self._check_complete()

    def _read_meta(self, attrs: Any) -> None:
        content, prop, meta_name = _first_meta_attrs(
            attrs, "content", "property", "name"
        )
        if not isinstance(content, str) or not (content := content.strip()):
            return
        for raw_key, found in ((prop, self.by_property), (meta_name, self.by_name)):
            if isinstance(raw_key, str):
                key = raw_key.strip().lower()
                if key in self._wanted and key not in found:
                    found[key] = content

    def title(self) -> str:
        text = "".join(self._title or ())
        # Python 3.14's html.parser reads <title> as escapable raw text and
        # decodes its character references before handle_data(); decoding
        # again would turn "&amp;lt;" into "<". Earlier releases pass it raw.
        if "title" in getattr(self, "RCDATA_CONTENT_ELEMENTS", ()):
            return text
        return html.unescape(text)


def _card_metadata(
    head_text: str,
    keys: tuple[str, ...] = (),
    *,
    deadline: Optional[float] = None,
    stop_when_card_complete: bool = False,
) -> tuple[Dict[str, str], str]:
    """The `keys` <meta> contents ("" if absent) and the <title> text of a head."""
    keys = keys or CARD_META_KEYS
    parser = _CardMetadataParser(
        keys, stop_when_card_complete=stop_when_card_complete
    )
    if deadline is not None:
        parser.set_deadline(deadline)
    try:
        parser.feed(head_text)
        parser.close()
    except _HeadBoundaryFound:
        pass  # a whole page was given: its head ends here
    meta = {
        key: parser.by_property.get(key.lower()) or parser.by_name.get(key.lower(), "")
        for key in keys
    }
    return meta, parser.title()


def _external_card_metadata(url: str, meta: Dict[str, str], title: str) -> Dict[str, Any]:
    """Build the card text from _card_metadata's results."""
    description = meta["og:description"] or meta["description"]
    return {
        "uri": url,
        "title": _trim_card_text(meta["og:title"] or title, MAX_EXTERNAL_TITLE_CHARS),
        "description": _trim_card_text(description, MAX_EXTERNAL_DESCRIPTION_CHARS),
    }


def _charset_from_meta_content(content: str) -> Optional[str]:
    """Extract a charset label from a <meta http-equiv="Content-Type"> value.

    Follows WHATWG HTML prescanning: parameter boundary before "charset",
    optional ASCII whitespace around "=", matching quotes when quoted (returning
    None if unclosed), or stopping at ASCII whitespace or ";" when unquoted.
    """
    lowered = content.lower()
    pos = 0
    length = len(content)
    ascii_ws = " \t\n\r\f"
    while (found := lowered.find("charset", pos)) >= 0:
        after = found + 7
        if found > 0 and content[found - 1] not in ascii_ws + ";":
            pos = after
            continue
        pos = after
        while pos < length and content[pos] in ascii_ws:
            pos += 1
        if pos >= length or content[pos] != "=":
            continue
        pos += 1
        while pos < length and content[pos] in ascii_ws:
            pos += 1
        if pos >= length:
            return None
        quote = content[pos]
        if quote in ('"', "'"):
            end = content.find(quote, pos + 1)
            if end < 0:
                return None
            return content[pos + 1:end].strip() or None
        end = pos
        while end < length and content[end] not in ascii_ws + ";":
            end += 1
        return content[pos:end].strip() or None
    return None


def _non_wide_charset_codec(label: Optional[str]) -> Optional[codecs.CodecInfo]:
    """Resolve `label` to a web charset codec, excluding UTF-16 and UTF-32."""
    codec = _html_charset_codec(label) if label else None
    if codec is None or codec.name.startswith(("utf-16", "utf-32")):
        return None
    return codec


def _extract_meta_charset(attrs: Any) -> Optional[str]:
    """Extract a usable charset label from a <meta> tag's attributes, if declared."""
    charset_attr, http_equiv, content = _first_meta_attrs(
        attrs, "charset", "http-equiv", "content"
    )
    charset = (charset_attr or "").strip()
    if not charset and (http_equiv or "").strip().lower() == "content-type":
        charset = _charset_from_meta_content(content or "") or ""
    return charset if charset and _non_wide_charset_codec(charset) is not None else None


class _MetaCharsetParser(_HeadBoundaryParser):
    """Find the first <meta> declaring a charset (fallback when _HeadPrefix wasn't used)."""

    def __init__(self) -> None:
        super().__init__()
        self.charset: Optional[str] = None

    def _wants_meta_attrs(self) -> bool:
        return True

    def _on_meta(self, tag: str, attrs: Any) -> None:
        if tag == "meta" and (charset := _extract_meta_charset(attrs)):
            self.charset = charset
            self._stop()

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        self._on_meta(tag, attrs)
        super().handle_starttag(tag, attrs)

    def handle_startendtag(self, tag: str, attrs: Any) -> None:
        self._on_meta(tag, attrs)
        super().handle_startendtag(tag, attrs)


def _meta_charset(prefix: bytes) -> Optional[str]:
    parser = _MetaCharsetParser()
    try:
        parser.feed(prefix.decode("latin-1"))
    except _HeadBoundaryFound:
        pass
    return parser.charset


class _HeadPrefix:
    """Collect a page incrementally until its head is complete.

    The head is everything before the first real </head>, or, when the page
    omits it (which HTML permits), before the first real <body>, whichever
    comes first. Pages where neither is found in the leading `max_bytes`
    (for example UTF-16 pages) fall back to that prefix.
    """

    def __init__(self, max_bytes: int) -> None:
        self._max_bytes = max_bytes
        self._parser = _HeadOffsetParser()
        self._window = bytearray()
        self._fed = 0  # how much of the window the parser has been given
        self._head: Optional[bytes] = None

    def feed(self, chunk: bytes) -> bool:
        """Add the next bytes; True once the head is complete (stop feeding then)."""
        chunk = chunk[: self._max_bytes - len(self._window)]
        self._window += chunk
        full = len(self._window) >= self._max_bytes
        pending = len(self._window) - self._fed
        # html.parser keeps an unfinished construct (an open <script>, comment
        # or tag) and rescans all of it on every feed, and a chunked response
        # can arrive in pieces of a few bytes: fed one by one, a long script
        # costs quadratic time. So bytes are passed on once at least as many
        # are waiting as the parser holds back: at once when it holds nothing
        # (ordinary markup), otherwise in doubling batches, which keeps the
        # total work linear.
        held = len(getattr(self._parser, "rawdata", ""))
        if pending and (full or pending >= held) and self._feed_pending():
            return True
        if full:
            self._head = bytes(self._window)
            return True
        return False

    def set_deadline(self, deadline: Optional[float], *, subject: str = "External download") -> None:
        self._parser.set_deadline(deadline, subject=subject)

    @property
    def meta_charset(self) -> Optional[str]:
        return self._parser.meta_charset

    def result(self) -> bytes:
        if self._head is None and self._fed < len(self._window):
            self._feed_pending()  # the page ended with bytes still waiting
        return self._head if self._head is not None else bytes(self._window)

    def _feed_pending(self) -> bool:
        start = self._fed
        self._fed = len(self._window)
        try:
            # Latin-1 maps each byte to one character, so positions are byte
            # offsets; markup delimiters are ASCII in every encoding this can
            # locate a head in. Decode via a memoryview slice to avoid an
            # intermediate bytes copy.
            text = codecs.decode(memoryview(self._window)[start:], "latin-1")
            self._parser.feed(text)
        except _HeadBoundaryFound:
            self._head = self._before_boundary()
            return True
        return False

    def _before_boundary(self) -> bytes:
        line, column = self._parser.boundary
        offset = self._parser.boundary_offset
        # Confirm the tracked offset is html.parser's own (line, column), with
        # two C-speed scans; should a future html.parser move its position
        # some other way, walk the lines instead.
        line_start = offset - column
        if (
            self._window.count(b"\n", 0, offset) != line - 1
            or self._window.rfind(b"\n", 0, offset) + 1 != line_start
        ):
            line_start = 0
            for _ in range(line - 1):
                line_start = self._window.index(b"\n", line_start) + 1
        return bytes(self._window[:line_start + column])


# WHATWG Encoding Standard mappings for legacy web labels: browsers decode
# iso-8859-1/latin-1/ascii as windows-1252 (so smart quotes don't turn into C1
# control characters), shift_jis as cp932, gb2312/gbk as gb18030, euc-kr as
# cp949, and big5 as big5hkscs.
_HTML_CHARSET_ALIASES = {
    "ascii": "cp1252",
    "iso8859-1": "cp1252",
    "shift_jis": "cp932",
    "gb2312": "gb18030",
    "gbk": "gb18030",
    "euc_kr": "cp949",
    "big5": "big5hkscs",
}


def _html_charset_codec(label: str) -> Optional[codecs.CodecInfo]:
    """The codec for a page's charset label, or None if it names no charset.

    The label is the page's own choice (header, <meta>, or a guess from its
    bytes). bytes.decode() refuses codecs that are not text encodings, but an
    incremental decoder does not: "zlib" would inflate a small head without
    bound and return bytes, and others raise errors that are no
    UnicodeDecodeError. Only real character sets are accepted.
    """
    try:
        codec = codecs.lookup(label)
    except (LookupError, ValueError):  # ValueError: a NUL inside the label
        return None
    if not getattr(codec, "_is_text_encoding", True) or codec.name in NON_CHARSET_TEXT_CODECS:
        return None
    alias = _HTML_CHARSET_ALIASES.get(codec.name)
    if alias is not None:
        return codecs.lookup(alias)
    return codec


def _decode_with(codec: codecs.CodecInfo, head: bytes, errors: str) -> Optional[str]:
    """The head decoded by `codec`, or None if it does not decode to text.

    _html_charset_codec already keeps non-charset codecs out; any failure of
    one that slips through still only means "not this candidate".
    """
    try:
        # final=False: the head may end mid-character at the 1 MB cap.
        text = codec.incrementaldecoder(errors).decode(head, final=False)
    except Exception:
        return None
    return text if isinstance(text, str) else None


def _mostly_decodes(text: str) -> bool:
    """Whether replacement characters are the exception in a decoded head.

    A page in its declared charset with a stray bad byte (a pasted comment, a
    truncated script) still decodes to far more real non-ASCII characters
    than replacements; a page in some other charset does not.
    """
    if text.isascii():
        return False
    replaced = text.count("\ufffd")
    if replaced == 0:
        return True
    needed = replaced * 2 + 1
    non_ascii = 0
    # Count non-ASCII characters in bounded C-speed slices so a 1 MB head
    # never allocates a full 1 MB temporary bytes copy and exits early.
    for start in range(0, len(text), 65536):
        chunk = text[start:start + 65536]
        if not chunk.isascii():
            non_ascii += len(chunk) - len(chunk.encode("ascii", "ignore"))
            if non_ascii >= needed:
                return True
    return False


def _xml_declared_encoding(prefix: bytes) -> Optional[str]:
    """The encoding an XML declaration on the page's first line names, if any.

    The same answer as BeautifulSoup's regex for it
    (^\\s*<\\?.*encoding=['"](.*?)['"].*\\?> over the first 1 KB, ignoring
    case), found without its backtracking: the last "encoding=" on that line
    whose quoted value is followed by a "?>".
    """
    line = prefix[:XML_DECLARATION_SNIFF_BYTES].lstrip(b" \t\n\r\x0b\x0c")
    if not line.startswith(b"<?"):
        return None
    # bytes.lower() folds only A-Z, and only ASCII survives the decode below
    # (anything else becomes U+FFFD), so one fold serves search and value.
    line = line[2:].split(b"\n", 1)[0].lower()
    position = len(line)
    while (position := line.rfind(b"encoding=", 0, position)) >= 0:
        start = position + len(b"encoding=")
        if line[start:start + 1] not in (b"'", b'"'):
            continue
        quotes = [line.find(mark, start + 1) for mark in (b"'", b'"')]
        close = min((found for found in quotes if found >= 0), default=-1)
        if close >= 0 and line.find(b"?>", close + 1) >= 0:
            value = line[start + 1:close]
            return value.decode("ascii", "replace") or None
    return None


def _charset_detector() -> Any:
    """Lazy-import chardet (preferred) or charset-normalizer fallback."""
    try:
        import chardet
    except ImportError:
        import charset_normalizer

        return charset_normalizer
    return chardet


def _decode_html_head(
    head: bytes,
    content_type: Optional[str],
    *,
    meta_charset: Any = _UNSET,
) -> str:
    """Decode a page head: BOM -> header -> <meta> -> UTF-8 -> XML/detector -> cp1252."""
    for mark, encoding in HTML_BYTE_ORDER_MARKS.items():
        if head.startswith(mark):
            return _decode_with(codecs.lookup(encoding), head, "replace") or ""

    header_label = _charset_from_content_type(content_type)
    header_codec = _html_charset_codec(header_label) if header_label else None
    if header_codec is not None:
        text = _decode_with(header_codec, head, "strict")
        if text is not None:
            return text

    prefix = head[:HTML_CHARSET_SNIFF_BYTES]
    in_document = _meta_charset(prefix) if meta_charset is _UNSET else meta_charset
    candidates: List[codecs.CodecInfo] = [] if header_codec is None else [header_codec]
    for codec in (_non_wide_charset_codec(in_document), codecs.lookup("utf-8")):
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
    guessed_codecs_to_try: List[codecs.CodecInfo] = []
    xml_codec = _non_wide_charset_codec(_xml_declared_encoding(prefix))
    if xml_codec is not None:
        guessed_codecs_to_try.append(xml_codec)
    # Pure ASCII bytes distinguish no 8-bit charset ("ascii" aliases to cp1252,
    # already the final fallback), so skip importing/running chardet on them.
    if not prefix.isascii():
        guess = _charset_detector().detect(prefix)
        if guess["encoding"] and (guess.get("confidence") or 0) >= MIN_CHARSET_GUESS_CONFIDENCE:
            guessed_codec = _html_charset_codec(guess["encoding"])
            if guessed_codec is not None:
                guessed_codecs_to_try.append(guessed_codec)

    guessed_codecs: List[codecs.CodecInfo] = []
    for codec in guessed_codecs_to_try:
        if codec.name not in tried:
            tried.add(codec.name)
            guessed_codecs.append(codec)
    decoded = try_codecs(guessed_codecs)
    if decoded is not None:
        return decoded
    return head.decode("windows-1252", errors="replace")


def _parse_embed_metadata(
    url: str,
    head_bytes: bytes,
    content_type: Optional[str],
    *,
    meta_charset: Any = _UNSET,
) -> tuple[Dict[str, Any], str]:
    """Decode and extract link-card metadata within MAX_EMBED_PARSE_SECONDS."""
    with _network_deadline(MAX_EMBED_PARSE_SECONDS, subject="Link card") as parse_deadline:
        def parse() -> tuple[Dict[str, Any], str]:
            head_text = _decode_html_head(
                head_bytes, content_type, meta_charset=meta_charset
            )
            meta, title = _card_metadata(
                head_text,
                deadline=parse_deadline,
                stop_when_card_complete=True,
            )
            return _external_card_metadata(url, meta, title), meta["og:image"]

        return _run_before_download_deadline(
            parse,
            parse_deadline,
            "parsing the linked page and its metadata",
        )


def fetch_embed_url_card(pds_url: str, access_token: str, url: str) -> Dict:
    _api_url(pds_url, "com.atproto.repo.uploadBlob")
    if not _is_bearer_token(access_token):
        raise ValueError("Invalid access token")
    _parse_url(url)
    token = _RESOLVED_ADDRESSES.set({})
    try:
        return _fetch_embed_url_card(pds_url, access_token, url)
    finally:
        _RESOLVED_ADDRESSES.reset(token)


def _fetch_embed_url_card(pds_url: str, access_token: str, url: str) -> Dict:
    card: Dict[str, Any] = {"uri": url, "title": "", "description": ""}
    try:
        meta_charset_box: List[Optional[str]] = []
        head_bytes, final_url, content_type = _safe_download(
            url,
            MAX_EMBED_HEAD_BYTES,
            allowed_content_types=EMBED_HTML_CONTENT_TYPES,
            html_head_only=True,
            meta_charset_out=meta_charset_box,
        )
        captured_charset = meta_charset_box[0] if meta_charset_box else _UNSET
        card, image_url = _parse_embed_metadata(
            url, head_bytes, content_type, meta_charset=captured_charset
        )
    except (requests.RequestException, ValueError, RecursionError) as exc:
        _warn(
            f"warning: could not read {_url_for_log(url)!r} for the link card "
            f"({type(exc).__name__}: {exc}); "
            "posting a card with the URL only."
        )
        return {"$type": "app.bsky.embed.external", "external": card}

    _attach_external_thumb(card, pds_url, access_token, final_url, image_url)
    return {"$type": "app.bsky.embed.external", "external": card}


# === Post Assembly & Publishing ===


def get_embed_ref(record_service_url: str, ref_uri: str) -> Dict:
    record = get_record(record_service_url, ref_uri)
    ref = (
        {"uri": record["uri"], "cid": record["cid"]}
        if get_record is _DEFAULT_GET_RECORD
        else record_ref(record)
    )
    return {
        "$type": "app.bsky.embed.record",
        "record": ref,
    }


def _created_at_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _build_post_record(args: argparse.Namespace) -> Dict:
    _validate_text_length(args.text)
    _validate_language_args(args.lang)
    post: Dict = {
        "$type": "app.bsky.feed.post",
        "text": args.text,
        "createdAt": _created_at_now(),
    }
    if args.lang:
        post["langs"] = args.lang
    # Mention resolution and the reply lookup are independent network work.
    facets, reply = _run_concurrently([
        (lambda: parse_facets(args.pds_url, args.text)) if args.text else None,
        (lambda: get_reply_refs(
            args.record_service_url, _did_addressed_uri(args.pds_url, args.reply_to)
        )) if args.reply_to else None,
    ])
    if facets:
        post["facets"] = facets
    if reply:
        post["reply"] = reply
    return post


def _build_embed(args: argparse.Namespace, access_token: str) -> Optional[Dict]:
    if args.image and args.embed_url:
        raise ValueError(
            "Use only one media source: --image or --embed-url. "
            "Either may be combined with --embed-ref."
        )
    media: Optional[Callable[[], Dict]] = None
    if args.image:
        prepared_images = getattr(args, "prepared_images", None)
        if prepared_images is None:
            prepared_images = prepare_images(args.image, getattr(args, "alt_text", None))
        elif getattr(args, "_release_prepared_images", False):
            args.prepared_images = None
        media = lambda: upload_images(args.pds_url, access_token, prepared_images)  # noqa: E731
    elif args.embed_url:
        media = lambda: fetch_embed_url_card(args.pds_url, access_token, args.embed_url)  # noqa: E731

    # The quoted record's lookup and the media (uploads or a link card) are
    # independent network work.
    record_embed, media_embed = _run_concurrently([
        (lambda: get_embed_ref(
            args.record_service_url, _did_addressed_uri(args.pds_url, args.embed_ref)
        )) if args.embed_ref else None,
        media,
    ])

    if record_embed and media_embed:
        return {
            "$type": "app.bsky.embed.recordWithMedia",
            "record": record_embed,
            "media": media_embed,
        }
    return record_embed or media_embed


_DEFAULT_BUILD_EMBED = _build_embed


_MAX_TID_TIMESTAMP = (1 << 53) - 1


def _new_tid() -> str:
    """Return a fresh TID record key: microsecond timestamp + random clock id."""
    import secrets

    timestamp = time.time_ns() // 1_000
    if not 0 <= timestamp <= _MAX_TID_TIMESTAMP:
        raise ValueError("System clock is outside the valid AT Protocol TID range")
    value = (timestamp << 10) | secrets.randbelow(1024)
    return "".join(
        TID_ALPHABET[(value >> shift) & 31] for shift in range(60, -1, -5)
    )


class UnusableCreateResponse(ValueError):
    """createRecord answered with success, but its body could not be accepted.

    The PDS may well have created the post, so this is settled like a timeout
    rather than reported as a definite failure.
    """


def _post_record_key(did: str, rkey: str) -> Dict[str, str]:
    return {"repo": did, "collection": "app.bsky.feed.post", "rkey": rkey}


def _create_post_record(
    pds_url: str,
    access_token: str,
    did: str,
    post: Dict,
    rkey: str,
    *,
    verbose: bool,
) -> Dict:
    if not _is_bearer_token(access_token):
        raise ValueError("Invalid access token")
    requested = _post_record_key(did, rkey)
    with _open_api_response(
        "POST",
        _api_url(pds_url, "com.atproto.repo.createRecord"),
        timeout=30,
        operation="waiting for createRecord response headers",
        headers={"Authorization": "Bearer " + access_token},
        json=dict(requested, record=post),
    ) as resp:
        _raise_for_xrpc(resp, "createRecord", verbose=verbose)
        try:
            data = _json_object(resp, "createRecord")
            # Only the validated {uri, cid} is kept and printed: the rest of
            # the body is the server's, unchecked and of any depth.
            return _validated_record_response(data, requested, "createRecord")
        except ValueError as exc:
            raise UnusableCreateResponse(str(exc)) from exc


def _existing_post(pds_url: str, did: str, rkey: str) -> Optional[Dict]:
    """Return {uri, cid} if the post with this record key exists, else None."""
    requested = _post_record_key(did, rkey)
    with _open_api_response(
        "GET",
        _api_url(pds_url, "com.atproto.repo.getRecord"),
        timeout=15,
        operation="waiting for getRecord response headers",
        params=requested,
    ) as resp:
        try:
            _raise_for_xrpc(resp, "getRecord")
        except XrpcError as exc:
            if resp.status_code == 404 or exc.error_name == "RecordNotFound":
                return None
            raise
        data = _json_object(resp, "getRecord")
    return _validated_record_response(data, requested, "getRecord")


# Raised by Requests before anything is sent, so the post cannot exist.
_UNSENT_REQUEST_ERRORS = (
    requests.exceptions.InvalidJSONError,
    requests.exceptions.InvalidHeader,
    requests.exceptions.InvalidURL,
    requests.exceptions.InvalidSchema,
    requests.exceptions.MissingSchema,
)


def _outcome_uncertain(exc: Exception) -> bool:
    """Whether a failed createRecord may nonetheless have created the post.

    A definite 4xx rejection or a request that was never sent did not; a
    timeout, a dropped connection, an unusable success response, or a 5xx
    from a gateway in front of the PDS all might have.
    """
    if isinstance(exc, _UNSENT_REQUEST_ERRORS):
        return False
    if isinstance(exc, requests.HTTPError):
        response = exc.response
        return response is None or response.status_code >= 500
    return True


def _publish_post(
    pds_url: str,
    access_token: str,
    did: str,
    post: Dict,
    *,
    verbose: bool,
) -> Any:
    """Create the post exactly once, even when the first attempt is ambiguous.

    The record key is chosen here, so an uncertain first attempt can be
    settled by looking the key up, and a retry with the same key can never
    produce a second post: if the first attempt lands after all, one of the
    two is rejected as a duplicate and the lookup finds the other.
    """
    rkey = _new_tid()
    try:
        return _create_post_record(pds_url, access_token, did, post, rkey, verbose=verbose)
    except (requests.RequestException, UnusableCreateResponse) as exc:
        if not _outcome_uncertain(exc):
            raise
        _warn(
            f"warning: createRecord did not complete ({type(exc).__name__}); "
            "checking whether the post was created."
        )

    def warn_post_may_exist() -> None:
        # A new run picks a new record key, so re-running blindly could post
        # twice. Name the record so the user can check it first.
        _warn(
            f"warning: the post may still have been created as "
            f"at://{did}/app.bsky.feed.post/{rkey}; "
            "check before posting again."
        )

    try:
        existing = _existing_post(pds_url, did, rkey)
        if existing is not None:
            return existing
        _warn("warning: the post was not created; retrying once with the same record key.")
        try:
            return _create_post_record(pds_url, access_token, did, post, rkey, verbose=verbose)
        except (requests.RequestException, UnusableCreateResponse) as exc:
            retry_error = exc
        existing = _existing_post(pds_url, did, rkey)
    except (requests.RequestException, ValueError):
        warn_post_may_exist()
        raise
    if existing is not None:
        return existing
    # Even a definite rejection of the retry says nothing about the first
    # attempt, which may still be in flight and land after this lookup.
    warn_post_may_exist()
    raise retry_error


def _public_did_doc_pds_url(endpoint: str) -> Optional[str]:
    """Validate a server-supplied didDoc PDS endpoint as a public HTTPS origin."""
    try:
        normalized = normalize_service_url(endpoint, service_name="PDS")
    except ValueError:
        return None
    parsed = urlparse(normalized)
    if parsed.port not in (None, 443):
        return None
    hostname = (parsed.hostname or "").removesuffix(".")
    if not hostname or hostname.lower() == "localhost":
        return None
    try:
        literal_ip: Optional[ipaddress.IPv4Address | ipaddress.IPv6Address] = (
            ipaddress.ip_address(hostname)
        )
    except ValueError:
        literal_ip = None
    if literal_ip is not None and not _is_public_unicast_address(literal_ip):
        return None
    return f"https://{_bracketed_host(hostname, None)}"


def _image_embed_items(post: Dict) -> Optional[List[Dict]]:
    embed = post.get("embed", {})
    if isinstance(embed, dict) and embed.get("$type") == "app.bsky.embed.recordWithMedia":
        embed = embed.get("media", {})
    if not isinstance(embed, dict) or embed.get("$type") != "app.bsky.embed.images":
        return None
    return embed["images"]


def _original_image_urls(pds_url: str, session: Dict, post: Dict) -> List[str]:
    """Build public blob links from the uploaded images, without another request."""
    images = _image_embed_items(post)
    if not images:
        return []

    did = session.get("did")
    if not _is_did(did):
        raise ValueError("Session has a missing or malformed did")

    # Bluesky's login gateway can differ from the account's actual PDS.
    # Prefer its DID document's #atproto_pds endpoint (validated as a public
    # HTTPS origin); otherwise fall back to the operator-supplied upload PDS.
    document = session.get("didDoc")
    if isinstance(document, dict) and document.get("id") == did:
        services = document.get("service", [])
        allowed_ids = ("#atproto_pds", f"{did}#atproto_pds")
        fallback_pds: Optional[str] = None
        for service in services if isinstance(services, list) else []:
            if not isinstance(service, dict) or service.get("type") != "AtprotoPersonalDataServer":
                continue
            service_id = service.get("id")
            if service_id is not None and service_id not in allowed_ids:
                continue
            endpoint = service.get("serviceEndpoint")
            if not isinstance(endpoint, str):
                continue
            candidate = _public_did_doc_pds_url(endpoint)
            if candidate is None:
                continue
            if service_id in allowed_ids:
                pds_url = candidate
                fallback_pds = None
                break
            if fallback_pds is None:
                fallback_pds = candidate
        if fallback_pds is not None:
            pds_url = fallback_pds

    urls: List[str] = []
    base_get_blob = _api_url(pds_url, "com.atproto.sync.getBlob")
    for item in images:
        ref = item.get("image", {}).get("ref", {}) if isinstance(item, dict) else {}
        cid = ref.get("$link") if isinstance(ref, dict) else None
        if not _is_valid_blob_cid(cid):
            raise ValueError("Uploaded image embed has an invalid blob CID")
        urls.append(f"{base_get_blob}?{urlencode({'did': did, 'cid': cid}, safe=':')}")
    return urls


ORIGINAL_IMAGE_ALT_PREFIX = "Original image with embedded data:\n"
ORIGINAL_IMAGE_POST_PREFIX = "Use the following link to download this {format} image: "
ORIGINAL_IMAGE_FORMAT_NAMES = {
    "image/jpeg": "JPG", "image/png": "PNG", "image/webp": "Webp", "image/gif": "GIF",
}
# Shortest valid getBlob URL: "https://a" (9) + "/xrpc/com.atproto.sync.getBlob?did="
# (35) + "did:a:b" (7) + "&cid=" (5) + 36-byte base32 CIDv1 (59) = 115 ASCII chars.
MIN_ORIGINAL_IMAGE_URL_CHARS = (
    len("https://a/xrpc/com.atproto.sync.getBlob?did=did:a:b&cid=") + 59
)


def _original_image_curl_commands(post: Dict, image_urls: List[str]) -> List[str]:
    """Use the byte-validated upload MIME type, never the input filename suffix."""
    import secrets
    import shlex

    extensions = {"image/jpeg": ".jpg", "image/png": ".png",
                  "image/webp": ".webp", "image/gif": ".gif"}
    commands = []
    used_numbers: set[int] = set()
    for item, url in zip(_image_embed_items(post) or [], image_urls, strict=True):
        extension = extensions[item["image"]["mimeType"]]
        number = secrets.randbelow(90_000_000) + 10_000_000
        while number in used_numbers:
            number = secrets.randbelow(90_000_000) + 10_000_000
        used_numbers.add(number)
        filename = f"image_{number}{extension}"
        commands.append(
            f"curl --fail --location {shlex.quote(url)} --output {filename}"
        )
    return commands


def _append_original_links_to_alt(post: Dict, image_urls: List[str]) -> None:
    images = _image_embed_items(post) or []
    updated = []
    for index, (item, url) in enumerate(zip(images, image_urls, strict=True), 1):
        description = item["alt"]
        suffix = ORIGINAL_IMAGE_ALT_PREFIX + url
        alt = description + "\n\n" + suffix if description else suffix
        if len(alt) > MAX_ALT_TEXT_CHARS:
            raise ValueError(
                f"Image {index}: alt text including the original-image link exceeds "
                f"the {MAX_ALT_TEXT_CHARS:,}-character limit (got {len(alt):,}). "
                "Shorten --alt-text or omit --original-link-in-alt. Post not created."
            )
        updated.append(alt)
    for item, alt in zip(images, updated, strict=True):
        item["alt"] = alt


def _min_grapheme_count(text: str) -> int:
    """Strict lower bound on UAX #29 extended grapheme clusters (exact on ASCII)."""
    normalized = text.replace("\r\n", "\n")
    if not normalized:
        return 0
    if normalized.isascii():
        return len(normalized)
    count = 1
    for i in range(1, len(normalized)):
        prev = normalized[i - 1]
        curr = normalized[i]
        # UAX #29 GB4/GB5: CR, LF, and ASCII controls always break on both sides.
        if ord(prev) < 0x20 or ord(prev) == 0x7F or ord(curr) < 0x20 or ord(curr) == 0x7F:
            count += 1
        elif curr.isascii():
            # Printable ASCII is never Extend, ZWJ, SpacingMark, Hangul, Indic,
            # or Regional_Indicator; only a preceding GCB=Prepend (Cf/Lo/Mn)
            # could ever join onto it (GB9b).
            if prev.isascii() or unicodedata.category(prev) not in ("Cf", "Lo", "Mn"):
                count += 1
        elif prev.isascii() and unicodedata.category(curr) not in ("Mn", "Me", "Mc", "Cf", "Sk"):
            # After printable ASCII, only Extend/ZWJ/SpacingMark (Mn/Me/Mc/Cf,
            # plus emoji skin-tone modifiers in Sk) can continue the cluster.
            count += 1
    return count


def _append_original_links_to_post(post: Dict, image_urls: List[str]) -> None:
    text = post["text"]
    byte_length = _utf8_byte_length(text, "Post text")
    facets = list(post.get("facets", []))
    parts = [text] if text else []
    has_text = bool(text)
    for item, url in zip(_image_embed_items(post) or [], image_urls, strict=True):
        format_name = ORIGINAL_IMAGE_FORMAT_NAMES[item["image"]["mimeType"]]
        prefix = ("\n\n" if has_text else "") + ORIGINAL_IMAGE_POST_PREFIX.format(format=format_name)
        start = byte_length + len(prefix)
        byte_length = start + _utf8_byte_length(url, "Post text")
        parts.extend((prefix, url))
        has_text = True
        facets.append(make_facet(
            {"start": start, "end": byte_length},
            {"$type": "app.bsky.richtext.facet#link", "uri": url},
        ))
    if byte_length > MAX_POST_BYTES:
        raise ValueError(
            f"Post text exceeds the {MAX_POST_BYTES:,}-byte limit "
            f"(got {byte_length:,} bytes)."
        )
    full_text = "".join(parts)
    # Exact on ASCII and a strict UAX #29 lower bound when Unicode is present
    # (so non-ASCII captions + links >300 graphemes still fail locally); exact
    # multi-codepoint Unicode grapheme counting near 300 is left to the PDS.
    if _min_grapheme_count(full_text) > 300:
        raise ValueError(
            "Post text including original-image links exceeds the 300-character limit. "
            "Shorten the post or use --original-link-in-alt instead. Post not created."
        )
    post["text"] = full_text
    post["facets"] = facets


def create_post(args: argparse.Namespace) -> None:
    _require_valid_utf8(args.handle, "Handle")
    _require_valid_utf8(args.password, "Password")
    allow_insecure = bool(getattr(args, "allow_insecure_pds", False))
    args.pds_url = normalize_service_url(
        args.pds_url, service_name="PDS", allow_insecure=allow_insecure
    )
    if getattr(args, "record_service_url", None) is not None:
        args.record_service_url = normalize_service_url(
            args.record_service_url,
            service_name="record service",
            allow_insecure=allow_insecure,
        )
    if getattr(args, "image", None) and getattr(args, "embed_url", None):
        raise ValueError(
            "Use only one media source: --image or --embed-url. "
            "Either may be combined with --embed-ref."
        )
    if getattr(args, "text", None) is not None:
        _validate_text_length(args.text)
    if getattr(args, "lang", None) is not None:
        _validate_language_args(args.lang)
    locally_prepared = False
    if (
        getattr(args, "image", None)
        and getattr(args, "prepared_images", None) is None
        and _build_embed is _DEFAULT_BUILD_EMBED
    ):
        args.prepared_images = prepare_images(args.image, getattr(args, "alt_text", None))
        locally_prepared = True
    pool = _ApiSessionPool()
    pool_token = _API_SESSION_POOL.set(pool)
    try:
        session = bsky_login_session(args.pds_url, args.handle, args.password)
        interrupted = False
        try:
            access_token = session["accessJwt"]
            # The record's text-side lookups and the embed's are independent,
            # so they run at once; a failure in the record side is reported
            # first.
            has_embed = bool(args.image or args.embed_url or args.embed_ref)
            post, embed = _run_concurrently([
                lambda: _build_post_record(args),
                (lambda: _build_embed(args, access_token)) if has_embed else None,
            ])
            if embed:
                post["embed"] = embed

            image_urls = _original_image_urls(args.pds_url, session, post)
            curl_commands = _original_image_curl_commands(post, image_urls)
            if getattr(args, "original_link_in_alt", False) and image_urls:
                _append_original_links_to_alt(post, image_urls)
            if getattr(args, "original_link_in_post", False) and image_urls:
                _append_original_links_to_post(post, image_urls)

            print("\nCreating post:\n", file=sys.stderr)
            if args.verbose:
                print(json.dumps(post, indent=2), file=sys.stderr)
            resp_body = _publish_post(
                args.pds_url, access_token, session["did"], post, verbose=args.verbose
            )
            print(json.dumps(resp_body, indent=2))
            if image_urls:
                links, images = ("URL", "image") if len(image_urls) == 1 else ("URLs", "images")
                post_notice = ""
                if getattr(args, "original_link_in_post", False):
                    subject = "This link" if len(image_urls) == 1 else "These links"
                    post_notice = f" ({subject} will also appear in the image post text on Bluesky)"
                print(f"\nImportant: Use the following {links} to download "
                      f"the {images} from Bluesky{post_notice}:\n")
                for url, command in zip(image_urls, curl_commands, strict=True):
                    print(url)
                    print("\nAlternative download option using curl:\n")
                    print(command)
                    print()
        except KeyboardInterrupt:
            interrupted = True
            raise
        finally:
            # Revoke the refresh token on normal exit or error, so a long-lived
            # credential never outlives this run. Skip on Ctrl-C so an
            # unreachable PDS cannot stall exit for the logout timeout; the
            # session expires on its own.
            refresh_token = session.get("refreshJwt")
            if not interrupted and isinstance(refresh_token, str) and refresh_token:
                bsky_logout_session(args.pds_url, refresh_token)
    finally:
        if locally_prepared:
            args.prepared_images = None
        _API_SESSION_POOL.reset(pool_token)
        pool.close()


# === CLI Validation & Entry Point ===


def _env_nonblank(name: str, *, strip: bool = False) -> Optional[str]:
    """Return an env var if set and non-blank; optionally strip whitespace."""
    value = os.environ.get(name)
    if not value or not value.strip():
        return None
    return value.strip() if strip else value


def exit_error(*lines: str) -> None:
    raise SystemExit("\n".join(_terminal_safe(line) for line in lines))


def exit_for_error(exc: Exception) -> None:
    """Exit with an error's message, then its remedy hint on its own line."""
    hint = getattr(exc, "hint", None)
    exit_error(f"Error: {exc}", *([hint] if isinstance(hint, str) and hint else []))


def run_self_tests() -> None:
    """Run test_create_bsky_post.py, which ships alongside this script."""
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
    original_in_post = bool(getattr(args, "original_link_in_post", False))
    original_in_alt = bool(getattr(args, "original_link_in_alt", False))
    if original_in_post and not args.image:
        raise ValueError("--original-link-in-post requires --image.")
    if original_in_alt and not args.image:
        raise ValueError("--original-link-in-alt requires --image.")
    if any(not path.strip() for path in args.image or ()):
        raise ValueError("--image was given an empty value.")
    if args.image and len(args.image) > MAX_IMAGES_PER_POST:
        raise ValueError(f"At most {MAX_IMAGES_PER_POST} images per post.")
    alt_texts = getattr(args, "alt_text", None)
    if alt_texts and not args.image:
        raise ValueError("--alt-text requires --image.")
    if alt_texts and len(alt_texts) != len(args.image):
        raise ValueError("--alt-text count must match --image count.")
    min_alt_suffix = len(ORIGINAL_IMAGE_ALT_PREFIX) + MIN_ORIGINAL_IMAGE_URL_CHARS
    for index, alt_text in enumerate(alt_texts or (), 1):
        _require_valid_utf8(alt_text, "Alt text")
        if len(alt_text) > MAX_ALT_TEXT_CHARS:
            raise ValueError(
                f"Alt text exceeds the {MAX_ALT_TEXT_CHARS:,}-character limit "
                f"(got {len(alt_text):,} characters)."
            )
        if original_in_alt:
            min_alt_len = (len(alt_text) + 2 if alt_text else 0) + min_alt_suffix
            if min_alt_len > MAX_ALT_TEXT_CHARS:
                raise ValueError(
                    f"Image {index}: alt text including the original-image link exceeds "
                    f"the {MAX_ALT_TEXT_CHARS:,}-character limit (at least {min_alt_len:,}). "
                    "Shorten --alt-text or omit --original-link-in-alt. Post not created."
                )


def _validate_embed_args(args: argparse.Namespace) -> None:
    if args.image and args.embed_url:
        raise ValueError(
            "Use only one media source: --image or --embed-url. "
            "Either may be combined with --embed-ref."
        )
    if args.embed_url:
        _parse_url(args.embed_url)
    if args.embed_ref:
        parse_uri(args.embed_ref)


def _validate_text_length(text: str) -> int:
    byte_length = _utf8_byte_length(text, "Post text")
    if byte_length > MAX_POST_BYTES:
        raise ValueError(
            f"Post text exceeds the {MAX_POST_BYTES:,}-byte limit "
            f"(got {byte_length:,} bytes)."
        )
    return byte_length


def _is_valid_language_tag(language_tag: str) -> bool:
    if (
        not isinstance(language_tag, str)
        or not language_tag
        or len(language_tag) > 255
        or not language_tag.isascii()  # before lower(): avoid non-ASCII folding (e.g. Kelvin sign)
    ):
        return False
    normalized = language_tag.lower()
    if normalized in GRANDFATHERED_LANGUAGE_TAGS:
        return True
    subtags = normalized.split("-")
    if any(not s or len(s) > 8 or not s.isalnum() for s in subtags):
        return False
    if subtags[0] == "x":
        return len(subtags) > 1
    language = subtags[0]
    if not language.isalpha() or len(language) < 2:
        return False

    i, n = 1, len(subtags)
    if 2 <= len(language) <= 3:
        ext_end = min(n, i + 3)
        while i < ext_end and len(subtags[i]) == 3 and subtags[i].isalpha():
            i += 1
    if i < n and len(subtags[i]) == 4 and subtags[i].isalpha():
        i += 1
    if i < n and ((len(subtags[i]) == 2 and subtags[i].isalpha())
                  or (len(subtags[i]) == 3 and subtags[i].isdigit())):
        i += 1
    variants: set[str] = set()
    while i < n and (len(subtags[i]) >= 5 or (len(subtags[i]) == 4 and subtags[i][0].isdigit())):
        if subtags[i] in variants:
            return False
        variants.add(subtags[i])
        i += 1
    singletons: set[str] = set()
    while i < n and len(subtags[i]) == 1 and subtags[i] != "x":
        if subtags[i] in singletons:
            return False
        singletons.add(subtags[i])
        i += 1
        ext_start = i
        while i < n and len(subtags[i]) >= 2:
            i += 1
        if i == ext_start:
            return False
    if i < n and subtags[i] == "x":
        return i + 1 < n
    return i == n


def _validate_language_args(language_tags: Optional[List[str]]) -> None:
    if not language_tags:
        return
    if len(language_tags) > MAX_LANGS:
        raise ValueError(f"At most {MAX_LANGS} language tags may be supplied.")
    invalid = [tag for tag in language_tags if not _is_valid_language_tag(tag)]
    if invalid:
        raise ValueError(f"Invalid BCP 47 language tag: {invalid[0]!r}")


NON_EMPTY_FLAGS = (
    ("--reply-to", "reply_to"),
    ("--embed-url", "embed_url"),
    ("--embed-ref", "embed_ref"),
    ("--handle", "handle"),
    ("--password", "password"),
)


def validate_args(args: argparse.Namespace) -> None:
    for flag, name in NON_EMPTY_FLAGS:
        value = getattr(args, name, None)
        if value is not None:
            if not value.strip():
                raise ValueError(f"{flag} was given an empty value.")
            _require_valid_utf8(value, flag)
    args.pds_url = normalize_service_url(
        args.pds_url,
        service_name="PDS",
        allow_insecure=args.allow_insecure_pds,
    )
    args.record_service_url = normalize_service_url(
        args.record_service_url,
        service_name="record service",
        allow_insecure=args.allow_insecure_pds,
    )
    _validate_image_args(args)
    _validate_embed_args(args)
    _validate_language_args(args.lang)
    if args.reply_to:
        _require_post_collection(parse_uri(args.reply_to), "Reply target")
    if not args.text.strip():
        args.text = ""
    byte_length = _validate_text_length(args.text)
    if getattr(args, "original_link_in_post", False) and args.image:
        n_images = len(args.image)
        min_link_chars = (
            (len(ORIGINAL_IMAGE_POST_PREFIX.format(format="JPG")) + MIN_ORIGINAL_IMAGE_URL_CHARS) * n_images
            + 2 * (n_images - 1 + (1 if args.text else 0))
        )
        if byte_length + min_link_chars > MAX_POST_BYTES:
            raise ValueError(
                f"Post text exceeds the {MAX_POST_BYTES:,}-byte limit "
                f"(at least {byte_length + min_link_chars:,} bytes with original-image links)."
            )
        min_graphemes = (
            _min_grapheme_count(args.text) - int(args.text.endswith("\r")) + min_link_chars
        )
        if min_graphemes > 300:
            raise ValueError(
                "Post text including original-image links exceeds the 300-character limit. "
                "Shorten the post or use --original-link-in-alt instead. Post not created."
            )


def _missing_content_usage(prog: str) -> tuple[str, ...]:
    return (
        "Error: Post text or an embed is required.",
        "",
        "Set credentials via ATP_AUTH_HANDLE and ATP_AUTH_PASSWORD (use an app",
        "password from https://bsky.app/settings/app-passwords), then run e.g.:",
        f'  $ python3 {prog} "Hello, Bluesky! #greetings"',
        f'  $ python3 {prog} "Sunset" --image sunset.jpg --alt-text "Orange sunset"',
        f'  $ python3 {prog} "Worth a read" --embed-url "https://example.com/article"',
        "",
        f"Run 'python3 {prog} --help' for all options.",
    )


def main():
    parser = argparse.ArgumentParser(
        description="Create a Bluesky post with optional facets, replies, and embeds",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            'Examples:\n  %(prog)s "Hello, Bluesky!"\n'
            '  %(prog)s "Check this out!" --image photo.jpg --alt-text "A photo"\n'
            '  %(prog)s "Quoted with media" --embed-ref "at://did:plc:xxx/app.bsky.feed.post/yyy" --image photo.jpg\n'
            '  %(prog)s "Replying" --reply-to "at://did:plc:xxx/app.bsky.feed.post/yyy"'
        ),
    )
    parser.add_argument("--pds-url",
                        default=_env_nonblank("ATP_PDS_HOST", strip=True) or DEFAULT_PDS_URL,
                        help=f"PDS URL (default: {DEFAULT_PDS_URL} or ATP_PDS_HOST env var)")
    parser.add_argument(
        "--record-service-url",
        default=_env_nonblank("ATP_RECORD_SERVICE_HOST", strip=True) or DEFAULT_RECORD_SERVICE_URL,
        help=(
            "Network-wide record lookup service used for replies and quotes "
            f"(default: {DEFAULT_RECORD_SERVICE_URL} or ATP_RECORD_SERVICE_HOST)"
        ),
    )
    parser.add_argument("--allow-insecure-pds", action="store_true",
                        help="Allow HTTP service URLs on localhost/loopback only")
    parser.add_argument("--handle", default=None,
                        help="Bluesky handle (or ATP_AUTH_HANDLE env var)")
    parser.add_argument("--password", default=None,
                        help="Bluesky app password (prefer ATP_AUTH_PASSWORD env var; "
                             "values passed on the command line are visible to other local users via `ps`)")
    parser.add_argument("text", nargs="?", default="", help="Post text content")
    parser.add_argument("--image", action="append", metavar="PATH",
                        help="Image file to attach (can be specified up to 4 times)")
    parser.add_argument("--alt-text", action="append", metavar="TEXT",
                        help="Alt text for images (one per --image, in order)")
    parser.add_argument("--original-link-in-alt", action="store_true",
                        help="Append each image's original download URL to its alt text")
    parser.add_argument("--original-link-in-post", action="store_true",
                        help="Append clickable original-image download links to the post text")
    parser.add_argument("--lang", action="append", metavar="CODE",
                        help="BCP 47 language tag (e.g., 'en'; at most 3)")
    parser.add_argument("--reply-to", metavar="URI", help="URI of post to reply to")
    parser.add_argument("--embed-url", metavar="URL", help="URL to embed as a link card")
    parser.add_argument(
        "--embed-ref",
        metavar="URI",
        help="URI of post/record to quote; may be combined with image or link card",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print the complete pending record, and the body of a failed "
             "createRecord, to stderr",
    )
    parser.add_argument("--self-test", "--test", action="store_true", dest="self_test",
                        help="Run local parser/validation tests and exit")

    args = parser.parse_args()

    if args.self_test:
        run_self_tests()
        print("self-tests passed")
        return

    if not (
        args.text.strip()
        or args.image
        or args.embed_url is not None
        or args.embed_ref is not None
    ):
        exit_error(*_missing_content_usage(parser.prog))

    try:
        validate_args(args)
    except ValueError as e:
        exit_for_error(e)

    if args.password is not None:
        _warn(
            "warning: passing --password on the command line exposes it to other local "
            "users via `ps`; prefer the ATP_AUTH_PASSWORD environment variable."
        )
    else:
        args.password = _env_nonblank("ATP_AUTH_PASSWORD")
    if args.handle is None:
        args.handle = _env_nonblank("ATP_AUTH_HANDLE")

    if not args.handle or not args.password:
        exit_error(
            "Error: Both handle and password are required.",
            "Set ATP_AUTH_HANDLE and ATP_AUTH_PASSWORD environment variables,",
            "or use --handle and --password arguments.",
        )

    try:
        _require_valid_utf8(args.handle, "Handle")
        _require_valid_utf8(args.password, "Password")
    except ValueError as e:
        exit_for_error(e)

    args.prepared_images = None
    args._release_prepared_images = False
    if args.image:
        try:
            args.prepared_images = prepare_images(args.image, args.alt_text)
            args._release_prepared_images = True
        except ValueError as e:
            exit_for_error(e)

    try:
        create_post(args)
    except requests.exceptions.InvalidHeader:
        exit_error("Error: API request failed: InvalidHeader")
    except (XrpcError, ValueError) as e:
        exit_for_error(e)
    except requests.RequestException as e:
        exit_error(f"Error: API request failed: {e}")


if __name__ == "__main__":
    main()
