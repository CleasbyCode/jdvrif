# Posting via the Bluesky API — the security-hardened edition

A guide to creating posts via the Bluesky API, including rich-text facets
(mentions, links, hashtags, cashtags), replies, quote posts, image embeds,
and website cards — with the safety rails a script needs when it fetches
untrusted content from the open web.

*July 23, 2026 — updated December 30, 2026*

This guide covers the [local Python helper](create_bsky_post.py), a fork of
Bryan Newbold's [cookbook script](https://github.com/bluesky-social/cookbook/blob/main/python-bsky-post/create_bsky_post.py)
and a companion to the AT Protocol team's [original guide](https://atproto.com/blog/create-post)
(August 2023). For a shorter command reference, see the [README](README.md).

The fork adds hashtag and cashtag facets, per-image alt text, aspect ratios,
original-blob links, language tags and record-with-media embeds. It also
checks destinations and limits the work involved in rendering untrusted
previews.

## Contents

- [Getting started](#getting-started)
- [Authentication](#authentication)
- [Post record structure](#post-record-structure)
- [Languages](#setting-the-posts-language)
- [Rich-text facets](#rich-text-facets)
- [Replies and record-service trust](#replies)
- [Quote posts and record-with-media](#quote-posts-and-record-with-media)
- [Image embeds](#image-embeds) and [worker isolation](#worker-isolation-and-decoding)
- [Website card embeds](#website-card-embeds)
- [The security layer](#the-security-layer)
  - [Connection pinning](#connection-pinning)
  - [Redirects and deadlines](#redirects-and-deadlines)
  - [Concurrency and reuse](#concurrency-and-reuse)
  - [Publication recovery](#publication-recovery)
  - [Response limits and diagnostics](#response-limits-and-diagnostics)
- [Putting it all together](#putting-it-all-together)
  - [Original-image links](#original-image-links)
  - [Tests and documentation checks](#tests-and-documentation-checks)

## Getting Started

Use Python 3.11 or newer. From the directory containing the script, install
the versions in [requirements.txt](requirements.txt), preferably in a virtual
environment. The file pins Requests, Pillow, regex, chardet, urllib3 and
idna. The helper uses urllib3 and idna directly for pinned HTTPS downloads
and hostname conversion.

```bash
python3 -m pip install -r requirements.txt
```

These are selected version pins, not a complete dependency lock.
`certifi` and `charset-normalizer` are
resolved within their dependencies' allowed ranges and may change between
installs. Fully repeatable installs also require locking transitive versions
and recording the target Python/platform environment. See
[pip's repeatable-install guidance](https://pip.pypa.io/en/stable/topics/repeatable-installs/).

### Credentials and first post

You'll need a Bluesky account and an **app password**. Create one at
<https://bsky.app/settings/app-passwords> — do **not** use your main account
password. App passwords can be revoked individually and cannot change your
authentication settings, though they still grant access to publish and manage
account content.

Set your credentials as environment variables (you can also pass `--handle` on
the command line for the handle alone). In an interactive Bash shell, read the
password at a hidden prompt so its value is not typed into a command that shell
history can retain. Command-line passwords may appear in process listings.
The helper warns if you pass `--password`.

```bash
export ATP_AUTH_HANDLE='your-handle.bsky.social'
read -r -s -p 'Bluesky app password: ' ATP_AUTH_PASSWORD
printf '\n'
export ATP_AUTH_PASSWORD
```

The environment variable remains available to processes launched from this
shell. Run `unset ATP_AUTH_PASSWORD` when you finish posting.

For automation, keep options under your control. Pass arbitrary captions
as literal UTF-8 with `--text-stdin` or put `--` immediately before the final
caption. Stdin preserves trailing newlines and cannot be combined with
positional text. The helper rejects stdin longer than 3,000 bytes before
decoding it or treating a whitespace-only caption as empty. Long options
must be spelled out.

```bash
printf '%s' "$caption" | python3 create_bsky_post.py --image photo.jpg --text-stdin
python3 create_bsky_post.py --image photo.jpg -- "$caption"
```

Set `ATP_PDS_HOST` when using `ATP_AUTH_PASSWORD` with a custom personal
data server (PDS).
A conflicting `--pds-url` is rejected before login. Without `ATP_PDS_HOST`,
the environment password can only be sent to `https://bsky.social`.

The following command publishes immediately. The example record IDs, image
paths and handles used below are placeholders to replace with your own.

```bash
python3 create_bsky_post.py "Hello, Bluesky! #greetings"
```

For repeated runs from this directory, `python3 -m create_bsky_post --help`
uses the same CLI and can reuse cached Python bytecode. Replace `--help` with
your usual arguments. If your virtual environment was installed without
bytecode, you can precompile Pillow once after installation with
`python3 -m compileall -q "$(python3 -c 'import PIL; print(PIL.__path__[0])')"`.
The isolated image worker reads cached bytecode but never writes it.

Some more examples:

```bash
# an image with alt text (up to 4 images per post)
python3 create_bsky_post.py "Sunset over the bay" \
    --image sunset.jpg --alt-text "Orange sunset over a calm bay"

# a website card
python3 create_bsky_post.py "Worth a read" --embed-url "https://example.com/article"

# a reply
python3 create_bsky_post.py "Replying" \
    --reply-to "at://did:plc:xxx/app.bsky.feed.post/yyy"

# a quote post -- bsky.app URLs work too
python3 create_bsky_post.py "Quoting this post" \
    --embed-ref "https://bsky.app/profile/example.com/post/yyy"

# a quote post with attached media (record-with-media)
python3 create_bsky_post.py "Quoted with media" \
    --embed-ref "at://did:plc:xxx/app.bsky.feed.post/yyy" --image photo.jpg

# multilingual post
python3 create_bsky_post.py "สวัสดีชาวโลก! Hello World!" --lang th --lang en-US
```

The next sections follow a post from authentication to the publication
receipt.

## Authentication

The helper sends the login identifier and app password to the configured
PDS using `com.atproto.server.createSession`. It
requires nonblank UTF-8 credentials. Unlike mention and record handles,
the login identifier does not undergo a local handle syntax check. The PDS
decides whether to accept it.

A successful login supplies an access token (`accessJwt`) and the account
DID. The helper accepts a missing or null `refreshJwt`. It posts once and
does not refresh the session. After a validated login, if a refresh token
is available, the helper attempts `com.atproto.server.deleteSession` on
success or ordinary failure. Revocation is best effort. A warning means
the session may remain valid until expiry. A keyboard interrupt during
posting skips logout to avoid a further network wait. If the login answer is
refused because a field is malformed, a usable refresh token in it is revoked
before the error is reported.

```python
def bsky_login_session(pds_url: str, handle: str, password: str) -> Dict:
    with _open_api_response(
        "POST",
        _api_url(pds_url, "com.atproto.server.createSession"),
        timeout=30,
        operation="waiting for createSession response headers",
        json={"identifier": handle, "password": password},
    ) as resp:
        # Only recognised codes select local login hints.
        _raise_for_xrpc(resp, "createSession", label="Login", hints=LOGIN_ERROR_HINTS)
        data = _json_object(resp, "createSession")
    access_token, did = data.get("accessJwt"), data.get("did")
    # The tokens become Authorization headers and the DID the repo that
    # createRecord writes to, which its answer and any recovery getRecord
    # lookup are checked against, so a blank or malformed token or a non-DID
    # value is refused here rather than sent on or echoed. None is quoted: two
    # are credentials. A missing refresh token only means no logout.
    refresh_token = data.get("refreshJwt")
    if not _is_bearer_token(access_token):
        problem = "missing or malformed accessJwt"
    elif refresh_token is not None and not _is_bearer_token(refresh_token):
        problem = "malformed refreshJwt"
    elif not _is_did(did):
        problem = "missing or malformed did"
    else:
        return data
    # The PDS did open a session: end it rather than leave it to expire.
    if _is_bearer_token(refresh_token):
        bsky_logout_session(pds_url, refresh_token)
    raise ValueError(f"createSession response has a {problem}")
```

Login refuses redirects and reads the response under a deadline and a size
cap. Tokens must contain 1 to 16,384 printable non-space ASCII characters.
This checks suitability for an HTTP header. The helper does not verify JWT
signatures. It checks the DID syntax and the [2,048-character limit](https://atproto.com/specs/did)
before using the DID as the repository identifier. Publication and recovery
responses must name the requested repository, collection and record key.

Most API operations use `_raise_for_xrpc()`, which accepts only 2xx
responses. A 3xx is refused. For other failures it attempts a bounded read
of the error body. Handle resolution checks status directly and treats a
non-2xx response as an unresolved handle.

For login, a recognised API code selects a local summary and, where
available, a hint. The script suppresses arbitrary server messages. Unknown
codes leave only the operation and HTTP status. A two-factor authentication
error can produce these two lines, wrapped here for readability.

```text
Error: Login failed with HTTP 401 (AuthFactorTokenRequired).
This account has email two-factor authentication enabled, which the account
    password cannot bypass. Use an APP password instead, created at
    https://bsky.app/settings/app-passwords.
```

The other login hints cover rejected credentials, rate limiting and account
takedowns. A credential rejection alone cannot establish that an app
password was revoked.

The PDS defaults to `https://bsky.social` and can be pointed elsewhere with
`--pds-url` or the `ATP_PDS_HOST` environment variable (the record lookup
service has the same pairing: `--record-service-url` / `ATP_RECORD_SERVICE_HOST`).
Use an HTTPS origin with an optional port. A single trailing slash is
accepted and removed. Other paths, query strings and fragments are refused.
For local development, `--allow-insecure-pds` permits HTTP for either
service only on `localhost` or a loopback IP literal. The helper excludes
`127.0.0.1.`, `localhost.` and `pds.localhost` because they can trigger
ordinary name resolution. It rebuilds the URL from the checked hostname,
so a spelling such as `127。0。0。1` uses the normalised form `127.0.0.1`.

These services are operator-configured and can point to private addresses.
The [public-address checks](#connection-pinning) apply to link-card
downloads. Choose both service origins carefully.

## Post Record Structure

A minimal post record is unchanged from the original guide:

```json
{
  "$type": "app.bsky.feed.post",
  "text": "Hello World!",
  "createdAt": "2026-07-23T17:00:00.000000Z"
}
```

The script builds it like this, using a timezone-aware UTC timestamp with the
preferred trailing `Z`:

```python
def _created_at_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
```

`_build_post_record()` starts with the required fields.

```python
post: Dict = {
    "$type": "app.bsky.feed.post",
    "text": args.text,
    "createdAt": _created_at_now(),
}
```

The finished record goes to `com.atproto.repo.createRecord`, and the response
contains the new post's AT URI and CID. Unlike the original, the script picks
the record key itself: a fresh TID (a timestamp-based identifier, the same kind
the PDS would otherwise generate). Why that matters is covered under
[the security layer](#the-security-layer).

Before login, the script checks every post against both lexicon limits of
3,000 UTF-8 bytes and 300 extended grapheme clusters. The `regex` package's
`\X` pattern counts clusters, including joined emoji and combining sequences.
With `--original-link-in-post`, it includes the minimum possible link in the
preflight check and validates the final text again after upload. Facets
continue to use UTF-8 byte offsets.

## Setting the Post's Language

Languages are passed with repeatable `--lang` flags (at most 3, per the
lexicon) and stored in the `langs` field.

```json
{ "langs": ["th", "en-US"] }
```

Where the original script accepted any string, the fork validates each tag
against the actual BCP 47 grammar — language, extlang, script, region,
variants, extensions, private-use subtags, and the grandfathered tags like
`i-klingon` — so a malformed tag like `--lang en--US` fails locally with a
clear error instead of producing a malformed record.

Note that the grammar is deliberately more permissive than the IANA registry:
a 4–8 letter primary subtag is reserved or registered rather than illegal, so
`--lang english` is *syntactically* valid and passes. Validating tags against
the registry itself is out of scope for a single-file script.

## Rich-Text Facets

Facets are annotations over byte ranges of the post text. The fork produces
three kinds: **links**, **mentions**, and **tags** (hashtags and cashtags).

### Byte offsets, computed once

Facet indices are *byte* offsets into the UTF-8 encoding of the text, not
character offsets. The original worked around this by running regexes over
encoded bytes. The fork instead matches on the decoded string (where Unicode
categories are available) and converts with a precomputed offset table.
`parse_facets()` builds the table once and shares it with the internal link
scanner `_scan_urls()` and with `parse_mentions()` and `parse_hashtags()`;
the public `parse_urls()`, `parse_mentions()` and `parse_hashtags()` each
build their own when called directly without an offset table.

```python
def _byte_offsets(text: str) -> List[int]:
    if text.isascii():
        return list(range(len(text) + 1))
    offsets = [0]
    for character in text:
        offsets.append(offsets[-1] + len(character.encode("UTF-8")))
    return offsets
```

### Mentions

Mentions are matched with a handle regex based on the
[handle syntax spec](https://atproto.com/specs/handle), then each candidate
is resolved to a DID via `com.atproto.identity.resolveHandle`. If a handle
doesn't resolve, it's skipped and simply renders as plain text, with a warning
naming it. The original skipped only a handle the server rejected with HTTP 400;
it set no timeout, so a stalled lookup hung it, and any other error stopped it.
The fork handles lookup failures and timeouts as unresolved mentions. It adds

* a Unicode-aware word-boundary check, so `email@example.com` is not treated
  as a mention of `example.com`. Invisible BiDi marks and a stray BOM are
  looked through (an RTL post can put U+200E right before `@`), a zero-width
  space counts as a break, and joiners (ZWJ, ZWNJ, soft hyphen, word joiner)
  still glue the two sides into one word; links use the same check,
* a 253-character handle length cap and strict `HANDLE_REGEX` fullmatch,
  applied to the whole candidate after `@` (only trailing dots are trimmed),
  so an invalid handle such as `@alice.bsky.social-` or
  `@alice.com@bob.com` is left as plain text instead of being shortened to a
  different handle (`alice.bsky`, `alice.com`); the same word-boundary check
  applies after the candidate,
* no mention directly after `/` or `=`, so a web address typed without its
  scheme (`medium.com/@alice.bsky.social`) does not notify anyone,
* case-insensitive deduplication, so the same handle mentioned twice is
  resolved once,
* concurrent lookups (up to 8 at a time) sharing one 20-second overall budget,
  so a post full of unresolvable handles cannot stall for minutes,
* validation that the returned DID actually looks like a DID.

### Links

An apostrophe inside a URL path or query remains part of the link. The
scanner removes a wrapping pair of single quotes and reserves the entire
URL before resolving mentions, so `https://example.org/O'Connor/@alice.example`
does not create a mention.

URLs are matched (ending at whitespace or a zero-width space), then trailing
punctuation and BiDi formatting marks/isolates are trimmed the way people
actually write: `https://bsky.app.` drops the final period, typographic
quotes and non-ASCII sentence punctuation (`“https://example.com”`,
`https://example.com…`, `https://example.com。`) and BiDi wrappers
(`⁦https://example.com/⁩`) are dropped, and bracket trimming is balance-aware
for both ASCII pairs (`()`, `[]`, `{}`) and common Unicode pairs (`（）`,
`「」`, `『』`, `【】`, `《》`, `〈〉`, `〔〕`, `［］`, `｛｝`): a trailing closer stays when it matches an opener
inside the URL (so `(https://example.com/a_(b))`, `https://example.com/a)_(b)`
and `https://example.com/東京（日本）` keep their balanced closers, while
`「https://example.com」` drops the unmatched one). Every candidate is finally
re-parsed and must be a well-formed `http(s)` URL with no embedded
credentials, BiDi controls, or empty host label (`https://.../x`), and a port
from 1 to 65535 before it becomes a facet.

### Hashtags and cashtags

New in the fork. Hashtags follow the official composer's rules: they support
the fullwidth `＃` as well as `#`, end at whitespace or at an invisible
character such as a zero-width space or joiner (so `#foo` followed by a
zero-width space and `bar` tags `foo`). The fork also ends a tag at a BiDi
mark or a stray BOM, so the U+200F that often follows a Hebrew or Arabic tag
is not part of it. Emoji newer than Python's Unicode tables and flags spelled
with format characters (England's, for example) are kept. Tags may not
start with the emoji variation selector U+FE0F, strip trailing punctuation, and are rejected when made only
of ASCII digits and punctuation. They also enforce the 64-grapheme / 640-byte
lexicon limits using `regex`'s UAX #29 extended grapheme cluster count (`\X`),
matching post captions. Tags that exceed the
bound remain plain text; their presence does not invalidate the post. Cashtags
like `$TSLA` become tags too.

```python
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
```

### No overlapping facets

The three parsers can disagree — `https://example.com/@alice.test/#topic`
contains something that looks like a mention and something that looks like a
hashtag, all inside a URL. The fork resolves conflicts in two steps. One scan
for URLs finds every URL-shaped run of text, and nothing inside one becomes a
mention or tag, even when that text is rejected as a link: so
`https://example.com/50%/@alice.bsky.social` stays plain text rather than
turning into a mention of `alice.bsky.social`. (Links themselves never
overlap: each lies inside its own run.) As a bonus, mentions inside URLs are
never even sent to `resolveHandle`. Then mentions, and after them tags,
reserve their byte ranges, and any span overlapping an already-reserved
range is dropped. Hashtags and cashtags never overlap each other either: in
`#foo($TSLA)` the hashtag wins.

## Replies

A reply must reference both the immediate **parent** post and the thread's
**root** post, each as a strong ref (`uri` + `cid`). The logic is the same as
the original — fetch the parent via `com.atproto.repo.getRecord`; if the
parent is itself a reply, reuse its root ref, otherwise the parent *is* the
root — with several correctness fixes layered on:

* The helper looks up records through `https://public.api.bsky.app` by
  default. Use `--record-service-url` to select a different service.
  Availability depends on the records the service can retrieve.
* A handle in a web link or AT URI is resolved through your own PDS
  before lookup. Stored references, including `reply.root`, must use a
  DID because handles can be reassigned.
* If the parent supplies a root CID, the helper checks its syntax and
  reuses it. When the CID is absent, it fetches the root post.
* Reply URIs must identify the `app.bsky.feed.post` collection. The helper
  decodes and re-encodes each record CID to check canonical base32 CIDv1
  encoding with the DAG-CBOR codec and SHA-256.
* The helper caps the `getRecord` response size and checks the returned
  reference against the exact requested URI, including DID, collection and
  record key. It also checks the post type when a reply needs post content.

**Trust boundary.** The helper sends these lookups without your login
token. HTTPS authenticates the service endpoint. The service still supplies
the content and CID. The helper does not recompute that CID from the record
or verify a [signed repository proof](https://atproto.com/specs/repository).
The same trust requirement applies to quotes.

## Quote Posts and Record-with-Media

`--embed-ref` embeds a strong reference to another record
(`app.bsky.embed.record`). You can pass an `at://` URI for any record, or a
`https://bsky.app/profile/…` URL for a post, a list (`app.bsky.graph.list`),
or a feed generator (`app.bsky.feed.generator`); the script maps the web path
to the right collection. A handle in a `bsky.app` URL may be written in any
case, since handles are case-insensitive; a DID must be written exactly, with a
lowercase `did:`, and is never case-folded. An `at://` URI must be written in
its plain canonical form, without even an empty `?` or `#`: one naming a DID
is copied verbatim into the post, and one naming a handle is rewritten with
the DID your PDS resolves that handle to before the record is looked up.

If you combine `--embed-ref` with `--image` or `--embed-url`, the script
produces the `app.bsky.embed.recordWithMedia` embed (one member of the post's
`embed` union) that the original never
supported. This schematic shows the wrapper; the quoted placeholders stand
for a resolved record URI and CID, and the empty image array must be populated
with the uploaded image entries described below before posting:

```json
{
  "$type": "app.bsky.embed.recordWithMedia",
  "record": { "$type": "app.bsky.embed.record", "record": { "uri": "…", "cid": "…" } },
  "media": { "$type": "app.bsky.embed.images", "images": [] }
}
```

## Image Embeds

Each post can carry up to four images. The
[Bluesky posting guide](https://github.com/bluesky-social/bsky-docs/blob/main/docs/advanced-guides/posts.md)
documents the `app.bsky.embed.images` image blob limit of **2,000,000 bytes**
per file. The helper checks this limit before upload. External card
thumbnails have a separate 1,000,000-byte limit.

The [April 2026 announcement](https://github.com/bluesky-social/atproto/discussions/4832)
described plans to raise the blob limit from 1 MB to 2 MB and to support
4000 × 4000 pixels in the Bluesky client and CDN, up from 2000 × 2000.
The dimension figure does not establish a universal PDS rejection threshold.
The helper's own caps of 16,384 pixels per side and 40 million pixels per
image bound decoder work. Passing those checks cannot guarantee acceptance
or display by a particular service.

Files are read defensively: opened with `O_NOFOLLOW` (with an lstat/fstat
identity check on platforms that lack it), `O_NOCTTY`, `O_CLOEXEC`,
`O_BINARY` (so Windows CRT mode never treats byte `0x1A` of a PNG header as
EOF), and `O_NONBLOCK` (so opening a FIFO cannot hang before `fstat` rejects
it; blocking reads are restored once verified as a regular file).
So a path whose final component is a symlink, a FIFO, or a device such as
`/dev/stdin`, is refused. Symlinked *directories* earlier in the path are still
followed; the check guards the file itself, not every component leading to it.

Python callers who pass `args.prepared_images` to `create_post(args)` must
supply one entry per image path, in order. If `args.alt_text` is supplied,
the descriptions must match. Before login the helper checks the supplied
bytes in one isolated worker batch and compares the decoded dimensions
and MIME type with the supplied metadata. It leaves the caller's batch
unchanged and does not reopen the files.

All local images supplied with `--image` are read and validated before the
script logs in, so a typo in the fourth filename fails the command before any
network request is made and before a single blob is uploaded. Each image first
passes parent-process preflight: magic-byte format detection plus PNG `IHDR`
dimensions and `acTL` frame/total-pixel limits, WebP RIFF canvas dimensions
and `ANMF` frame/total-pixel limits (because its native decoder can allocate
canvas buffers during `Image.open()`, before Pillow returns dimensions to the
caller), and GIF block-count limits. The worker receives the detected formats
and does not repeat preflight. The whole batch is decoded in one worker
process.

```python
def inspect_images(images: List[tuple[bytes, str]], *, remote: bool = False) -> List[Dict[str, Any]]:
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
```

### Worker isolation and decoding

The worker fully decodes each image. Where Pillow's plugin has its own
`verify()` (PNG, whose data-chunk CRCs decoding skips), that pass runs first on
a separate open. For JPEG, GIF and WebP `verify()` checks nothing, so those
are opened once and the full decode does the checking; JPEG `verify()` would
not reject truncated pixel data anyway. The parent kills and reaps an
overrunning worker. The wall-clock budget is 15 seconds for startup plus
five seconds per distinct image. Bytes arrive through a pipe in length-prefixed
frames. The worker processes one image at a time, avoiding a second copy of
the complete batch.

Only the main image of a JPEG is decoded. Some phones and editors list
secondary images (a depth map, a second lens) in its multi-picture index;
nothing displays them, and an edited file can keep the index after losing the
images it lists.

The child starts with `-I -S -B` in an empty temporary directory. The
restored import path excludes the caller's working directory and the
script directory. The environment is restricted to `PATH`, `SYSTEMROOT`,
`WINDIR`, `LANG` and `LC_ALL`. The worker receives the image bytes without
the parent's posting credentials. It retains the user's OS permissions.
Process separation and resource limits do not provide a full filesystem,
network or system-call sandbox.

Before restoring `sys.path` and importing Pillow, the child applies the
following limits where Python's `resource` module and the corresponding
OS facilities are available. It preserves stricter inherited limits.

| Resource | Requested limit |
| --- | --- |
| Address space (`RLIMIT_AS`) | 768 MiB on Linux. Skipped on macOS. |
| CPU time | The batch time budget, rounded up to whole seconds |
| Output file size | 16 KiB, including the worker's reply file |
| Open file descriptors | 64 |
| Conventional core files | Zero bytes |

On Linux, `RLIMIT_CORE` can be ignored when the system pipes crash data to
an external handler. Image bytes could then reach that handler. See
[core(5)](https://man7.org/linux/man-pages/man5/core.5.html).

The main script holds the password and session tokens, so when run from the
command line it also sets `RLIMIT_CORE` to zero and, on Linux, marks itself
non-dumpable, which covers piped crash data too. Both are best effort. A
program that imports the module keeps its own settings.

The worker program contains the decoder functions and the image dimension
check it shares with the parent.
It loads the detected format's Pillow plugin explicitly. On supported
Linux systems the parent can wait for process exit using a PID file
descriptor, with a timed wait as a fallback. In the earlier benchmark,
validating a 1280 × 960 JPEG with cached dependency bytecode took 55.6 ms
with the event-driven wait and 64.5 ms with polling. Each path ran eight
times. The measurement covered `inspect_images()`, excluding file reads,
CLI startup and uploads.

Animation is limited to 100 frames and 80 million decoded pixels. Parent
preflight stops at the 101st GIF image block. The worker checks canvas area
times frame count before the full decode loop and tracks actual frame sizes
during decoding. Pillow can grow a GIF canvas inside `seek()` before the loop
sees its new dimensions. The worker therefore sets `Image.MAX_IMAGE_PIXELS`
to 40 million and treats decompression-bomb warnings as errors. For example,
a 16,385 × 4,000 RGBA canvas alone would take about 250 MiB.

The parent treats the worker response as untrusted. It rejects oversized
replies, invalid JSON, excessive nesting, invalid dimensions and unsupported
MIME types. Validation leaves the bytes unchanged. The helper uses the
detected format for the upload MIME type and accounts for EXIF orientations
5–8 in the published `aspectRatio` so clients can reserve display space.

Supply one `--alt-text` per image in attachment order or omit the option
entirely. The image lexicon requires an `alt` string. The helper starts with
an empty string for omitted descriptions and can then append an original
link. The limit of 2,000 Unicode code points includes any appended link
and separators. This is a helper policy, independent of the lexicon.

**Your image's metadata is published with it.** Because the script uploads
the file byte for byte, any EXIF metadata in it, including GPS location and
camera details, can become public. A re-encoded CDN preview can hide
metadata that remains in the original blob. Remove sensitive information
before posting. Blanket metadata stripping can also remove embedded data
you intended to preserve.

The helper sends bytes to `com.atproto.repo.uploadBlob`. It accepts a
returned `blob` only when `$type` is `"blob"`, `ref` matches the CIDv1
computed from the original bytes (raw codec, SHA-256), and `mimeType` and
`size` match the upload. It copies only those four fields into the `image`
field of each entry in the embed's `images` array.

Each path is read separately. Identical byte sequences share one validation
and upload per batch, and parallel upload budgets use the total unique
byte count. Each attachment retains its position and description. Duplicate
bytes share a CID and download URL. See [original-image links](#original-image-links)
for how the helper selects the download origin and builds the receipt.

## Website Card Embeds

`--embed-url` publishes the full URL, including signed paths, queries and
fragments. The helper warns about queries and fragments. Check the entire
link for secrets before posting. The card uses `app.bsky.embed.external`.

### When a preview fails

| Condition | Result |
| --- | --- |
| Invalid input URL, prohibited page address, blocked page port or unverified page DNS destination | Publication stops. Destination rejection also applies to followed page redirects. |
| Verified public HTTP destination without `--allow-http-preview` | The URL is published without fetching page content. |
| Verified page fails to load, declares a non-HTML media type or exceeds the parse budget | The helper can publish a URL-only card. |
| Blocked, unreadable or invalid thumbnail, or failed thumbnail upload | The helper keeps the card text and omits the thumbnail. |

Enabling `--allow-http-preview` lets someone on the network influence the
preview. For HTTPS pages the helper refuses HTTP redirects and HTTP
thumbnails. A relative `og:image` is resolved with `urljoin` against the
final page URL after redirects. Spaces and non-ASCII characters after the host
are percent-encoded, here and in a redirect's `Location` (whose raw bytes are
read as UTF-8), so `/my photo.jpg` is fetched. The page and thumbnail use the same
[connection checks](#connection-pinning).

### Streaming the head

The helper checks a declared media type before reading the body. It accepts
a missing type. For HTML it retains at most 1,000,000 decoded response bytes.
As chunks arrive, a tokenizer looks for the first real `</head>` or `<body>`.
It ignores matching text in comments, attribute values and text-only
elements such as `script`, `style` and `title`. The last chunk and network
buffers may include body data. Once the boundary is detected, the helper
stops requesting chunks and uses only the preceding bytes. If no boundary
is visible, as can happen with UTF-16, it uses the bounded prefix.

During this pass Latin-1 maps bytes to characters one-to-one for offset
tracking. The helper checks the offset against the parser's line and
column and captures a usable charset declaration from the first 64 KiB.
Python's `html.parser` can rescan an unfinished tag, comment or script
on each feed. The helper batches new bytes until it has at least as many
as the parser is holding back, flushing the remainder at the cap or end
of input. This limits repeated scanning even for very small HTTP chunks.

### Choosing a character encoding

Decoding is best effort. A server can label UTF-8 text as ISO-8859-1 and
produce `CafÃ©` instead of `Café` without any decoding exception. The
helper uses the following order.

1. A UTF-8 or UTF-16 byte-order mark takes precedence.
2. Try the HTTP `Content-Type` charset strictly. The parser respects quoted
   parameters and skips header values longer than 1,024 characters to
   bound parsing work.
3. Try the captured HTML declaration and UTF-8. Unsupported labels and
   in-document UTF-16 or UTF-32 declarations are skipped. If strict decoding
   fails, the helper can accept a mostly successful decode with replacement
   characters.
4. Consider the XML declaration's `encoding=` on the first line and a
   statistical guess from chardet, with charset-normalizer as a fallback
   when chardet is unavailable. Only the first 64 KiB is sampled. A pure
   ASCII sample skips statistical detection. Candidate encodings are
   tested against the full retained head, since the sample can end in
   the middle of a multibyte character.
5. Fall back to Windows-1252 with replacement characters.

The detector normally needs confidence of at least 0.2. A lower positive
Shift-JIS or CP932 score can qualify if decoding the full head yields at
least eight full-width kana and at most one replacement character per
hundred kana. The helper excludes byte transformations such as `zlib`,
`bz2` and `base64`, non-page codecs such as `idna` and `unicode_escape`,
and UTF-7. A linear scan for the XML declaration avoids the backtracking
cost of a general-purpose regular expression.

### Extracting metadata

A second parser processes the decoded text without building a DOM. It
keeps the first nonblank content for each recognised key, matching names
case-insensitively and preferring `property=` over `name=`. The card uses
`og:title` and `og:description`, with the first `<title>` and the
`description` meta tag as fallbacks. As in browsers, each run of ASCII
whitespace in the title, line breaks included, becomes one space. Once all three Open Graph properties,
including `og:image`, have been captured, metadata extraction can stop.
This early exit applies to parsing after the download.

The parser keeps up to 12,040 raw title characters. It handles character
references once, using the helper's decoding on older Python releases and
`html.parser`'s escapable raw-text handling on releases that provide
`RCDATA_CONTENT_ELEMENTS` (Python 3.14 and backports such as 3.11.16). Card titles and descriptions
are capped at 300 and 1,000 Unicode code points respectively. Truncation
respects UAX #29 extended grapheme cluster boundaries (avoiding splits inside
combining marks, skin-tone sequences, ZWJ emoji, flags and Indic conjuncts)
and trims any dangling trailing zero-width joiner.

A start tag longer than 65,536 characters ends the parsed head at that
tag. The installed `html.parser` decides where each tag ends, working on a
window of at most that length, which limits its temporary allocations. For
simple tags whose attributes are not needed, a possessive regular expression
then skips building the attribute list. The byte buffer, decoded text, parser
state and charset detector can together use more memory than the retained
bytes.

The external thumbnail limit is 1,000,000 bytes. Before opening remote
images the isolated worker checks that the imported Pillow version matches
the tested pin, `13.0.0`. A different or unknown version omits the thumbnail.

## The Security Layer

### Connection pinning

For link-card downloads the helper checks the addresses returned by the
resolver before connecting. It rejects a host if any returned address fails
the public-unicast checks. These cover private, loopback, link-local and
multicast addresses. For supported IPv6 translation prefixes, the helper
also checks the embedded IPv4 address. These checks build on Python's
`ipaddress` classifications.
For example, the helper refuses `64:ff9b::169.254.169.254` because it
contains a link-local IPv4 address. It allows `64:ff9b::8.8.8.8`,
which is what lets the script keep working on IPv6-only networks where DNS64
synthesizes every answer into that prefix. The deprecated 6to4
(`2002::/16`) prefix and the IANA IPv6 IETF Protocol Assignments block
(`2001::/23` — covering Teredo `2001::/32`, local/anycast PCP/TURN/SRP
`2001:1::/32`, benchmarking `2001:2::/48`, AMT `2001:3::/32`, ORCHID/ORCHIDv2
`2001:10::/28` and `2001:20::/28`, and DRIP `2001:30::/28`) are refused by
explicit prefix checks, because Python releases classify several of those
ranges inconsistently or as global. The local-use translation prefix
`64:ff9b:1::/48` is refused too, and an ISATAP address (`…:5efe:a.b.c.d`) is
checked against its embedded IPv4 address. Explicit checks also cover
special-purpose ranges where Python versions can disagree, including
`192.0.0.0/24`, the deprecated 6to4 relay anycast
`192.88.99.0/24`, `198.18.0.0/15`, `100::/64`, `3fff::/20` and `5f00::/16`,
and the IPv4-mapped and IPv4-translated forms `::ffff:0:0/96` and
`::ffff:0:0:0/96` (a DNS answer in mapped form is converted to plain IPv4
first, and checked as that).
An IPv6 zone (`%eth0`) names a local interface, never a public destination,
so a scoped address is refused, and any `%` in a URL's host is refused before
DNS is asked. Hostnames that reach the resolver must consist of DNS labels
(letters, digits, hyphens and underscores) or be IP literals. The
connection is then made directly to a validated IP literal, while TLS still
authenticates the original hostname via SNI and certificate checks. Because
the connection goes to the address that was checked, a malicious DNS server
can't pass validation with a public IP and then rebind the name to
`169.254.169.254` for the actual request. Within one link card (the page,
its redirects and its `og:image`), each host is resolved and validated only
once, so a host met again (after an `http://` to `https://` redirect, or
spelled with a trailing root dot, say)
reuses those addresses rather than asking DNS a second time. If the first
address did not answer, later requests to that host start with the one that
did.

Only port 443 for HTTPS and port 80 for HTTP are permitted for link-card
downloads. An explicit default port is allowed. The helper rejects any
other port before DNS resolution. The [preview failure table](#when-a-preview-fails)
distinguishes a blocked page, which stops publication, from a blocked
thumbnail, which leaves the card without an image. Ordinary text facets
can include other valid ports because the helper does not fetch those links.
The operator can also set custom ports for API services.

The helper tries up to four validated addresses, alternating IPv6 and IPv4
and starting with the first family returned by the resolver. When another
address remains, the connect timeout is the smaller of three seconds and
an equal share of the remaining download budget. This leaves time for a
fallback if the first route is unreachable. A slow response after connection
can still consume the remaining budget.

Each HTTPS attempt leases a TLS context for its exclusive use. A context
can return to the pool once the attempt has closed and a worker is no
longer using it. Reuse avoids repeated CA bundle parsing across a
redirect chain.

Internationalized hostnames are converted to their A-label with the same
IDNA2008/UTS46 encoding everywhere: for DNS resolution, for SNI and the
certificate check, and for the `Host` header. Handing the raw Unicode name to
`socket.getaddrinfo` would encode it with CPython's IDNA2003 codec, which
disagrees with the IDNA2008 / UTS46 encoding used everywhere else for labels
containing (for example) `ß` — resolving one name while authenticating
another. A trailing root dot (`https://example.com./`) is retained for an
initial DNS lookup and omitted from the `Host` header and TLS hostname.
The helper also omits an explicit default port from `Host`.

The URL parser caps input at 8,192 characters. Hostnames are limited to
253 characters excluding a trailing root dot. The helper checks redirect
targets and `og:image` values before resolving relative links, and limits
the hostname shown in diagnostics.

### Redirects and deadlines

The helper follows at most three hops per external download, and only for
301, 302, 303, 307 and 308. It checks the scheme, host and port at each
hop, reusing validated addresses for a host already checked within the
card. An HTTPS-to-HTTP downgrade or another 3xx response fails the download.
API calls do not follow redirects. The custom Requests session suppresses
implicit preparation of the next redirect request, which could otherwise
buffer the response body before the helper could apply its limits.
For a redirect during `createRecord`, see [publication recovery](#publication-recovery).

Network deadlines cover DNS resolution, connection and body reads.
The page download and thumbnail download each have a ten-second budget,
including redirects. The streaming head tokenizer works within the page
download deadline. Decoding the retained head and extracting metadata
then share a separate five-second budget.

Both HTML parsers check their deadline cooperatively every 1,024 calls
to the deadline check. A daemon worker also lets the caller stop waiting
for a slow operation such as statistical charset detection. Scheduling
delays or code holding the interpreter lock can delay timeout handling.
Image decoding uses a separate process that can be killed and reaped.

When a blocking socket operation exceeds its deadline, the caller stops
waiting. Python cannot forcibly cancel the worker's socket read. The worker
keeps exclusive ownership of the response and session until it finishes,
then closes them. That prevents concurrent reuse or cleanup of a live
connection.

### Concurrency and reuse

Within one run, API calls can reuse connections through per-origin pools.
The helper leases a session for a single request and returns it only after
successful completion with the body fully consumed. Failed sessions and
sessions with unread bodies are closed. Idle sessions older than two seconds
are discarded on checkout. A server can close a connection sooner. Logout
can reuse a suitable session, and the pool closes when the run ends.
Sessions reject cookies. External downloads use separate sessions pinned
to the validated addresses.

Each operation with a deadline runs in its own daemon thread. The pool
coalesces concurrent `resolveHandle` and `getRecord`
lookups and caches results within a run. A lookup limited by another
caller's deadline can be attempted again. Publication recovery reads the
stored record separately to compare the full content.

A failed mention lookup leaves plain text. A required reply or quote lookup
failure stops assembly. Thumbnail failure omits the preview image. Failure
to upload an attached image stops publication.

Mention lookups share a 20-second budget. Each upload gets 30 seconds
plus one second per 32,000 bytes, allowing for an uplink of about
256 kbit/s. A single 2,000,000-byte image gets 92.5 seconds. Concurrent
uploads each use the combined size of the distinct blobs in the batch.

Login overlaps the work that needs no session: mention resolution, reply and
quote lookups, and fetching a link card's page and thumbnail. Those requests
can therefore be sent even if the login is then rejected. Uploads wait for the
login, and nothing is published without it. A failed login is reported ahead
of any other failure. A login in progress is never cancelled when a lookup
fails, so the session it opens can still be revoked. The host for
original-image links is looked up while the images upload. Each concurrent group holds its task queue closed
until all its threads start. Partial startup failure cancels the group and
joins the workers already started. A required task failure cancels queued
lookups and outstanding network waits. Active requests may finish in the
background and their workers clean up the associated resources. The helper
reports the first actual failure in task order ahead of cancellation errors.

A stage with one active task runs in its caller's thread. A plain-text post
without mentions has nothing to overlap, so it logs in first and needs no
parallel assembly threads, but login, publication and logout still use
those deadline threads. Assembly threads are daemon threads
so an interrupt need not wait for outstanding requests to finish.

### Publication recovery

The PDS may have committed a post before a timeout, dropped connection,
redirect or gateway error. A 2xx response is also unusable if the reference
is malformed or names the wrong repository, collection or key. The helper
does not follow a redirect. A definite 4xx rejection on the first attempt
is reported without retrying.

For an uncertain outcome, the helper asks `com.atproto.repo.getRecord`
on the original PDS for its chosen key. A matching URI, valid record CID
and complete `value` matching the submitted post confirm success. A
conflicting or missing value stops recovery. Only an explicit `RecordNotFound`
response (HTTP 400 or 404) confirms absence and permits one more create attempt
with the same key; an inconclusive 404 without `RecordNotFound` does not retry.

If that retry fails, the helper checks the same record again. Even a
rejected retry cannot settle a first request still in flight. If a lookup
fails or the outcome remains uncertain, the warning identifies the
candidate `at://<your DID>/app.bsky.feed.post/<key>`. Check it before
running the command again. A fresh run chooses a new key and could publish
a duplicate.

Interrupting the create request or either lookup also prints the candidate
URI before propagating the interrupt. After confirmed publication the
helper writes and flushes the receipt separately. If that fails, it reports
the published URI on standard error and does not retry the write to the PDS.

A distinct `DeadlineExceeded` exception separates an abandoned worker from
Requests' own `ConnectTimeout`/`ReadTimeout`. The latter leave no script worker
running that operation and permit trying the next validated address during an
external GET. That address fallback is separate from the single, same-key
`createRecord` retry above; no other API write is retried.

### Response limits and diagnostics

API response limits apply after decompression. Handle and upload replies
allow 16 KiB, login 256 KiB, publication and error replies 64 KiB, and record
lookups 1 MiB. Before parsing JSON, the helper limits nesting to 64 levels
and the combined count of opening brackets, opening braces and commas
outside strings to 16,384. Assembly caches only record references, the post
type and reply root. Publication recovery still compares the full record.

**Size caps and content checks.** Response bodies are streamed with a byte limit
applied to decoded data. The pinned urllib3 2.8.0 also bounds how much data is
expanded internally before yielding each chunk; checking chunks alone cannot
protect an application using an older unbounded decoder. It also fixes an
infinite loop in chunked deflate streaming and unbounded buffering of a
chunk-size line, both of which a hostile server could trigger. With an older
or unrecognized urllib3, the script therefore refuses compressed responses
before reading them, and chunked ones from a page or thumbnail. It still reads
a chunked reply from an API service: refusing the answer to a write could leave
a published post looking uncertain. Requests use
`Accept-Encoding: identity`, but gzip/x-gzip and deflate responses are supported
with the patched decoder. Other codings, including optional Brotli backends,
are refused. A declared `Content-Length` is an early size check only for
unencoded full-body reads (not compressed responses, where it measures
compressed bytes, and not HTML reads that stop at the head boundary or
the retained-byte cap).

**Terminal output.** The helper suppresses arbitrary XRPC error messages
and escapes control characters in diagnostics. A refused response header
or a decoder error containing a newline displays `\x0a` instead of starting
a new line. Unicode line and paragraph separators (U+2028 and U+2029),
bidirectional marks, embeddings, overrides and isolates (U+061C, U+200E,
U+200F, U+202A–U+202E and U+2066–U+2069) are rendered as visible escapes.
The helper can still print separate lines for its own hints and usage text.

Web URI diagnostics omit credentials, paths, queries and fragments. The
helper rejects record URIs longer than 8,192 characters before rendering
them. For malformed AT URIs it removes authority credentials and redacts
query or fragment tails. Long diagnostic excerpts use up to 300 characters
plus an ellipsis before terminal escaping. These safeguards do not redact
the pending post printed by `--verbose`.

## Putting It All Together

Run `python3 create_bsky_post.py --help` for the full option list.
Before publication the helper prints `Creating post:` to stderr, with a
blank line before and after it. On success it prints the validated post
`uri` and `cid` as JSON to stdout. Image posts, including quotes with
images, add human-readable download instructions after the JSON.

### Original-image links

The helper builds one `com.atproto.sync.getBlob` URL per attachment in
input order. It uses the account DID and the CID computed from the original
bytes. Identical attachments have the same URL. A CDN preview, including
one ending in `@jpg`, may be recompressed or stripped of metadata. The
[original blob](https://atproto.com/specs/blob) can become unavailable if
the record is deleted or the hosting service stops serving it.

**Check the origin before enabling either original-link flag.** The helper
looks in the login response for a DID document matching the account.
It prefers an `AtprotoPersonalDataServer` entry with the `#atproto_pds`
service ID, accepting an entry without an ID as a fallback. The advertised
endpoint must pass the public HTTPS checks on port 443. Otherwise the helper
uses the configured upload origin. A private hostname or loopback address
can therefore appear in a receipt, published description or caption. It
can reveal internal configuration and may be unreachable to readers.
The helper does not test retrieval of the blob.

For a verified public HTTPS origin on port 443, the receipt includes a
pipeline that pins the initial IP address and disables curl configuration
and proxies. Bluesky may return HTTP 307 to direct curl to image storage.
For `bsky.social` and hosts under `host.bsky.network`, curl follows at most
one HTTPS redirect and resolves the storage host separately. Redirects
stay disabled for other origins. [curl `--fail`](https://curl.se/docs/manpage.html#-f)
handles HTTP errors of 400 and above. The Python verifier distinguishes
empty downloads, oversized responses and CID mismatches.
It reads up to 2,000,001 bytes, accepts only 1 to 2,000,000
bytes and checks the SHA-256 digest against the blob CID. Only then does
it open a new file in exclusive creation mode. An existing path is refused.

Use the whole pipeline from your receipt. A stale address can cause it to
fail. A browser opening the plain URL performs its own DNS lookup and does
not verify the blob digest. If the origin cannot be verified, the helper
prints the URL without the pipeline.

When available, the script prints `Alternative download option using curl:`,
a blank line, and a ready-to-copy command. Its output filename has a random
eight-digit suffix, such as `image_69128425.jpg`. The extension (`.jpg`,
`.png`, `.webp`, or `.gif`) comes from the image format validated from the
uploaded bytes, not the input filename. These commands are printed only;
the script does not run them or append them to the published post.

For one image with `--original-link-in-post` and a verified origin, the
download output looks like this.

```text
Important: Use the following URL to download the image from Bluesky (This link will also appear in the image post text on Bluesky):

<original-image URL>

Alternative download option using curl:

<complete curl and Python 3 verification pipeline from your receipt>

```

The URL and verification pipeline above are placeholders for the receipt values.
Without `--original-link-in-post`, the parenthetical about appearing in post
text is omitted. The download URLs and any available commands are still printed.
The post CID in the JSON identifies the record, not the image.

Both flags require `--image`. They can be combined for a single image.
The helper checks whether the minimum link could fit before decoding
local files or logging in. It checks the exact URLs after upload and
before `createRecord`.

* `--original-link-in-alt` appends `Original image with embedded data:`, a
  newline, and the image's download URL to each attachment's alt text (preceded
  by a blank line when `--alt-text` is non-empty). The helper rejects a
  combined description over 2,000 Unicode code points. Shorten `--alt-text`
  or omit the flag. Whether a link is clickable depends on the client.
* `--original-link-in-post` preserves a nonblank caption and its facets, adds
  a blank line when text is present, and appends
  `Use the following link to download this JPG image: <url>` with an explicit
  clickable link facet. The validated format determines the output label
  (`JPG`, `PNG`, `Webp` for WebP, or `GIF`). Each line takes over 160
  characters, so `--original-link-in-post` fits **at most one image** within the
  300-grapheme and 3,000-byte limits. For multiple images, use
  `--original-link-in-alt`. The helper checks
  UTF-8 bytes and Unicode grapheme clusters locally before login and again
  once it has the actual link.

`--verbose` prints the pending record and a safe summary of any rejected
publication to stderr. Posting still proceeds. Keep this output private if the
record contains sensitive text or URLs. API errors show HTTP status, recognised
codes and applicable local hints. The helper suppresses server messages,
unknown error names and raw response bodies even in verbose mode.

```bash
python3 create_bsky_post.py "Testing my posting script #greetings" --verbose
```

### Tests and documentation checks

The [self-test suite](test_create_bsky_post.py) uses fixtures and local
HTTP and TLS servers. It requires loopback sockets but no live Bluesky
service or credentials. Without the `openssl` executable the local TLS
checks are skipped. Beautiful Soup (`beautifulsoup4`) enables an optional
metadata comparison. The suite covers the following areas.

* the facet parsers, including ASCII-only handle matching and Unicode URL
  punctuation/bracket trimming;
* URI and CID validation (both DAG-CBOR record CIDs and raw SHA-256 blob CIDs);
* SSRF checks (including NAT64-translated, 6to4/Teredo and ISATAP addresses,
  special-purpose ranges under any Python release's classification, IPv6
  zones, and default-port-only fetches) and IDN resolution;
* redirect handling and limits, unread redirect bodies, and response size,
  content-encoding, and real compressed-response allocation limits;
* deeply nested JSON responses;
* image file safety, parent-process PNG/WebP/GIF preflight, bounded batch
  image decoding (including `RLIMIT_NOFILE` and isolated working and script
  directories), remote Pillow version checks, EXIF display dimensions, and `getBlob`
  original-image download links (`--original-link-in-alt`,
  `--original-link-in-post`, and `didDoc` `#atproto_pds` origin checks);
* login, logout, and error reporting, including terminal-safe rendering of
  server-supplied text and warnings (bidi controls and line separators
  included), single-line error messages, suppression of arbitrary server
  messages, and redacted, length-capped URI errors;
* cooperative HTML parse deadlines, head-only parsing with single-pass
  `<meta charset>` capture and early Open Graph completion, deeply nested
  titles, and the card and thumbnail degradation paths;
* concurrent mention resolution, shared `resolveHandle` and `getRecord`
  lookups, cancellation on partial thread startup, concurrent post assembly,
  parallel uploads and cleanup by abandoned workers;
* stdin byte limits before decoding, verification of caller-supplied images
  before login, and publication recovery after redirects, unusable success
  responses or conflicting record references.

Run the suite from the helper directory.

```bash
python3 create_bsky_post.py --self-test   # (--test also works; or: python3 test_create_bsky_post.py)
```

Run `python3 verify_doc_excerpts.py` to compare the Python examples with
[the helper](create_bsky_post.py). Each excerpt must match a contiguous
sequence of complete statements in the script's syntax tree. The checker
ignores comments and formatting but checks statement order, nesting,
exception types and literal values. It also parses the JSON examples.
The checker does not execute shell commands or validate the surrounding
prose. See [the README](README.md#tests) for the full repository checks.
