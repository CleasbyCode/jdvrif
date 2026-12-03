Create bsky Post (Python)
=========================

A single-file script demonstrating how to create posts with the Bluesky API,
covering rich-text facets, replies, quote posts, image embeds and website
cards — without an SDK in the way.

This is a **security-hardened fork** of Bryan Newbold's original
[cookbook script](https://github.com/bluesky-social/cookbook/blob/main/python-bsky-post/create_bsky_post.py).
Beyond the extra features, it treats every network fetch as potentially
hostile, because `--embed-url` makes the script follow URLs you don't
control. See [posting-via-the-bluesky-api.md](posting-via-the-bluesky-api.md)
for the full walkthrough of what it does and why.

Requirements
------------

Python 3.11 or newer. `requirements.txt` pins the directly used packages,
including `urllib3` and `idna`, whose behavior the SSRF/TLS layer relies on:

```shell
python3 -m pip install -r requirements.txt
```

These are selected pins, not a complete dependency lock: `certifi` and
`charset-normalizer` can still vary within their dependencies' allowed
ranges. Fully repeatable installs require locking those transitive
dependencies and recording the target environment.

The pins include urllib3 2.8.0 for bounded streaming decompression and safe
chunked reads, requests 2.34.2 and idna 3.20 with their security fixes, and
Pillow 13.0.0, whose image-decoder security fixes cover the og:image
thumbnails fetched from linked sites. With an older or unrecognized urllib3
release, the script refuses compressed responses before reading them; with
Pillow older than 13.0.0, it emits a one-time warning before decoding an
untrusted remote og:image thumbnail. Accepted response codings are identity,
gzip/x-gzip and deflate; unsupported codings use the existing error or
link-card fallback path.

A link card's page with no byte-order mark and no declared charset is tried
as UTF-8 first; if that does not decode it, an XML declaration's `encoding=`
takes precedence over a statistical guess from `chardet` 7.7.0 (skipped when
the 64 KiB sniff prefix is pure ASCII, falling straight through to
`windows-1252`). Without `chardet` the script falls back to
`charset-normalizer`, which Requests installs but which misreads East Asian
pages.

Credentials
-----------

You need a Bluesky account and an **app password**, created at
<https://bsky.app/settings/app-passwords>. Do *not* use your main account
password: app passwords can be revoked individually and cannot change
authentication settings, though they still grant access to publish and manage
account content.

Use an interactive Bash prompt to populate the environment variables (or pass
`--handle` for the handle alone) without typing the password into a command
that shell history can retain. Passwords passed through `--password` are
visible to other local users via `ps`, and the script warns about this:

```bash
export ATP_AUTH_HANDLE='your-handle.bsky.social'
read -r -s -p 'Bluesky app password: ' ATP_AUTH_PASSWORD
printf '\n'
export ATP_AUTH_PASSWORD
```

The variable remains available to processes launched from this shell; use
`unset ATP_AUTH_PASSWORD` when you finish posting.

Usage
-----

```shell
# plain text, with a hashtag facet
python3 create_bsky_post.py "Hello, Bluesky! #greetings"

# up to 4 images, one --alt-text each, in order
python3 create_bsky_post.py "Sunset over the bay" \
    --image sunset.jpg --alt-text "Orange sunset over a calm bay"

# website card built from the page's Open Graph tags
python3 create_bsky_post.py "Worth a read" --embed-url "https://example.com/article"

# reply
python3 create_bsky_post.py "Replying" \
    --reply-to "at://did:plc:xxx/app.bsky.feed.post/yyy"

# quote post -- bsky.app URLs work as well as at:// URIs
python3 create_bsky_post.py "Quoting this post" \
    --embed-ref "https://bsky.app/profile/example.com/post/yyy"

# quote post with attached media (record-with-media)
python3 create_bsky_post.py "Quoted with media" \
    --embed-ref "at://did:plc:xxx/app.bsky.feed.post/yyy" --image photo.jpg

# language tags (at most 3)
python3 create_bsky_post.py "สวัสดีชาวโลก! Hello World!" --lang th --lang en-US
```

For the full list of options and arguments:

```shell
python3 create_bsky_post.py --help
```

To put a clickable original-image download link directly in the post:

```bash
python3 create_bsky_post.py "Test" --image jrif_8328829d6.jpg \
    --alt-text "Steg image test" --original-link-in-post
```

The script preserves any non-empty post text, adds a blank line when text is
present, and appends `Use the following link to download this JPG image: <url>`
with an explicit clickable link facet. The label is `JPG`, `PNG`, `Webp`, or
`GIF`, based on the validated image contents rather than its filename.
Because each `getBlob` line is over 160
characters on its own, `--original-link-in-post` fits **at most one image**
within Bluesky's 300-grapheme and 3,000-byte limits (multi-image posts with
`--original-link-in-post` are rejected before login or upload). The script
checks bytes and a strict grapheme lower bound locally (exact for ASCII) both
up front and after upload; the PDS checks the exact Unicode grapheme limit.
Nothing is silently truncated: if the link does not fit, shorten the caption
or use `--original-link-in-alt` instead. Both options require `--image` and
can be combined on a single-image post.

To share the original download link with everyone viewing an image's alt text:

```bash
python3 create_bsky_post.py "Test" --image jrif_8328829d6.jpg \
    --alt-text "Steg image test" --original-link-in-alt
```

`--original-link-in-alt` appends `Original image with embedded data:` followed
by a newline and the image's download URL (preceded by a blank line when
`--alt-text` is non-empty). Each attachment gets its own URL, including images
accompanying a quoted post. The link becomes available when the post is
published; viewers can copy it from the alt text, and whether it is clickable
depends on their client. The combined alt text must fit the 2,000-character
limit (checked before login when guaranteed too long, and verified against the
exact URL before publishing); otherwise the command stops with an error asking
you to shorten `--alt-text`. This option requires `--image` and also works
without `--alt-text`. Download links are still printed after publication.

Before publishing, the script prints `Creating post:` to stderr with a blank
line before and after it. On success it prints the new post's `uri` and `cid` as JSON to
stdout. For image posts, it then prints original-image download links, one
per image in attachment order. These public `com.atproto.sync.getBlob` links
retrieve the uploaded bytes, including embedded metadata; CDN image links
(even with `@jpg`) can return recompressed copies with metadata removed.
Open a printed link in your browser and save the image, or run
`curl --fail --location 'PRINTED_URL' --output downloaded.jpg` (use the
original file's extension). Keep the post available: deleting it can remove
the original blob. Image-post stdout therefore contains JSON followed by
human-readable download instructions, rather than a single JSON document.
After each link, `Alternative download option using curl:` introduces a
ready-to-copy command that saves the original as `image_69128425.jpg`, for
example. Each filename gets a random eight-digit number. The extension
(`.jpg`, `.png`, `.webp`, or `.gif`) comes from the image format validated
from the uploaded bytes, not the input filename. The command is printed
for you to run; the posting script does not download the image itself or add
the curl instructions to the Bluesky post.

For a single image with `--original-link-in-post`, the terminal download
instructions look like this (replace the placeholder with the printed URL):

```text
Important: Use the following URL to download the image from Bluesky (This link will also appear in the image post text on Bluesky):

<original-image URL>

Alternative download option using curl:

curl --fail --location '<original-image URL>' --output image_69128425.jpg

```

The parenthetical about the post text appears only with
`--original-link-in-post`. Without that flag, the download instructions and
curl commands are still printed, one per image. The post's `cid` in the JSON
identifies the post record, not the image: use the complete printed URL.

The script uses the `#atproto_pds` endpoint from the login's DID document when
it is a valid public HTTPS origin on port 443, and otherwise falls back to the
configured upload service; no extra lookup is required.

`--verbose` prints the complete pending record before it is sent and the
server's error response to a failed `createRecord` to stderr (compact JSON cut
at 64 KiB, with a count of omitted characters or `… (truncated)` for very
large bodies; non-JSON error bodies are capped at 64 KiB + 1 byte before
decoding, and unreadable or overly nested bodies are reported as such) — the
quickest way to inspect the facets and embeds the script built for you. It is
not a dry run: the post is still published.

**Images are uploaded byte for byte, metadata included.** EXIF data such as
GPS location and camera details becomes part of the public blob, which anyone
can download through `com.atproto.sync.getBlob` even though the Bluesky app
displays re-encoded copies. Remove metadata you don't want published before
posting. Blanket metadata strippers also remove any data you have deliberately
embedded in those segments.

Server error messages are escaped for terminal safety but are not redacted
for secrets. A server could echo credentials, so check diagnostics before
sharing them.

If `createRecord` ends ambiguously (a timeout, a dropped connection, a 5xx
error, or a success response that cannot be read or names the wrong record),
the script settles it itself. It chose the post's record key, so it looks that
key up, and if the post is not there, retries once with the same key. A key
can hold only one record, so at most one post is created. If the retry fails
and the post still cannot be found, or the lookups themselves fail, the outcome
is left unknown: the first attempt may still land. The warning then names the
record (`at://<your DID>/app.bsky.feed.post/<key>`) to check before
re-running, because a new run uses a new key. Failures in optional work
(mention lookups, card thumbnails) instead let posting continue with those
features omitted.

On normal exit or error, if `createSession` returned a refresh token, the
script attempts to revoke the login session
(`com.atproto.server.deleteSession`), whether or not the post succeeded.
Revocation is skipped on `Ctrl-C` (`KeyboardInterrupt`) so an unreachable
PDS cannot stall exit (and on a forcibly killed run). If revocation fails
it warns, and the session may remain valid until it expires.

Services
--------

| Option | Environment variable | Default |
| --- | --- | --- |
| `--pds-url` | `ATP_PDS_HOST` | `https://bsky.social` |
| `--record-service-url` | `ATP_RECORD_SERVICE_HOST` | `https://public.api.bsky.app` |

Replies and quotes are looked up through the record service rather than your
own PDS, so you can reference posts hosted anywhere in the network. A handle
in a `--reply-to` or `--embed-ref` link is resolved to a DID by your own PDS
first, so the record service can only answer for that account. Both URLs
must be HTTPS and must be a scheme and host (with an optional port, and no
path, query, or fragment). `--allow-insecure-pds` permits plain HTTP for
local development, and only for `localhost` itself or a loopback IP literal
such as `127.0.0.1` or `[::1]`: any other name (`localhost.`,
`pds.localhost`, even `127.0.0.1.`) may be looked up in DNS, which could
send your app password, unencrypted, somewhere else.

Tests
-----

The script ships with its own network-free test suite,
`test_create_bsky_post.py`; the walkthrough lists what it covers:

```shell
python3 create_bsky_post.py --self-test   # (--test also works; or: python3 test_create_bsky_post.py)
```

`run_bsky_tests.sh`, in the jdvrif repository's `tests/` directory (it finds
`bsky/` from there or from `src/tests/`), runs that suite under both normal
and optimized (`python3 -O`) Python, and checks that no `assert` statements
have crept in that optimization would strip — an `assert` in a self-test
would silently stop testing anything under `-O`. It also runs the
documentation-excerpt checker and its regression tests
(`tests/test_bsky_doc_excerpts.py`), and, where the Rust port's copy of
`bsky/` is present, checks that the two copies are byte-identical. Without
it, the suite runs both ways from this directory:

```shell
python3 create_bsky_post.py --self-test
python3 -O create_bsky_post.py --self-test
```

The companion walkthrough quotes this script directly. The documentation
check that keeps the two from drifting apart can also be run on its own:

```shell
python3 verify_doc_excerpts.py
```

It compares each Python excerpt in
[posting-via-the-bluesky-api.md](posting-via-the-bluesky-api.md) against a
contiguous statement sequence in the script's syntax tree, including statement
order, nesting, exception types, and literal values. Comments and formatting
are ignored; excerpts must contain complete statements without elisions.
It also parses every JSON example and exits non-zero on drift or invalid
syntax. It uses only the standard library, so it runs without installing the
posting script's requirements.

What the hardening covers
-------------------------

* **SSRF.** For every attacker-influenced fetch (the embed page, its
  redirects, its `og:image`), DNS is resolved once, every answer must be a
  public unicast address, and the connection is pinned to the validated IP
  while TLS still authenticates the original hostname. These fetches use only
  the scheme's default port (443 or 80), so a page cannot aim requests at
  SSH, mail or database ports; the PDS and record-service URLs keep any port.
* **Redirects.** Never followed automatically; each of at most 3 hops is
  revalidated from scratch, only 301/302/303/307/308 count as redirects
  (another 3xx, such as 305 Use Proxy, is refused), HTTPS-to-HTTP downgrades
  are refused, and credential-bearing requests refuse redirects entirely.
  Redirect responses are closed unread before Requests can buffer their
  bodies.
* **Resource limits.** Wall-clock deadlines on every network operation, with
  size caps applied to decoded bytes so a compressed body cannot inflate past
  them. An HTTP session serves one request at a time, and one whose call was
  abandoned at its deadline is never reused, so it can never disturb a later
  request.
* **Input validation.** AT URIs, record CIDs, handles, BCP 47 language tags
  and URLs are all checked before use. Image files are refused if the final
  path component is a symlink or the file is not a regular file, and are
  bounded by size, dimensions and pixel count. All local images supplied
  with `--image` are read and validated before login. Parent-process
  preflight checks image signatures plus PNG `IHDR`/`acTL`, WebP canvas and
  `ANMF`, and GIF frame limits before native decoder construction. A post's
  images are fully decoded in one separate process launched in an empty
  temporary working directory with `-I -S -B` (excluding both the working
  directory and the script's own directory from `sys.path`) and a minimal
  environment, allowed 15 seconds for startup plus five seconds per image;
  where Python's `resource` module is available it also sets a 768 MiB
  address-space limit (enforced on Linux; skipped on macOS, where `setrlimit`
  rejects it), CPU, 16 KiB output-file, 64 open-file-descriptor, and zero
  core-dump limits, never loosening a stricter limit the script already runs
  under. Pillow's own decompression-bomb limit is lowered to the same 40
  million pixels, which also bounds a GIF frame that grows the canvas.
  Animation is capped at 100 frames and 80 million total decoded pixels.
  EXIF orientation determines display dimensions, while the original bytes
  are uploaded unchanged.
* **Output safety.** Error text that came from the network — an XRPC error
  message, a refused response header, a library exception message — is
  printed with control characters,
  Unicode line separators and bidirectional controls escaped, so a hostile
  server cannot rewrite your terminal, reorder what a line shows, or forge a
  prompt asking you to re-enter your app password. Line breaks in error text
  are escaped, so the `Error:` line stays one line (only the script's own
  hints and usage guidance follow on lines of their own), and URI errors
  never quote a link's credentials or path.
* **Graceful degradation.** A failed thumbnail, an unreadable or non-HTML
  embed page, or an unresolvable mention costs you that one feature, never the
  post. Mention lookups run concurrently under one shared deadline.
* **Concurrent assembly.** Mention lookups, the reply and quote lookups, and
  the image uploads or link card run at the same time, and multiple images
  upload in parallel, so a post waits for the slowest step instead of the sum
  of all of them.

Credits
-------

Original script and blog post by
[Bryan Newbold](https://bsky.app/profile/bnewbold.net) and the AT Protocol
team: ["Posting via the Bluesky API"](https://atproto.com/blog/create-post).
Fork:
<https://github.com/CleasbyCode/cookbook/blob/main/python-bsky-post/create_bsky_post.py>
