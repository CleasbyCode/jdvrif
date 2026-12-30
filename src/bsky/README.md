# Create a Bluesky Post (Python)

Use [create_bsky_post.py](create_bsky_post.py) to publish text, replies,
quotes, images and website cards. It creates rich-text facets for mentions,
links, hashtags and cashtags. A successful command publishes immediately,
including when you use `--verbose`.

This fork of Bryan Newbold's [cookbook script](https://github.com/bluesky-social/cookbook/blob/main/python-bsky-post/create_bsky_post.py)
adds checks for untrusted downloads and image files. The
[API walkthrough](posting-via-the-bluesky-api.md) explains the implementation
and its limits. Run the commands below from the directory containing the script.

## Requirements

Use Python 3.11 or newer, preferably in a virtual environment. Install the
versions listed in [requirements.txt](requirements.txt).

```shell
python3 -m pip install -r requirements.txt
```

These are selected pins, not a complete dependency lock: `certifi` and
`charset-normalizer` can still vary within their dependencies' allowed
ranges. Fully repeatable installs require locking those transitive
dependencies and recording the target environment.

The helper checks captions against the 300-grapheme and 3,000-byte UTF-8
limits before login. It uses `regex` for extended grapheme clusters. When
adding a download link, it checks the final text again before publication.

The pins include Requests 2.34.2, urllib3 2.8.0, idna 3.20 and Pillow 13.0.0.
The helper asks for uncompressed responses. It accepts gzip, x-gzip and
deflate only with a recognised urllib3 version of at least 2.8.0. With an older
version, a link card also refuses chunked pages and thumbnails, which could
otherwise exhaust memory. The isolated
decoder requires exactly Pillow 13.0.0 for remote thumbnails. A version
mismatch omits the thumbnail. Local attachments still undergo validation.

Link-card decoding is best effort. A wrong but decodable charset label can
produce garbled text. The helper uses chardet 7.7.0 for statistical guesses
and can fall back to charset-normalizer if chardet is unavailable. See
[website card embeds](posting-via-the-bluesky-api.md#website-card-embeds)
for the decoding order and limits.

## Credentials

You need a Bluesky account and an **app password**, created at
<https://bsky.app/settings/app-passwords>. Do *not* use your main account
password: app passwords can be revoked individually and cannot change
authentication settings, though they still grant access to publish and manage
account content.

Use an interactive Bash prompt to populate the environment variables (or pass
`--handle` for the handle alone) without typing the password into a command
that shell history can retain. A password passed through `--password` may
be visible in process listings. The helper warns when you use this option.

```bash
export ATP_AUTH_HANDLE='your-handle.bsky.social'
read -r -s -p 'Bluesky app password: ' ATP_AUTH_PASSWORD
printf '\n'
export ATP_AUTH_PASSWORD
```

Processes launched from this shell inherit the password. Use
`unset ATP_AUTH_PASSWORD` when you finish posting. The helper disables crash
dumps for itself where the system allows it, so a crash does not write the
password to disk.

## Usage

```shell
# plain text, with a hashtag facet
python3 create_bsky_post.py "Hello, Bluesky! #greetings"

# up to 4 images, one --alt-text each, in order
python3 create_bsky_post.py "Sunset over the bay" --image sunset.jpg --alt-text "Orange sunset over a calm bay"

# website card built from the page's Open Graph tags
python3 create_bsky_post.py "Worth a read" --embed-url "https://example.com/article"

# reply
python3 create_bsky_post.py "Replying" --reply-to "at://did:plc:xxx/app.bsky.feed.post/yyy"

# quote post -- bsky.app URLs work as well as at:// URIs
python3 create_bsky_post.py "Quoting this post" --embed-ref "https://bsky.app/profile/example.com/post/yyy"

# quote post with attached media (record-with-media)
python3 create_bsky_post.py "Quoted media" --embed-ref "at://did:plc:xxx/app.bsky.feed.post/yyy" --image photo.jpg

# language tags (at most 3)
python3 create_bsky_post.py "สวัสดีชาวโลก! Hello World!" --lang th --lang en-US

# add a clickable original-image download link directly in the post
python3 create_bsky_post.py "post text" --image your_image.jpg --alt-text "image alt-text" --original-link-in-post
```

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

**Check links before posting.** `--embed-url` publishes the entire URL,
including signed paths, query parameters and fragments. The helper warns
about queries and fragments. A prohibited address, blocked port or
unverified DNS destination for the page or a followed redirect stops
publication. An ordinary failure to load a verified public page can leave
a URL-only card. A blocked or unreadable thumbnail is omitted.

HTTP links get no preview by default. The helper still checks the destination.
Use `--allow-http-preview` only if you accept that someone on the network
could choose the preview text and thumbnail.

Run the following command to list all options and arguments.

```shell
python3 create_bsky_post.py --help
```

For repeated runs from this directory, `python3 -m create_bsky_post --help`
uses the same CLI and can reuse cached Python bytecode. Replace `--help` with
your usual arguments. If your virtual environment was installed without
bytecode, you can precompile Pillow once after installation with
`python3 -m compileall -q "$(python3 -c 'import PIL; print(PIL.__path__[0])')"`.
The isolated image worker reads cached bytecode but never writes it.

**Before sharing a download link**, check that your PDS
is publicly reachable. Both original-link options can publish the
configured upload origin, including a private hostname or loopback address.
See [download links and verification](#download-links-and-verification).

To put a clickable original-image download link directly in the post, run

```bash
python3 create_bsky_post.py "Test" --image jrif_8328829d6.jpg --alt-text "Steg image test" --original-link-in-post
```

The helper preserves a nonblank caption, inserts a blank line after it and
appends `Use the following link to download this JPG image: <url>` with a
clickable facet. The output labels are `JPG`, `PNG`, `Webp` and `GIF`. The
decoder identifies the format from the file contents, so a WebP attachment
gets the label `Webp` regardless of its filename. Each line is over 160
characters long, so `--original-link-in-post` fits **at most one image**
within Bluesky's 300-grapheme and 3,000-byte limits (multi-image posts with
`--original-link-in-post` are rejected before login or upload). The script
checks the smallest possible link before login and counts the complete
text again with the actual URL after upload.
Nothing is silently truncated: if the link does not fit, shorten the caption
or use `--original-link-in-alt` instead. Both options require `--image` and
can be combined on a single-image post.

To include the original download link in each image description, use

```bash
python3 create_bsky_post.py "Test" --image jrif_8328829d6.jpg \
    --alt-text "Steg image test" --original-link-in-alt
```

`--original-link-in-alt` appends `Original image with embedded data:` followed
by a newline and the image's download URL (preceded by a blank line when
`--alt-text` is non-empty). The helper adds a link to each attachment,
including those accompanying a quote. Identical bytes share a blob CID and
URL. Whether the link is clickable depends on the viewer's client.

The helper limits each combined description to 2,000 Unicode code points.
This is a local policy. The image lexicon requires an `alt` string but
does not specify this limit. The helper checks a minimum link length before
login and the exact URL before publication. If the result is too long,
shorten the description or omit the flag. This option also works without
`--alt-text`. The receipt still includes the links.

## Download links and verification

Before publishing, the script prints `Creating post:` to stderr with a blank
line before and after it. On success it prints the new post's `uri` and `cid` as JSON to
stdout. For image posts, it then prints original-image download links, one
per image in attachment order. For automation, expect a JSON object followed
by human-readable instructions on image posts.

The [original blob](https://atproto.com/specs/blob) is served by the
account's PDS through `com.atproto.sync.getBlob`. CDN copies may be
recompressed or stripped of metadata, even at URLs ending in `@jpg`.
Deleting the post can remove the blob.

The helper prefers a public HTTPS PDS endpoint on port 443 advertised in
the login DID document. If that endpoint is absent or fails validation, it
uses the configured upload origin. It does not test whether the resulting
URL serves the blob. A private or local address can be unusable for readers
and can disclose internal hostnames if you publish the link.

For a verified public HTTPS origin on port 443, the receipt offers a shell
pipeline. curl pins the initial IP address and disables configuration files
and proxies. For `bsky.social` and hosts under `host.bsky.network`, it can
follow one HTTPS redirect to fetch the image from storage. curl resolves
the storage host separately. Redirects stay disabled for other origins.
The Python 3 stage accepts 1 to 2,000,000 bytes and compares the SHA-256
digest with the blob CID before creating a new file. It refuses to
overwrite an existing path.

Use the whole pipeline. A stale address can cause it to fail. Opening the
plain URL in a browser does not pin the address or verify the digest.
If the origin cannot be verified, the URL still appears without a command.

When available, `Alternative download option using curl:` introduces a
ready-to-copy command that saves the original as `image_69128425.jpg`, for
example. Each filename gets a random eight-digit number. The extension
(`.jpg`, `.png`, `.webp`, or `.gif`) comes from the image format validated
from the uploaded bytes, not the input filename. The command is printed
for you to run. The posting script does not download the image itself or add
the curl instructions to the Bluesky post.

For a single image with `--original-link-in-post` and a verified origin,
the receipt includes the following instructions.

```text
Important: Use the following URL to download the image from Bluesky (This link will also appear in the image post text on Bluesky):

<original-image URL>

Alternative download option using curl:

<complete curl and Python 3 verification pipeline from your receipt>

```

The parenthetical only appears with `--original-link-in-post`. The JSON
receipt identifies the post record. The CID in a download URL identifies
the image bytes.

`--verbose` prints the pending record and a safe summary of any rejected
publication to stderr. Posting still proceeds. Keep this output private if the
record contains sensitive text or URLs. API errors show HTTP status, recognised
codes and applicable local hints. The helper suppresses server messages,
unknown error names and raw response bodies even in verbose mode.

**Images are uploaded byte for byte, metadata included.** Treat embedded
data and EXIF fields such as GPS coordinates and camera details as public.
Remove sensitive metadata before posting. Blanket metadata strippers can
also remove the data you deliberately embedded in those segments.

API response limits apply after decompression. Handle and upload replies
allow 16 KiB, login 256 KiB, publication and error replies 64 KiB, and record
lookups 1 MiB. Before parsing JSON, the helper limits nesting to 64 levels
and the combined count of opening brackets, opening braces and commas
outside strings to 16,384. Assembly caches only record references, the post
type and reply root. Publication recovery still compares the full record.

If the response to `createRecord` is lost, unusable or a redirect, the helper
looks up its chosen record key on the original PDS. It never follows the
redirect. During recovery it confirms success only when the returned record
reference is valid and the stored value matches the entire submitted post,
including media, facets and replies. A missing or conflicting value prevents
a retry. If the record itself is absent, the helper retries once with the
same key.

If the outcome remains uncertain or you interrupt publication, check the
AT URI printed on standard error before running the command again. A new
run chooses a new key and could create a duplicate. If the post succeeded
but the receipt could not be written, the error gives the confirmed URI.
**Do not repost to recover a lost receipt.**

After a validated login with a refresh token, the helper attempts to revoke
the session on normal exit or error
(`com.atproto.server.deleteSession`), whether or not the post succeeded.
Revocation is skipped on `Ctrl-C` (`KeyboardInterrupt`) so an unreachable
PDS cannot stall exit (and on a forcibly killed run). If revocation fails
it warns, and the session may remain valid until it expires.

## Services

| Option | Environment variable | Default |
| --- | --- | --- |
| `--pds-url` | `ATP_PDS_HOST` | `https://bsky.social` |
| `--record-service-url` | `ATP_RECORD_SERVICE_HOST` | `https://public.api.bsky.app` |

For replies and quotes, the helper resolves handles through your PDS and
requests records by DID from the record service. It checks the exact DID,
collection and record key in the returned URI and validates the CID format.
You still trust that service to supply the correct content and CID. The
helper does not verify signed repository proofs. Lookup availability depends
on which records the service can retrieve.

Use HTTPS origins with an optional port. A trailing slash is accepted.
Other paths, queries and fragments are rejected. For local development,
`--allow-insecure-pds` permits HTTP for either service only on `localhost`
or a loopback IP literal such as `127.0.0.1` or `[::1]`. Names such as
`localhost.`, `pds.localhost` and `127.0.0.1.` do not qualify.

## Tests

The [self-tests](test_create_bsky_post.py) use local fixtures and loopback
HTTP and TLS servers. They require permission to bind local sockets but
need no Bluesky credentials or external service. The TLS checks skip if
the `openssl` executable is missing. An optional metadata comparison uses
Beautiful Soup (`beautifulsoup4`) when installed.

```shell
python3 create_bsky_post.py --self-test   # (--test also works; or: python3 test_create_bsky_post.py)
```

From the jdvrif repository root, `bash tests/run_bsky_tests.sh` runs the
suite under normal and optimised Python. It checks for `assert` statements
that Python would remove under `-O`, runs the documentation checker and its
regression tests, and compares the six files against the Rust mirror when
present. To run both modes directly from this directory, use

```shell
python3 create_bsky_post.py --self-test
python3 -O create_bsky_post.py --self-test
```

You can check the walkthrough’s Python and JSON examples separately.

```shell
python3 verify_doc_excerpts.py
```

It compares each Python excerpt in
[posting-via-the-bluesky-api.md](posting-via-the-bluesky-api.md) against a
contiguous statement sequence in the script's syntax tree, including statement
order, nesting, exception types, and literal values. Comments and formatting
are ignored. Excerpts must contain complete statements without elisions.
It also parses every JSON example and exits non-zero on drift or invalid
syntax. It uses only the standard library, so it runs without installing the
posting script's requirements.

## What the hardening covers

* **External downloads.** For the page, followed redirects and thumbnail,
  the helper checks the destination and pins the connection to a validated
  public address. HTTPS still authenticates the hostname. It reuses a host's
  validated addresses within a card. Only the default ports 443 and 80
  are allowed for these downloads.
* **Redirects.** The helper checks each hop, follows at most three redirects
  per download and accepts only 301, 302, 303, 307 and 308. It blocks HTTPS
  downgrades. API requests do not follow redirects.
* **Resource limits.** Network deadlines bound the caller's wait. Decoded
  response bodies have size caps. An abandoned worker retains its session
  until cleanup, so another request cannot reuse it.
* **Input validation.** The helper checks AT URIs, CID syntax, mention and
  record handles, language tag syntax and URL structure. The login identifier
  is checked for nonblank UTF-8 text. The PDS authenticates it. The helper
  rejects a symlink in the final image path component and requires a regular
  file. Local attachments are read and validated before login. Parent-process
  preflight checks image signatures plus PNG `IHDR`/`acTL`, WebP canvas and
  `ANMF`, and GIF frame limits before native decoder construction. A post's
  images are fully decoded in one separate process launched in an empty
  temporary working directory with `-I -S -B` (excluding both the working
  directory and the script's own directory from `sys.path`) and a minimal
  environment. The budget is 15 seconds for startup plus five seconds per
  distinct image. Where supported, the worker lowers address-space, CPU, file-size,
  descriptor and core-file limits. The address-space cap is 768 MiB on
  Linux and is skipped on macOS. Linux can still send crash data to an
  external handler. The worker retains the user's OS permissions. See
  [worker isolation](posting-via-the-bluesky-api.md#worker-isolation-and-decoding).
  Pillow's pixel threshold is lowered to 40 million pixels.
  Animation is capped at 100 frames and 80 million total decoded pixels.
  Only the main image of a multi-picture JPEG is decoded.
  EXIF orientation determines display dimensions, while the original bytes
  are uploaded unchanged.
* **Output safety.** The helper escapes terminal controls, Unicode line
  separators and bidirectional formatting controls in diagnostics. Web
  link errors omit credentials, paths, queries and fragments. Recognised
  API errors use local messages.
* **Optional work.** An unresolved mention stays plain text. Failure to
  retrieve a thumbnail omits it. The [link-card rules](posting-via-the-bluesky-api.md#website-card-embeds)
  explain when a blocked destination stops publication.
* **Concurrent assembly.** Login, mention lookups, the reply and quote
  lookups, and the link card can overlap, so a linked page may be contacted
  even if the login is then rejected. Uploads wait for the login. The helper validates
  and uploads identical image bytes once per post. Each attachment keeps its
  position, alt text and original link. A required failure cancels outstanding
  network waits and prevents publication. Each concurrent stage waits for
  all its workers to start before dispatching tasks. An upload already sent
  may finish.

## Credits

Original script and blog post by
[Bryan Newbold](https://bsky.app/profile/bnewbold.net) and the AT Protocol
team. See [Posting via the Bluesky API](https://atproto.com/blog/create-post).

[Local fork](create_bsky_post.py) · [Companion walkthrough](posting-via-the-bluesky-api.md)
