# jdvrif

***jdvrif*** is a steganography command-line tool for concealing and extracting any file type via a **JPG** image.

![Demo Image](https://github.com/CleasbyCode/jdvrif/blob/main/demo_image/jrif_93931d187.jpg)  
***Demo Image:*** *"Ancient Secrets"* - ***Credit -*** [*@ultra_arcane*](https://x.com/ultra_arcane) ***| KEY: CxXx-SZ6w-Ay2K-wwFF-rhZ6-Q7Kn***

The program encrypts your file and its name with **XChaCha20-Poly1305** (libsodium secretstream). Argon2id derives the 256-bit encryption key from a random **128-bit recovery KEY**. Compression is automatic and depends on the mode and the file contents. The C++ build uses libdeflate and zlib.

**Save the KEY separately from the image.** At the end of `conceal` the program prints it once to standard output. It creates no key file, but logs, redirected output and terminal scrollback may retain it. Without the KEY you cannot recover the file. The 24 case-sensitive Base58 characters appear in six groups of four. The last two detect most typing errors.

Default mode limits the finished JPEG to **2 GiB**. Other modes and hosting services have smaller limits.

The [web edition](https://cleasbycode.co.uk/jdvrif/app/) runs separately from the CLI. The documented upload limit is 20 MiB. 

An experimental ***Rust*** port [***jdvrif-rs***](https://github.com/CleasbyCode/jdvrif-rs) is also available for those interested in that language. It is format-compatible: either build can recover the other's images.

***jdvrif*** partly derives from the ***[technique implemented](https://www.vice.com/en/article/bj4wxm/tiny-picture-twitter-complete-works-of-shakespeare-steganography)*** by security researcher ***[David Buchanan](https://www.da.vidbuchanan.co.uk/)***.

## How jdvrif conceals data

Choose a mode according to how the recipient will obtain the JPEG. If you can send the original file unchanged, start with default mode. A service that strips metadata can destroy the payload in default mode. Re-encoding can damage data embedded in JPEG coefficients too.

| Mode | Where the encrypted data goes | Intended use |
| --- | --- | --- |
| Default | ICC profile segments (APP2) | Original JPEGs and services that preserve the required segments |
| `-r` | Luminance DCT coefficients using [QIM](https://ieeexplore.ieee.org/document/923725) | Reddit recompression tests and eligible Mastodon images |
| `-x` | DCT coefficients using [J-UNIWARD](https://doi.org/10.1186/1687-417X-2014-1) and [syndrome-trellis coding](https://doi.org/10.1109/TIFS.2011.2134094) | X-Twitter when the default ICC budget is too small |

**Output images created by any conceal mode** can be posted to the [Bluesky platform](#posting-and-downloading-bluesky-images) as long as they are within the posting script's size limits. See [Compatible Platforms](#compatible-platforms) for the checks made by the CLI.

For `-r` the program prepares a baseline Q75 4:2:0 carrier, reusing suitable JPEG data when possible. Larger dimensions provide more blocks. Image content and the effects of recompression determine how much of that theoretical capacity is usable.

For `-x` choose a detailed, high-quality cover. The program prepares a progressive YCbCr 4:2:0 JPEG at the source-derived quality, capped at Q97. Suitable YCbCr 4:2:0 covers at Q97 or below stay in the coefficient domain. Other layouts and higher qualities require transcoding.

The ***-r*** and ***-x*** carriers encrypt your data and key its location to your recovery KEY using ***Argon2id***, but embedding still alters the image's DCT statistics, so dedicated steganalysis may reveal that an image carries hidden data.

This release supports the **jdvrif v10** image format. For images made with v9.x or earlier using numeric PINs, use the corresponding legacy release. Images made with the removed Bluesky option (`-b`, v10.0 and earlier) can only be recovered with the release that made them.

Both DCT modes carry far less data than the default mode, so use ***capsize*** to measure a cover image before choosing a payload (see [Checking capacity](#checking-capacity-with-capsize)).

## Requirements & Compilation (Linux)

**64-bit Linux only.** The build requires C++23 with GCC 14+ or Clang 18+ and libstdc++ 14+. The checks in `src/common.h` enforce these minimum versions. The code uses `std::print`, `std::out_ptr` and `std::ranges::fold_left`.

Install Git, CMake 3.20+, `flock` from util-linux, Ninja (preferred) or Make, libsodium, libjpeg-turbo (both APIs), zlib and libdeflate.

```console
$ sudo apt update
$ sudo apt install git g++ cmake ninja-build util-linux libsodium-dev libturbojpeg0-dev libjpeg-dev zlib1g-dev libdeflate-dev

$ g++ --version   # confirm the reported version is 14 or newer

$ git clone https://github.com/CleasbyCode/jdvrif.git
$ cd jdvrif/src

$ chmod +x compile_jdvrif.sh
$ ./compile_jdvrif.sh

$ sudo cp jdvrif /usr/local/bin
```

If your distribution ships GCC 14 as a versioned package, install `g++-14` and build with `CXX=g++-14 ./compile_jdvrif.sh`.

The wrapper caches object files under `src/build/` and replaces the executable only after a successful build. Set `JDVRIF_BUILD_DIR` to use a separate cache or `JDVRIF_JOBS` to change the default job count (available CPUs capped at eight).

| Build from `src/` | Command |
| --- | --- |
| Release with `_FORTIFY_SOURCE=2` (default level is 3) | `JDVRIF_FORTIFY_LEVEL=2 ./compile_jdvrif.sh` |
| Compact executable alongside the release build | `BUILD_MODE=compact TARGET=jdvrif-compact bash ./compile_jdvrif.sh` |
| AddressSanitizer and UndefinedBehaviorSanitizer | `BUILD_MODE=sanitize TARGET=jdvrif-sanitize ./compile_jdvrif.sh` |

The `-r` and `-x` carriers use C++ threads and honour `OMP_NUM_THREADS` and `OMP_THREAD_LIMIT` without requiring OpenMP. Build with `JDVRIF_SERIAL_CARRIERS=ON ./compile_jdvrif.sh` to run those stages serially.

Compression has its own thread limit. Files of 16 MiB or more can use parallel deflation with at least three CPUs for 16–128 MiB or two CPUs above 128 MiB. Set `JDVRIF_DEFLATE_THREADS` at run time to a positive integer to cap the team, up to 32 threads and the available CPUs. Use `JDVRIF_DEFLATE_THREADS=1` to disable parallel deflation.

In default mode those files are compressed in independent 1 MiB slices, so recovery can decompress them on several threads as well (up to eight, within the same setting). The result is still a standard zlib stream: earlier v10 releases can recover it, and images from those releases are recovered on one thread as before.

## Usage

```console
$ jdvrif

Usage: jdvrif conceal [-r|-x] <cover_image> <secret_file>
       jdvrif recover <cover_image>
       jdvrif capsize [-r|-x] <cover_image>
       jdvrif --info
```

Run `jdvrif --info` for the full built-in guide to modes, platform options and size limits.

### Conceal and recover a file

This Bash example uses a local JPEG named `cover.jpg`. The excerpts below come from a run with the C++ project's `tests/testdata/covers/cover_default.jpg` copied to that name. Use a fresh directory. Use the filename and KEY printed by your own run.

```console
$ printf 'This is a sample line.\n%.0s' {1..256} > message.txt
$ jdvrif conceal cover.jpg message.txt
Compressing data file...
 ✓ 5KiB -> 65 bytes (98% smaller).
Preparing cover image...
 ✓ 1280x960, Progressive YCbCr 4:2:0, Source-derived Q65 quantization, metadata removed.
Recovery KEY: [***DY3q-nJ1a-5dBd-g6Tx-jJgP-YC6r***]

Important: Keep your KEY safe, so that you can extract the hidden file.

Saved "file-embedded" JPG image: jrif_454aee098.jpg (36761 bytes).

Complete!

$ jdvrif recover jrif_454aee098.jpg
KEY: ****-****-****-****-****-****
Decrypting...
 ✓ XChaCha20-Poly1305, authenticated.
Decompressing...
 ✓ 65 bytes -> 5.8KiB.
Writing output file...
 ✓ message_1.txt (5.8KiB).

Complete! Please check your file.
$ cmp message.txt message_1.txt
```

Enter the KEY from your own run when prompted. Recovery avoids overwriting existing files. Because `message.txt` is still present here, it saves `message_1.txt`. A successful `cmp` prints nothing.

- `conceal` embeds a nonempty regular file in a JPEG.
- `recover` authenticates, decrypts and decompresses the data as needed. It accepts `.jpg`, `.jpeg`, `.jfif`, `.png` or no extension and checks the contents. The `.png` suffix is for renamed files. Converting a JPEG to PNG can destroy the embedded data.
- `capsize` estimates capacity for `-r` or `-x`. Omitting the option selects `-x`.

### Input requirements

- Use a grayscale, YCbCr or RGB JPEG (`.jpg`, `.jpeg` or `.jfif`) at least 400 pixels on each side. Convert CMYK/YCCK to RGB first. For `-r`, the 192 header bits have 17 copies each, so `ceil(width / 8) × ceil(height / 8)` must be at least 3,264. The smallest square meeting that condition is 457×457, or 464×464 for whole blocks. Passing this check alone does not ensure usable capacity.

- The maximum dimensions are 4096×4096 in default and `-x` modes and 8192×8192 in `-r` mode.

- Default mode rejects estimated JPEG quality above Q97. Re-save at lower quality if needed.

- The secret file must be nonempty and no larger than **3 GiB**. The lower `-r` and `-x` input limits below apply before compression. The **2 GiB** default limit applies to the finished JPEG.

- The embedded filename must be no longer than **20 bytes**, must not begin with `.` or `-` or end with a space or `.`, and must be valid UTF-8 without control characters, bidirectional-formatting or other default-ignorable characters, non-ASCII whitespace, or any of `/ \ : * ? " < > |`. The name is stored in the image and used as the starting name on recovery.

### Automatic compression

Default, `-r` and `-x` modes keep the smaller of the original file and its compressed form.

In default mode, when the original file fits, the program may skip compression. From 2 MiB it can test up to 16 staggered 32 KiB samples in two passes, checking individual and overall savings. Above 10 MiB a recognised compressed-stream header (such as JPEG, PNG or gzip) can trigger an immediate skip. Containers such as ZIP and MP4 still undergo sampling. The check uses file contents, regardless of extension. If raw storage would exceed the output budget, the program attempts compression anyway.

## Compatible Platforms

> [!IMPORTANT]
> For ***Bluesky*** recovery, download the **original uploaded image** using the link supplied by `create_bsky_post.py`. The script uploads the image byte for byte, preserving its embedded data on the account's Personal Data Server (PDS).
>
> Saving the image displayed by Bluesky downloads a processed CDN copy.
>
> Use `--original-link-in-post` to include a clickable original-image download link in the post body, or `--original-link-in-alt` to include it in the image's alt text. See [Posting and downloading Bluesky images](#posting-and-downloading-bluesky-images).

The CLI reports **local compatibility estimates**. It cannot predict whether a service will accept, resize or recompress a particular image. Keep the original and test recovery from a downloaded copy before relying on a posting method.

### Default mode

The input cover may be up to 8 MiB. The prepared cover must fit within 4 MiB. JPEG optimisation usually preserves coefficients, but converting a complex colour profile can require decoding and re-encoding pixels. See [Security limitations](#security-limitations) for public colour profile information.

| Destination | Checks used by the CLI for default mode |
| --- | --- |
| X-Twitter | Progressive JPEG, finished size (output image) ≤ 5 MiB and first ICC segment ≤ 10,240 bytes |
| Tumblr | First ICC segment ≤ 65,534 bytes |
| Mastodon | Finished size ≤ 16 MiB and at most 100 ICC segments (6 MiB) |
| Pixelfed | Finished size ≤ 15 MiB |
| PostImage and ImgBB | Finished size ≤ 32 MiB |
| ImgPile | Finished size ≤ 100 MiB |
| Flickr | Finished size ≤ 200 MiB |
| Bluesky | Finished size ≤ 2,000,000 bytes (1.9 MiB). The helper (*create_bsky_post.py*) also checks dimensions and pixel count. You must always use the helper script to post images to Bluesky.|

An ICC segment includes the profile and framing. For example, the default template leaves up to **9,393 encrypted bytes** under the X-Twitter segment limit, or **9,351 stored bytes** with a 20-byte filename and one frame. A retained source profile can change that budget.

Check the service's own limits as well. [Mastodon instances](https://docs.joinmastodon.org/entities/Instance/) can differ, and [image resizing](https://docs.joinmastodon.org/user/posting/) can affect recovery. The CLI uses binary MiB for the checks above. Services such as [Postimages](https://postimages.org/faq) may advertise limits in MB.

### Other modes and upload limits

- **Bluesky, all modes.** Use the [original-image workflow](#posting-and-downloading-bluesky-images). The helper accepts at most **2,000,000 bytes**, **40,000,000 pixels** and **16,384 pixels per side**. An 8192×8192 JPEG fails the pixel check even if its byte count fits.
- **Reddit (`-r`).** The input cover, secret file and finished JPEG must each fit within 20 MiB. The usable payload is usually much smaller. The Mastodon check for this mode requires both a finished size ≤ 16 MiB and at most 8,294,400 pixels. The default-mode Mastodon check does not test pixel count.
- **X-Twitter (`-x`).** The input cover, secret file and finished JPEG must each fit within 5 MiB. Capacity depends on the image, so measure it before choosing a payload.

For a small payload budget, try a file that compresses well, such as plain text. Allow room for the filename, encryption and carrier overhead.

https://github.com/user-attachments/assets/af330d09-f65d-4f75-8290-883078be34b3

https://github.com/user-attachments/assets/fc454d42-0240-4864-b44b-ce5ef7cfd94c

## Checking capacity with capsize

`capsize` prepares the carrier without saving an output JPEG. With `-x` (the default) it measures capacity after X-Twitter preparation. With `-r` it also tests how much data survives local pixel recompression at Q75 with 4:2:0 subsampling.

Here is an excerpt using the same `cover.jpg` as in the [worked example](#conceal-and-recover-a-file).

```console
$ jdvrif capsize -r cover.jpg

Reddit capacity check for conceal -r mode only.

Cover Image: 36KiB, 1280x960, Baseline YCbCr 4:2:0, Standard Q75 quantization (C3).

Theoretical C3 capacity limit for this cover image:                    8000 bytes (~7KiB).
Tested Q75/4:2:0 recompression tolerance for this cover image:         8000 bytes (~7KiB).
Conservative maximum stored payload capacity with a 20-byte filename:  7886 bytes (~7KiB).
Recommended  maximum stored payload capacity with a 20-byte filename:  6862 bytes (~6KiB).
```

The **theoretical limit** depends on the number of luminance blocks. The **tested tolerance** can be lower, even zero. Both figures include the encrypted envelope. For a single frame, the filename, encryption and recovery metadata take 95–114 bytes. Further frames add overhead.

Use the **recommended stored payload** for planning. In this example the conservative figure subtracts 114 bytes from the tested tolerance, and the recommendation leaves another 1 KiB of margin. `conceal -r` checks the actual result, including the 20 MiB JPEG limit. A local test cannot guarantee survival through live Reddit processing.

## Conceal mode platform options

For Reddit, prepare the QIM carrier with `-r`.

```console
$ jdvrif conceal -r my_image.jpg hidden.doc
```

For recovery, open the full-size Reddit image before saving it. Avoid thumbnails and test the downloaded file. The same JPEG may also qualify for Mastodon or the Bluesky original-image workflow.

https://github.com/user-attachments/assets/ead3c34c-dd9a-4018-9ea3-0746fbdfdb8b

For X-Twitter, use `-x` to embed data in coefficients when the default ICC budget is too small.

```console
$ jdvrif conceal -x my_image.jpg hidden.doc
```

Open the full-size X-Twitter image before downloading it and check recovery. You can also share an eligible `-x` image using the Bluesky original-image workflow.

### Posting and downloading Bluesky images

Use an eligible JPEG from **any mode**. Run the commands from the C++ repository’s `src/` directory in Bash.

```console
$ jdvrif conceal my_image.jpg hidden.doc
```

Use [create_bsky_post.py](src/bsky/create_bsky_post.py) to upload the original bytes. Other clients may process the file before upload. The helper links to the [original blob](https://atproto.com/specs/blob) on the account’s Personal Data Server (PDS). A processed preview may have lost metadata or changed coefficients.

Install Python 3.11+ with pip and venv (on Debian-based systems, `sudo apt install python3 python3-pip python3-venv curl`). The optional receipt command uses curl and Python 3 to verify the original. Create an [app password](https://bsky.app/settings/app-passwords). When prompted for the JPEG path, enter the filename printed by your own `conceal` command.

```console
$ python3 -m venv .venv
$ source .venv/bin/activate
$ python -m pip install -r bsky/requirements.txt
$ read -rp 'JPEG path: ' image

$ export ATP_AUTH_HANDLE='your-handle.bsky.social'
$ read -rsp 'Bluesky app password: ' ATP_AUTH_PASSWORD && printf '\n' && export ATP_AUTH_PASSWORD

$ python3 bsky/create_bsky_post.py "Steg image test" \
    --image "$image" \
    --alt-text "Description of the image" \
    --original-link-in-post

$ unset ATP_AUTH_PASSWORD
```

With `--original-link-in-post`, the script preserves any non-empty post text, adds a blank line when text is present, and appends:

```text
Use the following link to download this JPG image: <original-image URL>
```

The format label is `JPG`, `PNG`, `Webp`, or `GIF`, detected from the validated image contents rather than its filename. For a `jdvrif` output image, this is `JPG`.

The URL is marked as a **clickable link** in the published post, so viewers can open it directly. The script obtains the image CID during upload and constructs the link before creating the post; the original becomes publicly downloadable when the post references it.

The complete post, including the link, must fit the **300-grapheme and 3,000-byte limits**. The helper restricts `--original-link-in-post` to one image and rejects multiple images before login or upload. It checks both limits locally before login and again with the actual link after upload. Shorten the text or use the alt-text option if necessary.

To place the link in the image's alt text, replace `--original-link-in-post` with **`--original-link-in-alt`**. This preserves your description and appends a blank line, `Original image with embedded data:`, and the URL. Viewers can copy the URL from the alt text; whether it is clickable depends on their client. The combined description and link must fit the script's **2,000-character alt-text limit**, otherwise it stops before publishing and asks you to shorten the description.

Both options require `--image`, can be used together on a single-image post, and work with images accompanying a quoted post. For multiple images (up to four), use `--original-link-in-alt` instead: repeat `--image` and supply one `--alt-text` per image if using alt text. Each image receives its own original download link in attachment order. Without either link option, the script still prints the download links and any available curl commands in the terminal, but does not add them to the post or alt text.

The helper sends `Creating post:` to standard error. After a successful image post, standard output contains the post’s `uri` and `cid` as JSON, followed by download links and any available curl commands. If you capture standard output, parse the JSON separately from the instructions. Here is an example with `--original-link-in-post` and a placeholder URL.

```text
Important: Use the following URL to download the image from Bluesky (This link will also appear in the image post text on Bluesky):

<original-image URL>

Alternative download option using curl:

<complete curl and Python 3 verification pipeline from your receipt>

```

The helper offers this command only when it can verify a public HTTPS destination. Copy the complete pipeline from your own receipt. It pins a checked address, refuses redirects and verifies the image against its CID before writing a new file. The generated filename uses eight random digits and a validated extension (`.jpg`, `.png`, `.webp` or `.gif`). The helper never runs curl or includes its instructions in the post.

The printed post CID identifies the post record, **not the image**. Use the complete download link supplied by the script. It has this form:

```text
<PDS>/xrpc/com.atproto.sync.getBlob?did=<account-DID>&cid=<image-CID>
```

The helper checks the advertised PDS endpoint and falls back to the configured upload service. For recovery, run the verified download command from the receipt, then substitute the resulting filename below. A browser download from the plain link skips the command's address and digest checks.

```console
$ jdvrif recover image_69128425.jpg
```

No Bluesky login is required for the public download. If the browser saves the file under its CID **without an extension**, current `jdvrif recover` accepts that filename directly; there is no need to rename it. Enter the recovery KEY from the original conceal operation when prompted.

Keep the post available: deleting it can make the original blob unavailable even if a processed CDN copy remains cached. Downloading the original preserves what was uploaded; it cannot restore metadata already removed before upload. Do not use the displayed CDN image or an `@jpg` CDN URL for recovery.

See the [helper README](src/bsky/README.md) for multiple images, replies, quote posts, link cards and validation details.

The earlier posting demo below omits the original-download-link options. Follow the instructions above to obtain a recoverable image.

https://github.com/user-attachments/assets/1daef508-d304-491f-bfe2-2cdbb5d62081

## Recovery KEY format

These notes describe the v10 KEY encoding and give an overview of carrier placement. The code linked below defines the full coefficient selection rules.

***The KEY*** is 16 bytes from a cryptographic random number generator (*never all zero*). It is written as:

1. ***Body*** — the 16 bytes read as one 128-bit big-endian integer, written in Base58 as exactly 22 digits, most significant first, padded on the left with `1` (*the zero digit*). Alphabet (*Bitcoin's*): `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`.
2. ***Check*** — two more characters:

   ```
   digest = BLAKE2b-256(ASCII("jdvrif pin check v1") || key_bytes)   (19-byte label, no NUL; unkeyed)
   value  = big_endian_u32(digest[0:4]) mod 3364   (first four bytes, end excluded)
   check  = alphabet[floor(value / 58)] || alphabet[value mod 58]
   ```
3. ***Display*** — the 24 characters in six groups of four, joined with `-`.

When a KEY is entered, spaces, tabs and `-` are ignored and letters are case-sensitive.

| Key bytes (hex) | KEY |
| --- | --- |
| `00000000000000000000000000000001` | `1111-1111-1111-1111-1111-126X` |
| `000000000000000000000000000003d3` | `1111-1111-1111-1111-1111-Ht11` (*check value 0*) |
| `00000000000000000000000000000abf` | `1111-1111-1111-1111-1111-pSzz` (*check value 3363*) |
| `000102030405060708090a0b0c0d0e0f` | `112d-rXXU-ifSr-RnXL-GbXg-8Egs` |
| `8f3a1c5e9b2d4f60718293a4b5c6d7e8` | `Jgoe-TsV4-hWLD-SMP9-PJt7-nPTd` |
| `ffffffffffffffffffffffffffffffff` | `YcVf-xkQb-6JRz-qk5k-F2tN-LvUM` |

***Encryption key (`KDF5`)*** — 32-byte output from Argon2id (*libsodium `crypto_pwhash`, `ALG_ARGON2ID13`*) with the 16 raw key bytes as the password and the 16-byte random salt and costs stored in the image's 56-byte `KDF5` region:

```
0..3    ASCII "KDF5"
4       algorithm id (1 = Argon2id13)
5       sentinel (0xA5)
6..7    random filler
8..23   16-byte Argon2id salt (must not equal "jdvrif-carrierv3")
24..47  24-byte secretstream header
48..51  Argon2id opslimit, big-endian u32
52..55  Argon2id memlimit in bytes, big-endian u32
```

Conceal uses libsodium's `INTERACTIVE` preset of two passes and 64 MiB (67,108,864 bytes, encoded as `04 00 00 00`). Recovery accepts 1–16 passes and 8,192–536,870,912 bytes inclusive, subject to local limits. It rejects the reserved carrier salt.

In default mode, recovery checks recorded costs before prompting for the KEY. In `-r` and `-x` it first needs the KEY to locate the envelope. It then validates the recorded costs before deriving the payload key.

***Carrier key (-r and -x)*** — the first 16 bytes of Argon2id(password = the 16 key bytes, salt = ASCII `jdvrif-carrierv3`, opslimit 2, memlimit 64 MiB, 32-byte output). For key bytes `000102…0f` it is `f3559f3f621bca57b955a0c2a772c7e1`.

**Carrier positions (`-r` RQSTEG3 and `-x` JXSTEG4).** The placement algorithm uses `PRF(d, x) = SipHash-2-4(carrier_key, LE64(d) || LE64(x))`. [Reddit](src/reddit_steg.cpp) uses luminance zigzag index 4 for the header and indices 5–14 for the payload. [X-Twitter](src/twitter_jpeg_codec.h) traverses AC coefficients in row-major order with special handling for partial edge blocks. The direction seed also passes through [per-coefficient mixing](src/twitter_juniward.cpp).

For `n ≥ 1` candidates, a front-to-back Fisher–Yates shuffle selects the required positions.

```
counter = 0
for i = 0 .. min(count, n - 1) - 1:
    bound     = n - i
    threshold = (2^64 - bound) mod bound
    repeat: w = PRF(layout_domain, counter); counter += 1   until w >= threshold
    swap(items[i], items[i + (w mod bound)])
```

Take the first `count` items in order. X-Twitter uses a single shuffle for the header followed by the payload. Reddit shuffles each separately. Distinct domain constants separate the PRF inputs used for placement, whitening, dither and direction.

- ***-r (`RQSTEG3`)***: header layout `0x5251534c41594831`, payload layout `0x5251534c41595031`, header whitening/dither `0x4845414445527631`, payload whitening/dither `0x5041594c4f414431`.
- ***-x (`JXSTEG4`)***: layout `0x4a58535445474c31`, header whitening `0x4a58535445474831`, payload whitening `0x4a58535445475031`, header direction `0x4a58535445474448`, payload direction `0x4a58535445474450`.

Keyed placement does not prevent statistical detection of embedded data.

## Security limitations

### Recovered files and temporary storage

Recovery authenticates the payload before publishing it. Staging normally uses an unnamed file (`O_TMPFILE`). If that is unavailable, the program can create a private named file and immediately unlink it. It normally uses `/proc/self/fd` to access the staged file and can fall back to a duplicated descriptor.

When possible, the program links the completed file into place without overwriting an existing file. Otherwise it can copy through a private `.jdvrif_publish_*.tmp` file (mode 0600) beside the destination and publish it by a no-replace rename or hard link. If neither operation is available, it can copy directly to an exclusively created destination. Allow disk space for both copies.

**After a crash, forced termination or power failure, check for partial files under both the temporary and final names.** Ordinary error handling attempts cleanup. If recovery was interrupted, repeat it in a clean directory and check that it succeeds before using the output.

Deleting staged data does not securely erase it. Compressed plaintext, recovered data or older copies may remain on storage, including snapshots. Use encrypted storage when this matters.

### Memory protection

The program tries to disable core dumps and restrict access to its process memory with `PR_SET_DUMPABLE` and `RLIMIT_CORE`. It warns if those protections fail. A privileged user may still read process memory.

The program wipes sensitive buffers after use and attempts to lock key material, KEY input and cipher state in RAM with `mlock(2)`. A low `RLIMIT_MEMLOCK` can prevent locking. Wiping a buffer does not erase a copy already written to swap. Bulk plaintext, compression and Argon2id working buffers can still be swapped out. Use encrypted swap or disable swap if this matters.

Set `JDVRIF_STRICT_HARDENING=1` to require core-dump protection and key-page locking. The program tests locking at startup and stops with status 1 if a required protection fails. No final output is published on that failure. Check `ulimit -l` if locking fails. Unset, empty or `0` keeps best-effort protection. Other values are rejected.

### Public colour information

The cover image is public. Default mode removes EXIF, XMP and comments, but can retain a suitable source ICC profile up to 716 bytes. Its description, copyright, device and creator fields can remain readable. The writer updates the profile size, clears the profile ID and reserved bytes and uses part of the header for framing. Inspect or replace the source profile before publishing if its text is sensitive.

Larger matrix/curve profiles can be rebuilt from colour measurements without the original descriptive text. Some profiles require pixel conversion to sRGB or sGray, which can re-encode the image. The `-r` and `-x` modes do not carry the source ICC profile.

The concealment status line identifies the treatment applied to the profile.

- `metadata removed.` indicates a built-in sRGB or fresh sGray profile in default mode. The other modes also report metadata removal.
- `source ICC colour profile retained, other metadata removed.` means the profile tags, including descriptive text, are preserved.
- *`source ICC colour data retained in a rebuilt profile, other metadata removed.`* — the compact replacement retains the colour measurements and drops the descriptive text.
- *`colours converted to sRGB (source ICC profile dropped), metadata removed.`* (*or `tones converted to sGray` for a grayscale cover*) — a large LUT profile cannot be kept, so the pixels are converted and the source profile is dropped.

The secret filename and data are encrypted. The public profile tags describe the cover.

### Resource limits for unattended or batch use

The built-in limits are 512 MiB of Argon2id memory, 16 passes and 3 GiB of recovered output. A valid image can require resources up to those limits. Batch jobs can lower the ceilings for memory and output size.

- `JDVRIF_MAX_KDF_MEMORY_MIB=N` limits the memory per Argon2id derivation to N MiB. Default recovery can reject excessive recorded costs before the KEY prompt. In `-r` and `-x` recovery the recorded costs are available only after locating the envelope with the KEY. Setting N below 64 blocks concealment and both coefficient-based recovery modes up front because their fixed derivations require 64 MiB.
- `JDVRIF_MAX_RECOVERED_BYTES=N` — the most recovered output, in bytes, for stored-uncompressed and compressed payloads alike. Recovery stops as soon as the running total would pass N, and no recovered file is published.

Both variables accept positive whole numbers. Unset or empty values leave the built-in limits in effect. A suffix, sign or zero stops the run. These limits apply per stage. Account separately for codec buffers, staging space and concurrent jobs. Limit concurrency with a job queue or a command such as `xargs -P 2`.

## Tests

Run the following commands from `src/` after building. Most suites live in the repository’s top-level `tests/`. A few smaller ones live in `src/tests/`. Use Bash and Python 3 with Pillow, the build dependencies and the tools required by the individual scripts. The regression suite builds release and sanitizer tests before exercising the CLI.

```console
$ bash ../tests/run_review_regression_tests.sh --bin ./jdvrif
$ bash ../tests/run_golden_tests.sh --bin ./jdvrif            # recover pre-built images with known KEYs
$ bash ../tests/run_roundtrip_tests.sh --bin ./jdvrif         # fresh conceal/recover round-trips
$ bash ../tests/run_security_smoke.sh --bin ./jdvrif          # negative-path and boundary checks
$ bash ../tests/run_reddit_tests.sh --bin ./jdvrif            # -r QIM carrier
$ bash ../tests/run_twitter_tests.sh --bin ./jdvrif           # -x J-UNIWARD/STC carrier
$ bash ../tests/run_io_security_tests.sh --bin ./jdvrif       # input-size bounds, KEY entry signal/job-control handling
$ bash ../tests/run_output_interrupt_tests.sh --bin ./jdvrif  # interrupted fsync/stdout around output commit and KEY delivery
$ bash ../tests/run_build_hardening_tests.sh --bin ./jdvrif   # template generation, release hardening flags and binary checks (--bin optional; defaults to ./jdvrif)
$ bash ../tests/run_jpeg_safety_tests.sh                      # JPEG parser/decoder safety (builds its own test binary)
$ bash ../tests/run_bsky_tests.sh                             # Bluesky posting helper
```

Seven more scripts in `../tests/` build and run their own C++ unit and regression tests, and need no arguments: `run_carrier_thread_tests.sh`, `run_codec_preparation_tests.sh`, `run_deflate_thread_tests.sh`, `run_filename_safety_tests.sh`, `run_sliced_inflate_tests.sh`, `run_signal_thread_tests.sh` and `run_worker_team_tests.sh`.

In `src/tests/`, `run_publication_tests.sh` and `run_encryption_chunk_tests.sh` work the same way. `python3 tests/test_strict_cleanup.py` checks strict hardening with the built `./jdvrif` (set `JDVRIF_BIN` to test another binary).

## Third-Party Software and Assets

### Core applications

- [libsodium](https://github.com/jedisct1/libsodium) — cryptographic random generation, Argon2id key derivation, XChaCha20-Poly1305 secret streams, the BLAKE2b recovery KEY checksum and secure memory wiping. Dynamically linked as a system library.

  License: [ISC License](https://github.com/jedisct1/libsodium/blob/master/LICENSE)

  Copyright (c) 2013–2026 Frank Denis.

- [libjpeg-turbo](https://github.com/libjpeg-turbo/libjpeg-turbo) — JPEG processing and lossless transformation. Dynamically linked as a system library.

  This software is based in part on the work of the Independent JPEG Group.

  Licenses: [Independent JPEG Group License, Modified BSD 3-Clause License, and zlib License](https://github.com/libjpeg-turbo/libjpeg-turbo/blob/main/LICENSE.md).

  Copyright © 1991–2020 Thomas G. Lane and Guido Vollbeding.

  Copyright © 2009–2026 D. R. Commander. All Rights Reserved.

  Copyright © 2015 Viktor Szathmáry. All Rights Reserved.

- [zlib](https://github.com/madler/zlib) — Streaming zlib compression and decompression, including the multithreaded sliced compression of large inputs. Dynamically linked as a system library.

  License: [zlib License](https://github.com/madler/zlib/blob/develop/LICENSE)

  Copyright (C) 1995–2026 Jean-loup Gailly and Mark Adler.

- [libdeflate](https://github.com/ebiggers/libdeflate) — Fast whole-buffer zlib-format compression, and the raw-DEFLATE trial that samples large default-mode inputs for compressibility. Dynamically linked as a system library.

  License: [MIT](https://github.com/ebiggers/libdeflate/blob/master/COPYING)

  Copyright 2016 Eric Biggers.

  Copyright 2024 Google LLC.

### Incorporated code and assets

- [Compact ICC Profiles](https://github.com/saucecontrol/Compact-ICC-Profiles) — embedded compact sRGB profile.

  License: [CC0 1.0 Universal](https://github.com/saucecontrol/Compact-ICC-Profiles/blob/master/license)

- J-UNIWARD reference implementation (Digital Data Embedding Laboratory, Binghamton University) — source of the Daubechies-8 wavelet filter coefficients (`twitter_juniward.cpp`) and the constraint-height-7 STC submatrix constants (`twitter_stc.cpp`) used by ***-x***.

  See [src/THIRD_PARTY_NOTICES.md](https://github.com/CleasbyCode/jdvrif/blob/main/src/THIRD_PARTY_NOTICES.md) for attribution and the publications they come from.

### Optional Bluesky posting helper

- Bryan Newbold / ATProto Hacker Cookbook — `create_bsky_post.py` — Basis for the [forked](https://gist.github.com/CleasbyCode/1eb678ca1fa1975b1c1e20aeec33637e) Bluesky posting helper ([src/bsky/create_bsky_post.py](https://github.com/CleasbyCode/jdvrif/blob/main/src/bsky/create_bsky_post.py)). For reference see the [Cookbook copy](https://github.com/bluesky-social/cookbook/blob/main/python-bsky-post/create_bsky_post.py).

  License: [CC0 1.0 Universal](https://github.com/bluesky-social/cookbook/blob/main/LICENSE-CC0).

- Requests — HTTP and Bluesky API requests.

  License: [Apache 2.0](https://github.com/psf/requests/blob/main/LICENSE) / [NOTICE](https://github.com/psf/requests/blob/main/NOTICE)

  Copyright 2019 Kenneth Reitz.

- urllib3 — HTTP transport under Requests; pinned for bounded decompression and safe chunked reads.

  License: [MIT](https://github.com/urllib3/urllib3/blob/main/LICENSE.txt)

  Copyright (c) 2008-2020 Andrey Petrov and contributors.

- idna — IDNA2008/UTS46 encoding of internationalised hostnames.

  License: [BSD 3-Clause](https://github.com/kjd/idna/blob/master/LICENSE.md)

  Copyright (c) 2013-2026, Kim Davies and contributors.

- [regex](https://github.com/mrabarnett/mrab-regex) — Unicode grapheme counting for post length checks.

  License information is available on [PyPI](https://pypi.org/project/regex/2026.12.10/).

- chardet — charset detection for link-card pages that declare none.

  License: [0BSD](https://github.com/chardet/chardet/blob/main/LICENSE)

  Copyright (c) 2026 Dan Blanchard.

- Pillow — Image validation, dimensions, and aspect-ratio handling.

  License: [MIT-CMU](https://github.com/python-pillow/Pillow/blob/main/LICENSE)

  PIL copyright © 1997–2011 Secret Labs AB and © 1995–2011 Fredrik Lundh and contributors.

  Pillow copyright © 2010 Jeffrey “Alex” Clark and contributors.
