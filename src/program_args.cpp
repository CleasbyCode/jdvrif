#include "program_args.h"
#include "encryption.h"
#include "file_utils.h"

#include <format>
#include <print>
#include <string>
#include <string_view>

namespace {
constexpr std::string_view INFO_TEXT_TEMPLATE =
    "\n\nJPG Data Vehicle (jdvrif v10.0)\nCreated by Nicholas Cleasby (@CleasbyCode) 10/04/2023\n\n"
    "jdvrif is a metadata \"steganography-like\" command-line tool used for concealing and extracting\n"
    "any file type within and from a JPG image.\n\n"
    "──────────────────────────\nCompile & run (Linux)\n──────────────────────────\n\n"
    "  $ sudo apt update\n"
    "  $ sudo apt install g++ cmake ninja-build util-linux libsodium-dev libturbojpeg0-dev libjpeg-dev zlib1g-dev libdeflate-dev\n\n"
    "  $ chmod +x compile_jdvrif.sh\n  $ ./compile_jdvrif.sh\n\n"
    "  $ sudo cp jdvrif /usr/local/bin\n  $ jdvrif\n\n"
    "──────────────────────────\nUsage\n──────────────────────────\n\n"
    "  jdvrif conceal [-b|-r|-x] <cover_image> <secret_file>\n  jdvrif recover <cover_image>\n  jdvrif capsize [-r|-x] <cover_image>\n  jdvrif --info\n\n"
    "──────────────────────────\nPlatform compatibility & size limits\n──────────────────────────\n\n"
    "Share your \"file-embedded\" JPG image on the following compatible sites.\n\n"
    "Platforms where size limit is measured by the combined embedded output size\n"
    "(optimised cover image + ICC framing + encrypted stored payload):\n\n"
    "\t• Flickr    (200 MiB)\n\t• ImgPile   (100 MiB)\n\t• ImgBB     (32 MiB)\n\t• PostImage (32 MiB)\n\t• Pixelfed  (15 MiB)\n\n"
    "Limit governed primarily by the embedded ICC segment budget (including ICC header & encryption framing):\n\n"
    "\t• Mastodon  (~6 MiB across up to 100 ICC segments; 16 MiB total cap)\n\t• Tumblr    (~64 KiB first ICC segment)\n\t• X-Twitter (~10 KiB first ICC segment; 5 MiB total cap)\n\n"
    "For example, on Mastodon, even if your optimised cover image is 1 MiB, you can still embed a payload\n"
    "up to the ~6 MiB Mastodon segment limit.\n\n"
    "Other:\n\n"
    "Bluesky - (use -b option). The finished \"file-embedded\" JPG must not exceed 2,000,000 bytes,\n"
    "so the optimised cover image, segment headers, XMP Base64 overhead and encrypted payload share one budget:\n\n"
    "\t• Finished embedded JPG:      2,000,000 bytes combined\n"
    "\t• Encrypted payload alone:    {0} bytes (~{1} KiB)\n\n"
    "A cover image already at 2,000,000 bytes leaves no room for a payload, so keep the cover\n"
    "smaller than 2,000,000 bytes by the size of the compressed data file plus segment/Base64 overhead.\n\n"
    "Reddit - (use -r option). Cover and payload input files must each be no larger than 20 MiB.\n"
    "The cover is transcoded to baseline Q75/4:2:0. Theoretical C3 coefficient capacity comes from its\n"
    "luminance DCT blocks, while usable capacity also depends on the cover's baseline Q75/4:2:0 pixel-\n"
    "recompression tolerance (probed by capsize -r and verified during conceal -r).\n\n"
    "X-Twitter adaptive carrier - (use -x option). Cover and payload input files must each be no\n"
    "larger than 5 MiB and the cover must not exceed 4096x4096 pixels. The cover is prepared as\n"
    "progressive 4:2:0 using its source-derived JPEG quality (capped at Q97; existing 4:2:0 covers\n"
    "at Q97 or below stay in the DCT domain, others are transcoded), then embeds an encrypted payload\n"
    "using J-UNIWARD/STC. Without -x, the existing X-Twitter-compatible ICC path and its ~10 KiB\n"
    "first-segment limit remain in use.\n\n"
    "The -r and -x carriers encrypt your data and key its location to your recovery KEY, but embedding\n"
    "still alters the image's DCT statistics, so dedicated steganalysis may reveal that an image carries\n"
    "hidden data.\nImages made before jdvrif v10 need the legacy jdvrif release to recover.\n\n"
    "In -r and -x modes, jdvrif compresses the data file and stores whichever of the compressed or\n"
    "original form is smaller. You may want to compress the data yourself first (zip, rar, 7z, etc.)\n"
    "so that you know its exact stored size.\n\n"
    "Platforms with small size limits, like X-Twitter (~10 KiB), are best suited for data that\n"
    "compress especially well, such as text files.\n\n"
    "──────────────────────────\nModes\n──────────────────────────\n\n"
    "conceal - *Compresses when appropriate, encrypts and embeds your secret data file within a JPG cover image.\n"
    "recover - Decrypts, uncompresses when required and extracts the concealed data file from an embedded image\n"
    "          (recovery KEY required; accepts .jpg, .jpeg, .jfif, .png or no extension).\n"
    "capsize - Test-prepares a cover image and reports its C3 or J-UNIWARD/STC capacity.\n"
    "          This information applies only to conceal -r (Reddit) and conceal -x (X-Twitter);\n"
    "          no image is saved. Omitting the capsize option retains -x as the default.\n\n"
    "(*Compression: jdvrif keeps the compressed form only when it is smaller than the original.\n"
    " In the default mode, data files from 2 MiB up skip compression when staggered samples do\n"
    " not compress; above 10 MiB, compressed-stream headers (e.g. JPEG, PNG, gzip, xz, Zstandard)\n"
    " skip directly, while container headers (e.g. ZIP, 7-Zip, RAR, MP4) are verified by sampling.\n"
    " Skipping is disabled when raw storage would exceed the 2 GiB output cap.\n"
    " The -b (Bluesky) mode always compresses\n"
    " and stores the compressed form.)\n\n"
    "──────────────────────────\nPlatform options for conceal mode\n──────────────────────────\n\n"
    "-b (Bluesky) : Creates compatible \"file-embedded\" JPG images for posting on Bluesky.\n\n"
    "$ jdvrif conceal -b my_image.jpg hidden.doc\n\n"
    "These images are only compatible for posting on Bluesky.\n\n"
    "You must use the Python script \"bsky/create_bsky_post.py\" (in the repo's src folder; requires Python 3.11+) to post to Bluesky.\n"
    "Posting via the Bluesky website or mobile app will NOT work.\n\n"
    "You also need to create an app password for your Bluesky account: https://bsky.app/settings/app-passwords\n\n"
    "Set your credentials as environment variables. This keeps the app password out of the command line,\n"
    "where it would be visible to other local users via tools such as ps:\n\n"
    "  $ export ATP_AUTH_HANDLE='you.bsky.social'\n"
    "  $ read -rsp 'Bluesky app password: ' ATP_AUTH_PASSWORD && export ATP_AUTH_PASSWORD\n"
    "  $ printf '\\n'\n\n"
    "Here are some basic usage examples for the create_bsky_post.py Python script:\n\n"
    "Standard image post to your profile/account.\n\n"
    "$ python3 bsky/create_bsky_post.py \\\n"
    "    --image your_image.jpg \\\n"
    "    --alt-text \"alt-text here [optional]\" \\\n"
    "    \"standard post text here [optional]\"\n\n"
    "If you want to post multiple images (Max. 4):\n\n"
    "$ python3 bsky/create_bsky_post.py \\\n"
    "    --image img1.jpg \\\n"
    "    --alt-text \"alt text for image 1\" \\\n"
    "    --image img2.jpg \\\n"
    "    --alt-text \"alt text for image 2\" \\\n"
    "    \"standard post text...\"\n\n"
    "If you want to post an image as a reply to another thread:\n\n"
    "$ python3 bsky/create_bsky_post.py \\\n"
    "    --image your_image.jpg \\\n"
    "    --alt-text \"alt_here\" \\\n"
    "    --reply-to https://bsky.app/profile/someone.bsky.social/post/8m2tgw6cgi23i \\\n"
    "    \"standard post text...\"\n\n"
    "After posting, remove the app password from the current shell with:\n\n"
    "  $ unset ATP_AUTH_PASSWORD\n\n"
    "Bluesky size limits: the finished embedded JPG must total no more than 2,000,000\n"
    "bytes, and the encrypted payload alone must not exceed {0} bytes (~{1} KiB).\n\n"
    "-r (Reddit) : Creates a baseline Q75/4:2:0 JPG with an encrypted C3 DCT payload for Reddit.\n\n"
    "$ jdvrif conceal -r my_image.jpg hidden.doc\n\n"
    "These images are compatible for posting on Reddit. \"capsize -r\" reports both the theoretical C3\n"
    "coefficient limit and the cover's tested local baseline Q75/4:2:0 recompression tolerance.\n\n"
    "The finished image also posts to Mastodon when it is no larger than 16 MiB and has no\n"
    "more than 8.3 megapixels (3840x2160). The compatibility report says which applies.\n\n"
    "Use \"jdvrif capsize -r my_image.jpg\" to inspect a Reddit cover before choosing a payload.\n\n"
    "-x (X-Twitter) : Creates a progressive 4:2:0 JPG using source-derived JPEG quality\n"
    "(capped at Q97), with an encrypted adaptive J-UNIWARD/STC payload for X-Twitter.\n\n"
    "$ jdvrif conceal -x my_image.jpg hidden.doc\n\n"
    "These images are only compatible for posting on X-Twitter. Cover and payload inputs must\n"
    "each be no larger than 5 MiB, and cover dimensions must not exceed 4096x4096 pixels.\n\n"
    "Use \"jdvrif capsize -x my_image.jpg\" to inspect an X-Twitter cover before choosing a payload.\n"
    "Its theoretical limit is total encrypted-envelope capacity, not a raw secret-file limit.\n"
    "Compression, encryption/recovery metadata and filename storage consume part of that capacity.\n"
    "Do not target the exact theoretical limit; when capacity permits, leave at least 1 KiB of margin.\n\n"
    "To correctly download images from X-Twitter, click image within the post to fully expand it before saving.\n\n";

[[nodiscard]] std::string_view argAt(int argc, char** argv, int index) {
    if (index < 0 || index >= argc || argv[index] == nullptr) return {};
    return argv[index];
}

[[nodiscard]] std::string programName(int argc, char** argv) {
    if (argc <= 0 || argv[0] == nullptr) return "jdvrif";
    return displaySafeFilename(fs::path(argv[0]));
}

[[nodiscard]] std::string usageText(int argc, char** argv) {
    constexpr std::string_view PREFIX = "Usage: ";

    const std::string prog = programName(argc, argv);
    const std::string indent(PREFIX.size(), ' ');
    return std::format(
        "{0}{1} conceal [-b|-r|-x] <cover_image> <secret_file>\n"
        "{2}{1} recover <cover_image>\n"
        "{2}{1} capsize [-r|-x] <cover_image>\n"
        "{2}{1} --info",
        PREFIX,
        prog,
        indent);
}

[[nodiscard]] bool parseConcealOption(std::string_view arg, Option& option) {
    if (arg == "-b") {
        option = Option::Bluesky;
        return true;
    }
    if (arg == "-r") {
        option = Option::Reddit;
        return true;
    }
    if (arg == "-x") {
        option = Option::Twitter;
        return true;
    }
    return false;
}
[[nodiscard]] std::string formatGroupedNumber(std::size_t value) {
    const std::string digits = std::to_string(value);
    std::string out;
    out.reserve(digits.size() + (digits.size() - 1) / 3);
    for (std::size_t i = 0; i < digits.size(); ++i) {
        if (i != 0 && (digits.size() - i) % 3 == 0) out.push_back(',');
        out.push_back(digits[i]);
    }
    return out;
}

[[nodiscard]] std::string infoText() {
    constexpr std::size_t BYTES_PER_KIBIBYTE = 1024;
    const std::size_t bluesky_capacity = maxBlueskyEmbeddedCipherCapacity();
    return std::format(
        INFO_TEXT_TEMPLATE,
        formatGroupedNumber(bluesky_capacity),
        bluesky_capacity / BYTES_PER_KIBIBYTE);
}

void displayInfo() {
    std::print("{}", infoText());
}
} // namespace

std::optional<ProgramArgs> ProgramArgs::parse(int argc, char** argv) {

    if (argc < 2) throwError(usageText(argc, argv));

    if (argc == 2 && argAt(argc, argv, 1) == "--info") {
        displayInfo();
        return std::nullopt;
    }

    ProgramArgs out;
    const std::string_view mode = argAt(argc, argv, 1);

    if (mode == "conceal") {
        int image_index = 2;

        if (parseConcealOption(argAt(argc, argv, image_index), out.option)) {
            ++image_index;
        }

        if (argc != image_index + 2) throwError(usageText(argc, argv));

        out.image_file_path = argAt(argc, argv, image_index);
        out.data_file_path = argAt(argc, argv, image_index + 1);
        return out;
    }

    if (mode == "recover") {
        if (argc != 3) throwError(usageText(argc, argv));
        out.mode = Mode::recover;
        out.image_file_path = argAt(argc, argv, 2);
        return out;
    }

    if (mode == "capsize") {
        int image_index = 2;
        out.mode = Mode::capsize;
        // Preserve the original capsize behavior when no platform option is
        // supplied, while allowing an explicit choice for both carrier types.
        out.option = Option::Twitter;
        const std::string_view capsize_option = argAt(argc, argv, image_index);
        if (capsize_option == "-r") {
            out.option = Option::Reddit;
            ++image_index;
        } else if (capsize_option == "-x") {
            ++image_index;
        }

        if (argc != image_index + 1) throwError(usageText(argc, argv));
        out.image_file_path = argAt(argc, argv, image_index);
        return out;
    }

    throwError(usageText(argc, argv));
}
