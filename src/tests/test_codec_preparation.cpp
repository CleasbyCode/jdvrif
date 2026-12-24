#include "reddit_steg.h"
#include "twitter_steg.h"
#include "twitter_jpeg_codec.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <utility>

extern "C" {
#include <jpeglib.h>
}

namespace {
void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

vBytes makeJpeg(int layout, int quality, bool progressive) {
    jpeg_compress_struct codec{};
    jpeg_error_mgr error{};
    codec.err = jpeg_std_error(&error);
    jpeg_create_compress(&codec);
    unsigned char* buffer = nullptr;
    unsigned long size = 0;
    jpeg_mem_dest(&codec, &buffer, &size);
    codec.image_width = 513;
    codec.image_height = 529;
    codec.input_components = layout == 0 ? 1 : 3;
    codec.in_color_space = layout == 0 ? JCS_GRAYSCALE : JCS_RGB;
    jpeg_set_defaults(&codec);
    if (layout != 0) {
        codec.comp_info[0].h_samp_factor = layout == 1 ? 1 : 2;
        codec.comp_info[0].v_samp_factor = layout == 3 ? 2 : 1;
    }
    jpeg_set_quality(&codec, quality, TRUE);
    if (progressive) jpeg_simple_progression(&codec);
    jpeg_start_compress(&codec, TRUE);
    std::array<JSAMPLE, 513 * 3> row{};
    std::uint32_t seed = 1;
    while (codec.next_scanline < codec.image_height) {
        for (auto& value : row) {
            seed = seed * 1664525U + 1013904223U;
            value = static_cast<JSAMPLE>(seed >> 24);
        }
        JSAMPROW scanline = row.data();
        jpeg_write_scanlines(&codec, &scanline, 1);
    }
    jpeg_finish_compress(&codec);
    vBytes bytes(buffer, buffer + size);
    std::free(buffer);
    jpeg_destroy_compress(&codec);
    return bytes;
}

std::uint64_t hash(std::span<const Byte> bytes) {
    std::uint64_t value = 0xcbf29ce484222325ULL;
    for (Byte byte : bytes) value = (value ^ byte) * 0x100000001b3ULL;
    return value;
}

template<class Work>
void rejects(Work work) {
    bool rejected = false;
    try { work(); } catch (const std::runtime_error&) { rejected = true; }
    require(rejected, "truncated cover accepted");
}
}

int main(int argc, char** argv) {
    try {
        if (argc > 1 && std::string_view(argv[1]) == "--coefficient-writer") {
            for (int layout : {1, 2, 3}) {
                for (int quality : {75, 97, 100}) {
                    for (bool progressive : {false, true}) {
                        const auto input = makeJpeg(layout, quality, progressive);
                        const auto input_info = twitter_steg_internal::inspectJpeg(input);
                        // Exercise the fresh-compressor coefficient path directly,
                        // including odd dimensions that require padded MCU blocks.
                        namespace codec = twitter_steg_internal;
                        codec::PreparedChromaPlanes chroma;
                        auto coefficients = codec::readCoefficients(input, false, &chroma);
                        const auto expected_y = coefficients.luminance;
                        const auto expected_cb = chroma.cb;
                        const auto expected_cr = chroma.cr;
                        const auto rewritten = codec::writeProgressiveFromPlanesReleasing(
                            input_info, std::move(coefficients.luminance), std::move(chroma));
                        codec::PreparedChromaPlanes actual_chroma;
                        const auto actual = codec::readCoefficients(rewritten, false, &actual_chroma);
                        const auto rewritten_info = codec::inspectJpeg(rewritten);
                        require(rewritten_info.width == input_info.width &&
                                    rewritten_info.height == input_info.height &&
                                    rewritten_info.progressive,
                                "coefficient writer changed dimensions or progression");
                        require(actual.luminance == expected_y && actual_chroma.cb == expected_cb &&
                                    actual_chroma.cr == expected_cr,
                                "coefficient writer changed coefficient planes");
                    }
                }
            }
            std::cout << "Coefficient plane round trips passed (18 cases).\n";
            return 0;
        }
        if (argc > 2 || (argc == 2 && std::string_view(argv[1]) != "--reference")) {
            throw std::runtime_error("unknown test_codec_preparation option");
        }
        constexpr CarrierKey128 key{
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
        for (int layout : {0, 1, 2, 3}) {
            for (int quality : {75, 97, 100}) {
                for (bool progressive : {false, true}) {
                    namespace codec = twitter_steg_internal;
                    const vBytes input = makeJpeg(layout, quality, progressive);
                    const bool fast = layout == 3 && quality <= 97;
                    const int expected_carrier_quality = std::min(quality, 97);

                    // Inspect intermediate preparation directly: 4:2:0 <= Q97
                    // stays in the coefficient domain (no replacement JPEG),
                    // while fallback covers intentionally emit a single-scan
                    // YCbCr 4:2:0 intermediate capped at Q97; the final writer
                    // produces the progressive carrier.
                    codec::CoefficientImage low_coeffs;
                    codec::ImageInfo low_input_info;
                    codec::PreparedChromaPlanes low_chroma;
                    const auto intermediate = codec::prepareCarrierSourceQuality(
                        input,
                        &low_coeffs,
                        &low_input_info,
                        &low_chroma,
                        /*progressive_fallback=*/false);
                    require(low_input_info.width == 513 && low_input_info.height == 529 &&
                                low_input_info.progressive == progressive &&
                                low_input_info.estimated_quality == quality,
                            "Twitter source header inspection mismatch");
                    if (fast) {
                        require(!intermediate.has_value(),
                                "fast path unexpectedly transcoded an intermediate JPEG");
                    } else {
                        require(intermediate.has_value() && !intermediate->empty(),
                                "fallback path did not emit an intermediate JPEG");
                        const auto intermediate_info = codec::inspectJpeg(*intermediate);
                        require(intermediate_info.components == 3 &&
                                    intermediate_info.is_ycbcr &&
                                    intermediate_info.is_420 &&
                                    !intermediate_info.progressive &&
                                    intermediate_info.width == 513 &&
                                    intermediate_info.height == 529 &&
                                    intermediate_info.estimated_quality == expected_carrier_quality,
                                "Twitter intermediate preparation profile changed");
                    }

                    // Check every prepared property consumed by embedding and
                    // verify capacity-only measurement agrees without retaining planes.
                    TwitterPreparedCover prepared = prepareTwitterCover(input);
                    const TwitterPreparedCover measured_twitter = measureTwitterCover(input);
                    const std::size_t expected_prepared_size =
                        fast ? input.size() : intermediate->size();
                    require(prepared.prepared_jpeg_size == expected_prepared_size,
                            "Twitter prepared JPEG size mismatch");
                    require(prepared.width == 513 && prepared.height == 529 &&
                                prepared.source_quality == quality &&
                                prepared.carrier_quality == expected_carrier_quality &&
                                prepared.payload_capacity > 0,
                            "Twitter prepared cover metadata mismatch");
                    require(measured_twitter.width == prepared.width &&
                                measured_twitter.height == prepared.height &&
                                measured_twitter.source_quality == prepared.source_quality &&
                                measured_twitter.carrier_quality == prepared.carrier_quality &&
                                measured_twitter.payload_capacity == prepared.payload_capacity &&
                                measured_twitter.prepared_jpeg_size == 0 &&
                                measured_twitter.coefficients.luminance.empty() &&
                                !measured_twitter.chroma.valid,
                            "Twitter capacity measurement differs from preparation");

                    const auto& coeff_info = prepared.coefficients.info;
                    require(coeff_info.components == 3 &&
                                coeff_info.is_ycbcr &&
                                coeff_info.is_420 &&
                                coeff_info.progressive &&
                                coeff_info.width == 513 &&
                                coeff_info.height == 529 &&
                                coeff_info.estimated_quality == expected_carrier_quality &&
                                coeff_info.y_blocks_wide > 0 &&
                                coeff_info.y_blocks_high > 0,
                            "Twitter prepared coefficient info changed");
                    require(prepared.coefficients.luminance.size() ==
                                static_cast<std::size_t>(coeff_info.y_blocks_wide) *
                                    coeff_info.y_blocks_high * DCTSIZE2,
                            "Twitter prepared luminance plane size mismatch");
                    for (const std::uint16_t q : prepared.coefficients.luminance_quantization) {
                        require(q >= 1U, "Twitter prepared luminance quantization entry is zero");
                    }
                    require(prepared.chroma.valid &&
                                prepared.chroma.data_precision == 8 &&
                                !prepared.chroma.ccir601_sampling &&
                                prepared.chroma.components[0].h_samp_factor == 2 &&
                                prepared.chroma.components[0].v_samp_factor == 2 &&
                                prepared.chroma.components[1].h_samp_factor == 1 &&
                                prepared.chroma.components[1].v_samp_factor == 1 &&
                                prepared.chroma.components[2].h_samp_factor == 1 &&
                                prepared.chroma.components[2].v_samp_factor == 1 &&
                                prepared.chroma.components[0].width_in_blocks == coeff_info.y_blocks_wide &&
                                prepared.chroma.components[0].height_in_blocks == coeff_info.y_blocks_high,
                            "Twitter prepared chroma frame parameters invalid");
                    require(prepared.chroma.cb.size() ==
                                static_cast<std::size_t>(prepared.chroma.components[1].width_in_blocks) *
                                    prepared.chroma.components[1].height_in_blocks * DCTSIZE2 &&
                            prepared.chroma.cr.size() ==
                                static_cast<std::size_t>(prepared.chroma.components[2].width_in_blocks) *
                                    prepared.chroma.components[2].height_in_blocks * DCTSIZE2,
                            "Twitter prepared chroma plane size mismatch");
                    for (const auto& comp : prepared.chroma.components) {
                        require(comp.quant_tbl_no >= 0 && comp.quant_tbl_no < 4 &&
                                    prepared.chroma.has_quant_table[static_cast<std::size_t>(comp.quant_tbl_no)],
                                "Twitter prepared chroma missing referenced quantization table");
                        for (const std::uint16_t q :
                             prepared.chroma.quant_tables[static_cast<std::size_t>(comp.quant_tbl_no)]) {
                            require(q >= 1U, "Twitter prepared chroma quantization entry is zero");
                        }
                    }
                    if (fast) {
                        require(prepared.coefficients.luminance == low_coeffs.luminance &&
                                    prepared.chroma.cb == low_chroma.cb &&
                                    prepared.chroma.cr == low_chroma.cr,
                                "fast path coefficients diverged from direct coefficient read");
                    }

                    // Inspect the final embedded JPEG for progression and verify
                    // extraction round-trips on every cover layout/quality/mode.
                    const std::size_t twitter_capacity = prepared.payload_capacity;
                    const std::size_t payload_len = std::min<std::size_t>(128U, twitter_capacity);
                    vBytes twitter_payload(payload_len);
                    for (std::size_t i = 0; i < payload_len; ++i) {
                        twitter_payload[i] = static_cast<Byte>((i * 41U) ^ 0x5aU);
                    }
                    const vBytes embedded_twitter = embedTwitterPayload(
                        std::move(prepared), key, twitter_payload);
                    const auto twitter_info = codec::inspectJpeg(embedded_twitter);
                    require(twitter_info.components == 3 &&
                                twitter_info.is_ycbcr &&
                                twitter_info.is_420 &&
                                twitter_info.progressive &&
                                twitter_info.width == 513 &&
                                twitter_info.height == 529 &&
                                twitter_info.estimated_quality == expected_carrier_quality,
                            "Twitter carrier profile changed");
                    const auto recovered_twitter = extractTwitterPayload(embedded_twitter, key);
                    require(recovered_twitter && *recovered_twitter == twitter_payload,
                            "Twitter embedded carrier round trip failed");

                    const auto reddit = prepareRedditCover(input);
                    const auto measured = measureRedditCover(input);
                    require(measured.payload_capacity == reddit.payload_capacity &&
                                measured.width == reddit.width && measured.height == reddit.height,
                            "Reddit measurement differs from transcode");
                    const auto info = codec::inspectJpeg(reddit.jpeg);
                    require(!info.progressive && info.is_420 && info.estimated_quality == 75,
                            "Reddit carrier profile changed");
                    std::cout << layout << ' ' << quality << ' ' << progressive << ' '
                              << hash(embedded_twitter) << ' ' << hash(reddit.jpeg) << ' '
                              << twitter_capacity << ' ' << reddit.payload_capacity << '\n';
                    vBytes damaged = input;
                    damaged.resize(damaged.size() - 2);
                    rejects([&] { (void)prepareTwitterCover(damaged); });
                    rejects([&] { (void)measureTwitterCover(damaged); });
                    rejects([&] { (void)prepareRedditCover(damaged); });
                    rejects([&] { (void)measureRedditCover(damaged); });
                }
            }
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
