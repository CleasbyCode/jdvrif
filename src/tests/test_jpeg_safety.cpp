#include "jpeg_codec_common.h"
#include "jpeg_utils.h"
#include "reddit_steg.h"
#include "signal_utils.h"
#include "twitter_jpeg_codec.h"
#include "luminance_reference.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <new>
#include <span>
#include <stdexcept>
#include <string_view>
#include <sys/wait.h>
#include <unistd.h>

extern "C" {
#include <jpeglib.h>
}

namespace {
int live_codecs = 0;
bool cancel_at_decode = false;
// When set, report SIGINT to the libjpeg progress monitor as soon as the
// active encoder's write position has left the buffer it started in, i.e.
// once the destination has grown its output buffer.
bool cancel_after_growth = false;
j_compress_ptr active_encoder = nullptr;
std::uintptr_t first_buffer_begin = 0;
std::uintptr_t first_buffer_end = 0;

void noteEncoderStart(j_compress_ptr codec) {
    active_encoder = codec;
    first_buffer_begin = reinterpret_cast<std::uintptr_t>(codec->dest->next_output_byte);
    first_buffer_end = first_buffer_begin + codec->dest->free_in_buffer;
}

bool outputGrew() {
    if (active_encoder == nullptr) return false;
    const auto position = reinterpret_cast<std::uintptr_t>(active_encoder->dest->next_output_byte);
    return position < first_buffer_begin || position > first_buffer_end;
}

// Allocation failure after a stop: once the progress monitor has reported a
// cancellation, every operator new throws until the child catches the result,
// so building the error message before checking for the stop would surface
// std::bad_alloc instead of the cancellation.
bool fail_allocation_on_stop = false;
bool allocations_fail = false;

void armAllocationFailureIfStopped(int signal_number) noexcept {
    if (signal_number != 0 && fail_allocation_on_stop) allocations_fail = true;
}
}

void* operator new(std::size_t size) {
    if (allocations_fail) throw std::bad_alloc();
    if (void* block = std::malloc(size == 0 ? 1 : size)) return block;
    throw std::bad_alloc();
}
void operator delete(void* block) noexcept { std::free(block); }
void operator delete(void* block, std::size_t) noexcept { std::free(block); }

namespace {
}

// Observe ownership without allocator-dependent heap-size heuristics. Raising
// SIGINT at the C decode boundary deterministically exercises cancellation
// after the entry point's ordinary C++ cancellation check.
extern "C" {
void __real_jpeg_CreateDecompress(j_decompress_ptr, int, std::size_t);
void __real_jpeg_CreateCompress(j_compress_ptr, int, std::size_t);
void __real_jpeg_destroy_decompress(j_decompress_ptr);
void __real_jpeg_destroy_compress(j_compress_ptr);
jvirt_barray_ptr* __real_jpeg_read_coefficients(j_decompress_ptr);
boolean __real_jpeg_start_decompress(j_decompress_ptr);
void __real_jpeg_start_compress(j_compress_ptr, boolean);
void __real_jpeg_write_coefficients(j_compress_ptr, jvirt_barray_ptr*);
int __real__Z25pendingSignalCancellationv() noexcept;

void __wrap_jpeg_CreateDecompress(j_decompress_ptr codec, int version, std::size_t size) {
    ++live_codecs;
    __real_jpeg_CreateDecompress(codec, version, size);
}
void __wrap_jpeg_CreateCompress(j_compress_ptr codec, int version, std::size_t size) {
    ++live_codecs;
    __real_jpeg_CreateCompress(codec, version, size);
}
void __wrap_jpeg_destroy_decompress(j_decompress_ptr codec) {
    --live_codecs;
    __real_jpeg_destroy_decompress(codec);
}
void __wrap_jpeg_destroy_compress(j_compress_ptr codec) {
    --live_codecs;
    if (codec == active_encoder) active_encoder = nullptr;
    __real_jpeg_destroy_compress(codec);
}
jvirt_barray_ptr* __wrap_jpeg_read_coefficients(j_decompress_ptr codec) {
    if (cancel_at_decode) std::raise(SIGINT);
    return __real_jpeg_read_coefficients(codec);
}
boolean __wrap_jpeg_start_decompress(j_decompress_ptr codec) {
    if (cancel_at_decode) std::raise(SIGINT);
    return __real_jpeg_start_decompress(codec);
}
void __wrap_jpeg_start_compress(j_compress_ptr codec, boolean write_all_tables) {
    __real_jpeg_start_compress(codec, write_all_tables);
    noteEncoderStart(codec);
}
void __wrap_jpeg_write_coefficients(j_compress_ptr codec, jvirt_barray_ptr* arrays) {
    __real_jpeg_write_coefficients(codec, arrays);
    noteEncoderStart(codec);
}
// pendingSignalCancellation(), as called by the libjpeg progress monitor.
int __wrap__Z25pendingSignalCancellationv() noexcept {
    const int signal_number = cancel_after_growth && outputGrew()
        ? SIGINT : __real__Z25pendingSignalCancellationv();
    armAllocationFailureIfStopped(signal_number);
    return signal_number;
}
}

namespace {
void require(bool condition, std::string_view message) {
    if (!condition) throw std::runtime_error(std::string(message));
}

// Noise rows make the encoder outgrow its first output buffer within a few
// scanlines; flat rows would compress to almost nothing.
void fillRow(std::span<JSAMPLE> row, bool noise, std::uint32_t& seed) {
    for (JSAMPLE& sample : row) {
        seed = seed * 1664525U + 1013904223U;
        sample = noise ? static_cast<JSAMPLE>(seed >> 24) : JSAMPLE{128};
    }
}

vBytes makeProgressiveJpeg(bool grayscale = false, bool noise = false) {
    jpeg_compress_struct codec{};
    jpeg_error_mgr error{};
    codec.err = jpeg_std_error(&error);
    jpeg_create_compress(&codec);
    unsigned char* buffer = nullptr;
    unsigned long size = 0;
    jpeg_mem_dest(&codec, &buffer, &size);
    codec.image_width = 512;
    codec.image_height = 512;
    codec.input_components = grayscale ? 1 : 3;
    codec.in_color_space = grayscale ? JCS_GRAYSCALE : JCS_RGB;
    jpeg_set_defaults(&codec);
    jpeg_set_quality(&codec, 75, TRUE);
    jpeg_simple_progression(&codec);
    jpeg_start_compress(&codec, TRUE);
    std::array<JSAMPLE, 1536> row{};
    std::uint32_t seed = 1;
    while (codec.next_scanline < codec.image_height) {
        fillRow(row, noise, seed);
        JSAMPROW pointer = row.data();
        jpeg_write_scanlines(&codec, &pointer, 1);
    }
    jpeg_finish_compress(&codec);
    vBytes result(buffer, buffer + size);
    std::free(buffer);
    jpeg_destroy_compress(&codec);
    return result;
}

// A well-formed progressive JPEG with more scans than MAX_INPUT_SCANS: a DC
// pair and a pair for every AC coefficient, each coefficient in its own
// first and refinement scans. Unlike repeatLastScan's output it raises no
// libjpeg warning, so cover preparation (which refuses warnings) still
// reaches the scan limit.
vBytes makeManyScanJpeg(bool grayscale) {
    jpeg_compress_struct codec{};
    jpeg_error_mgr error{};
    codec.err = jpeg_std_error(&error);
    jpeg_create_compress(&codec);
    unsigned char* buffer = nullptr;
    unsigned long size = 0;
    jpeg_mem_dest(&codec, &buffer, &size);
    codec.image_width = 512;
    codec.image_height = 512;
    codec.input_components = grayscale ? 1 : 3;
    codec.in_color_space = grayscale ? JCS_GRAYSCALE : JCS_RGB;
    jpeg_set_defaults(&codec);
    jpeg_set_quality(&codec, 75, TRUE);
    std::vector<jpeg_scan_info> scans;
    jpeg_scan_info dc{};
    dc.comps_in_scan = codec.num_components;
    for (int component = 0; component < codec.num_components; ++component) {
        dc.component_index[component] = component;
    }
    dc.Al = 1;
    scans.push_back(dc);
    dc.Ah = 1;
    dc.Al = 0;
    scans.push_back(dc);
    for (int pass = 0; pass < 2; ++pass) {
        for (int component = 0; component < codec.num_components; ++component) {
            for (int coefficient = 1; coefficient < DCTSIZE2; ++coefficient) {
                jpeg_scan_info ac{};
                ac.comps_in_scan = 1;
                ac.component_index[0] = component;
                ac.Ss = coefficient;
                ac.Se = coefficient;
                ac.Ah = pass == 0 ? 0 : 1;
                ac.Al = pass == 0 ? 1 : 0;
                scans.push_back(ac);
            }
        }
    }
    codec.scan_info = scans.data();
    codec.num_scans = static_cast<int>(scans.size());
    jpeg_start_compress(&codec, TRUE);
    std::array<JSAMPLE, 1536> row{};
    std::uint32_t seed = 1;
    while (codec.next_scanline < codec.image_height) {
        fillRow(row, true, seed);
        JSAMPROW pointer = row.data();
        jpeg_write_scanlines(&codec, &pointer, 1);
    }
    jpeg_finish_compress(&codec);
    vBytes result(buffer, buffer + size);
    std::free(buffer);
    jpeg_destroy_compress(&codec);
    return result;
}

// A cover whose first scan holds only Cb and Cr, with luminance's DQT slot
// redefined (to all ones, Q100) after that scan and before Y's first: Y's
// latched table then agrees with the slot, and only the header's (Q75, the
// one its quality was judged by) differs.
vBytes makeLumaTableRedefinedBeforeLumaScan() {
    jpeg_compress_struct codec{};
    jpeg_error_mgr error{};
    codec.err = jpeg_std_error(&error);
    jpeg_create_compress(&codec);
    unsigned char* buffer = nullptr;
    unsigned long size = 0;
    jpeg_mem_dest(&codec, &buffer, &size);
    codec.image_width = 512;
    codec.image_height = 512;
    codec.input_components = 3;
    codec.in_color_space = JCS_RGB;
    jpeg_set_defaults(&codec);
    jpeg_set_quality(&codec, 75, TRUE);
    require(codec.comp_info[0].quant_tbl_no == 0 && codec.comp_info[1].quant_tbl_no == 1 &&
            codec.comp_info[2].quant_tbl_no == 1, "expected separate luma and chroma tables");
    std::vector<jpeg_scan_info> scans;
    jpeg_scan_info chroma_dc{};
    chroma_dc.comps_in_scan = 2;
    chroma_dc.component_index[0] = 1;
    chroma_dc.component_index[1] = 2;
    scans.push_back(chroma_dc);
    jpeg_scan_info luma_dc{};
    luma_dc.comps_in_scan = 1;
    scans.push_back(luma_dc);
    for (int component = 0; component < 3; ++component) {
        jpeg_scan_info ac{};
        ac.comps_in_scan = 1;
        ac.component_index[0] = component;
        ac.Ss = 1;
        ac.Se = 63;
        scans.push_back(ac);
    }
    codec.scan_info = scans.data();
    codec.num_scans = static_cast<int>(scans.size());
    jpeg_start_compress(&codec, TRUE);
    std::array<JSAMPLE, 1536> row{};
    std::uint32_t seed = 1;
    while (codec.next_scanline < codec.image_height) {
        fillRow(row, true, seed);
        JSAMPROW pointer = row.data();
        jpeg_write_scanlines(&codec, &pointer, 1);
    }
    jpeg_finish_compress(&codec);
    vBytes jpeg(buffer, buffer + size);
    std::free(buffer);
    jpeg_destroy_compress(&codec);

    // Splice the DQT in front of the second SOS (Y's DC scan). Marker bytes
    // inside entropy data are stuffed, so FF DA only starts a scan header.
    std::size_t scans_seen = 0;
    std::size_t second_scan = 0;
    for (std::size_t index = 0; index + 1 < jpeg.size(); ++index) {
        if (jpeg[index] == 0xff && jpeg[index + 1] == 0xda && ++scans_seen == 2) {
            second_scan = index;
            break;
        }
    }
    require(second_scan != 0, "bad test JPEG");
    vBytes dqt{0xff, 0xdb, 0x00, 0x43, 0x00};
    dqt.insert(dqt.end(), DCTSIZE2, Byte{1});
    jpeg.insert(jpeg.begin() + static_cast<std::ptrdiff_t>(second_scan), dqt.begin(), dqt.end());
    return jpeg;
}

vBytes decodeRgbPixels(std::span<const Byte> jpeg) {
    jpeg_decompress_struct codec{};
    jpeg_error_mgr error{};
    codec.err = jpeg_std_error(&error);
    jpeg_create_decompress(&codec);
    jpeg_mem_src(&codec, const_cast<unsigned char*>(jpeg.data()), static_cast<unsigned long>(jpeg.size()));
    jpeg_read_header(&codec, TRUE);
    codec.out_color_space = JCS_RGB;
    codec.dct_method = JDCT_ISLOW;
    jpeg_start_decompress(&codec);
    const std::size_t row_bytes = static_cast<std::size_t>(codec.output_width) * 3U;
    vBytes pixels(row_bytes * codec.output_height);
    while (codec.output_scanline < codec.output_height) {
        JSAMPROW row = pixels.data() + static_cast<std::size_t>(codec.output_scanline) * row_bytes;
        jpeg_read_scanlines(&codec, &row, 1);
    }
    jpeg_finish_decompress(&codec);
    jpeg_destroy_decompress(&codec);
    return pixels;
}

struct MultiScanFixture {
    vBytes original;
    vBytes moved_table;
    std::size_t dqt_start{};
    std::size_t dqt_end{};
    std::vector<std::size_t> sos_offsets;
};

// Builds a 512x512 multi-scan JPEG with disjoint luminance and chrominance
// scans and moves one component's DQT segment from the header to immediately
// before the first scan that uses it (target_slot == 1 moves chroma after Y
// scans; target_slot == 0 moves luma after a chroma-first scan).
MultiScanFixture makeMultiScanWithMovedQuantTable(bool subsampling_444, Byte target_slot) {
    jpeg_compress_struct codec{};
    jpeg_error_mgr error{};
    codec.err = jpeg_std_error(&error);
    jpeg_create_compress(&codec);
    unsigned char* buffer = nullptr;
    unsigned long size = 0;
    jpeg_mem_dest(&codec, &buffer, &size);
    codec.image_width = 512;
    codec.image_height = 512;
    codec.input_components = 3;
    codec.in_color_space = JCS_RGB;
    jpeg_set_defaults(&codec);
    if (subsampling_444) {
        codec.comp_info[0].h_samp_factor = 1;
        codec.comp_info[0].v_samp_factor = 1;
    }
    jpeg_set_quality(&codec, 75, TRUE);
    require(codec.comp_info[0].quant_tbl_no == 0 && codec.comp_info[1].quant_tbl_no == 1 &&
            codec.comp_info[2].quant_tbl_no == 1, "expected separate luma and chroma tables");

    std::vector<jpeg_scan_info> scans;
    if (target_slot == 1) {
        jpeg_scan_info y_dc{};
        y_dc.comps_in_scan = 1;
        y_dc.component_index[0] = 0;
        scans.push_back(y_dc);
        jpeg_scan_info y_ac{};
        y_ac.comps_in_scan = 1;
        y_ac.component_index[0] = 0;
        y_ac.Ss = 1;
        y_ac.Se = 63;
        scans.push_back(y_ac);
        jpeg_scan_info c_dc{};
        c_dc.comps_in_scan = 2;
        c_dc.component_index[0] = 1;
        c_dc.component_index[1] = 2;
        scans.push_back(c_dc);
        for (int comp : {1, 2}) {
            jpeg_scan_info c_ac{};
            c_ac.comps_in_scan = 1;
            c_ac.component_index[0] = comp;
            c_ac.Ss = 1;
            c_ac.Se = 63;
            scans.push_back(c_ac);
        }
    } else {
        jpeg_scan_info c_dc{};
        c_dc.comps_in_scan = 2;
        c_dc.component_index[0] = 1;
        c_dc.component_index[1] = 2;
        scans.push_back(c_dc);
        jpeg_scan_info y_dc{};
        y_dc.comps_in_scan = 1;
        y_dc.component_index[0] = 0;
        scans.push_back(y_dc);
        for (int comp : {0, 1, 2}) {
            jpeg_scan_info ac{};
            ac.comps_in_scan = 1;
            ac.component_index[0] = comp;
            ac.Ss = 1;
            ac.Se = 63;
            scans.push_back(ac);
        }
    }
    codec.scan_info = scans.data();
    codec.num_scans = static_cast<int>(scans.size());
    jpeg_start_compress(&codec, TRUE);
    std::array<JSAMPLE, 1536> row{};
    std::uint32_t seed = 9;
    while (codec.next_scanline < codec.image_height) {
        fillRow(row, true, seed);
        JSAMPROW pointer = row.data();
        jpeg_write_scanlines(&codec, &pointer, 1);
    }
    jpeg_finish_compress(&codec);
    MultiScanFixture out{};
    out.original.assign(buffer, buffer + size);
    std::free(buffer);
    jpeg_destroy_compress(&codec);

    std::size_t pos = 2;
    while (pos + 1 < out.original.size()) {
        if (out.original[pos] != 0xff) {
            ++pos;
            continue;
        }
        while (pos + 1 < out.original.size() && out.original[pos + 1] == 0xff) ++pos;
        const Byte marker = out.original[pos + 1];
        if (marker == 0x00 || marker == 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
            pos += 2;
            continue;
        }
        if (marker == 0xd9) break;
        const std::size_t length =
            (static_cast<std::size_t>(out.original[pos + 2]) << 8U) | out.original[pos + 3];
        if (marker == 0xdb && (out.original[pos + 4] & 0x0fU) == target_slot) {
            out.dqt_start = pos;
            out.dqt_end = pos + 2 + length;
        } else if (marker == 0xda) {
            out.sos_offsets.push_back(pos);
        }
        pos += 2 + length;
    }
    const std::size_t target_scan_index = target_slot == 1 ? 2U : 1U;
    require(out.dqt_end > out.dqt_start && out.sos_offsets.size() == 5U, "bad multi-scan fixture");
    const std::size_t insert_at = out.sos_offsets[target_scan_index];
    out.moved_table.insert(out.moved_table.end(),
        out.original.begin(), out.original.begin() + static_cast<std::ptrdiff_t>(out.dqt_start));
    out.moved_table.insert(out.moved_table.end(),
        out.original.begin() + static_cast<std::ptrdiff_t>(out.dqt_end),
        out.original.begin() + static_cast<std::ptrdiff_t>(insert_at));
    out.moved_table.insert(out.moved_table.end(),
        out.original.begin() + static_cast<std::ptrdiff_t>(out.dqt_start),
        out.original.begin() + static_cast<std::ptrdiff_t>(out.dqt_end));
    out.moved_table.insert(out.moved_table.end(),
        out.original.begin() + static_cast<std::ptrdiff_t>(insert_at),
        out.original.end());
    return out;
}

vBytes makeDqtSegment(Byte slot, Byte fill_value) {
    vBytes segment{0xff, 0xdb, 0x00, 0x43, slot};
    segment.insert(segment.end(), DCTSIZE2, fill_value);
    return segment;
}

vBytes repeatLastScan(std::span<const Byte> jpeg) {
    std::size_t last_scan = 0;
    for (std::size_t index = 0; index + 1 < jpeg.size(); ++index) {
        if (jpeg[index] == 0xff && jpeg[index + 1] == 0xda) last_scan = index;
    }
    require(last_scan != 0 && jpeg[jpeg.size() - 1] == 0xd9, "bad test JPEG");
    vBytes result(jpeg.begin(), jpeg.end() - 2);
    for (int repetition = 0; repetition < 600; ++repetition) {
        result.insert(result.end(), jpeg.begin() + static_cast<std::ptrdiff_t>(last_scan), jpeg.end() - 2);
    }
    result.insert(result.end(), {0xff, 0xd9});
    return result;
}

// `jpeg` with a minimal big-endian EXIF APP1 holding only an Orientation tag
// inserted after SOI.
vBytes withExifOrientation(std::span<const Byte> jpeg, Byte orientation) {
    const vBytes exif{
        0xff, 0xe1, 0x00, 0x22,
        'E', 'x', 'i', 'f', 0x00, 0x00,
        'M', 'M', 0x00, 0x2a, 0x00, 0x00, 0x00, 0x08,
        0x00, 0x01,
        0x01, 0x12, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, orientation, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00};
    vBytes result(jpeg.begin(), jpeg.begin() + 2);
    result.insert(result.end(), exif.begin(), exif.end());
    result.insert(result.end(), jpeg.begin() + 2, jpeg.end());
    return result;
}

template<class Function>
void expectRejection(Function&& action, std::string_view reason) {
    bool rejected = false;
    try {
        action();
    } catch (const std::runtime_error& error) {
        rejected = std::string_view(error.what()).find(reason) != std::string_view::npos;
        if (!rejected) std::cerr << "Unexpected rejection: " << error.what() << '\n';
    }
    require(rejected, "expected JPEG rejection was absent");
    require(live_codecs == 0, "JPEG codec leaked after rejection");
}

template<class Function>
void expectCancellation(Function&& action, bool after_output_growth = false,
                        bool fail_allocation_after_stop = false) {
    const pid_t child = fork();
    require(child >= 0, "fork failed");
    if (child == 0) {
        installProcessSignalHandlers();
        cancel_at_decode = !after_output_growth;
        cancel_after_growth = after_output_growth;
        fail_allocation_on_stop = fail_allocation_after_stop;
        try {
            action();
        } catch (const SignalCancellation& cancellation) {
            allocations_fail = false;
            std::_Exit(cancellation.signalNumber() == SIGINT && live_codecs == 0 ? 0 : 3);
        } catch (const std::bad_alloc&) {
            std::_Exit(7);
        } catch (...) {
            std::_Exit(4);
        }
        std::_Exit(5);
    }
    int status = 0;
    require(waitpid(child, &status, 0) == child, "waitpid failed");
    require(WIFEXITED(status) && WEXITSTATUS(status) == 0, "decode cancellation failed or leaked a codec");
}

// An encoder error after the output buffer has grown must release the
// current buffer exactly once. Starting a second compression mid-image is a
// libjpeg state error, raised through error_exit like any encoder failure.
void checkEncoderErrorAfterGrowth() {
    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    auto failed = std::make_unique<bool>(false);
    jpeg_codec::install(*error);
    if (setjmp(error->jump) != 0) {
        state->cleanup();
        *failed = true;
    } else {
        state->openDestination(*error);
        state->destination.image_width = 512;
        state->destination.image_height = 512;
        state->destination.input_components = 3;
        state->destination.in_color_space = JCS_RGB;
        jpeg_set_defaults(&state->destination);
        jpeg_start_compress(&state->destination, TRUE);
        std::array<JSAMPLE, 1536> row{};
        std::uint32_t seed = 7;
        for (int line = 0; line < 256; ++line) {
            fillRow(row, true, seed);
            JSAMPROW pointer = row.data();
            jpeg_write_scanlines(&state->destination, &pointer, 1);
        }
        require(outputGrew(), "test image did not grow the encoder's output buffer");
        jpeg_start_compress(&state->destination, TRUE);
    }
    require(*failed, "encoder state error was not reported");
    require(live_codecs == 0, "JPEG codec leaked after an encoder error");
}
}

int main() {
    try {
        namespace codec = twitter_steg_internal;
        const vBytes image = makeProgressiveJpeg();
        const vBytes grayscale = makeProgressiveJpeg(true);
        (void)codec::readCoefficients(image);
        codec::PreparedChromaPlanes chroma{};
        const auto coeffs_with_chroma = codec::readCoefficients(image, true, &chroma);
        require(chroma.valid, "readCoefficients did not capture chroma planes");
        require(codec::decodeLuminance(image).size() == 512U * 512U, "normal progressive decode failed");
        (void)codec::prepareProgressiveSourceQuality(grayscale);
        (void)prepareRedditCover(image);
        {
            const auto validated = prevalidateDefaultCover(image);
            const auto cover = transformPrevalidatedDefaultCover(image, validated, true);
            require(cover.info().progressive, "default cover lost progressive encoding");
        }
        {
            const vBytes from_planes = codec::writeProgressiveFromPlanesReleasing(
                coeffs_with_chroma.info,
                std::vector<std::int16_t>(coeffs_with_chroma.luminance),
                codec::PreparedChromaPlanes(chroma));
            require(codec::inspectJpeg(from_planes).progressive,
                    "writeProgressiveFromPlanesReleasing output is not progressive");
        }
        require(live_codecs == 0, "normal JPEG processing leaked a codec");

        // A luminance table redefined before Y's first scan: the cover is
        // refused, and outside cover use the reported quality is the one
        // the coefficients were quantized by, not the header's.
        {
            namespace codec = twitter_steg_internal;
            const vBytes redefined = makeLumaTableRedefinedBeforeLumaScan();
            expectRejection([&] { (void)codec::readCoefficients(redefined, true); },
                            "redefines a quantization table");
            const auto extracted = codec::readCoefficients(redefined);
            require(extracted.luminance_quantization[0] == 1 && extracted.info.estimated_quality == 100,
                    "quality not taken from the table the coefficients use");
            require(codec::readCoefficients(image, true).info.estimated_quality == 75,
                    "an ordinary cover's quality changed");
        }

        // Valid multi-scan JPEGs with a quantization table first defined
        // immediately before the first scan that uses it (both 4:2:0 fast path
        // and 4:4:4 pixel-transcode fallback, and both late chroma and late
        // luma) must be accepted with identical pixels and coefficients, while
        // missing-at-use, zero-entry, and post-use/oscillating redefinitions
        // are still rejected.
        {
            namespace codec = twitter_steg_internal;
            const auto chroma_420 = makeMultiScanWithMovedQuantTable(/*subsampling_444=*/false, 1);
            require(decodeRgbPixels(chroma_420.original) == decodeRgbPixels(chroma_420.moved_table),
                    "4:2:0 late-chroma fixture decoded to different RGB pixels");
            require(!normalizeCarrierCover(chroma_420.moved_table),
                    "4:2:0 late-chroma cover did not take normalization fast path");
            const auto orig_coeffs = codec::readCoefficients(chroma_420.original, true);
            codec::PreparedChromaPlanes late_chroma_planes{};
            const auto moved_coeffs =
                codec::readCoefficients(chroma_420.moved_table, true, &late_chroma_planes);
            require(late_chroma_planes.valid &&
                    moved_coeffs.info.estimated_quality == orig_coeffs.info.estimated_quality &&
                    moved_coeffs.luminance_quantization == orig_coeffs.luminance_quantization &&
                    moved_coeffs.luminance == orig_coeffs.luminance,
                    "4:2:0 late-chroma readCoefficients differed from original");
            codec::CoefficientImage prep_coeffs{};
            codec::ImageInfo prep_info{};
            codec::PreparedChromaPlanes prep_chroma{};
            const auto replacement = codec::prepareCarrierSourceQuality(
                chroma_420.moved_table, &prep_coeffs, &prep_info, &prep_chroma, false);
            require(!replacement &&
                    prep_info.estimated_quality == orig_coeffs.info.estimated_quality &&
                    prep_coeffs.luminance == orig_coeffs.luminance &&
                    prep_chroma.valid,
                    "4:2:0 late-chroma cover did not stay on coefficient fast path");
            const vBytes rewritten = codec::writeProgressiveFromPlanesReleasing(
                prep_coeffs.info,
                std::vector<std::int16_t>(prep_coeffs.luminance),
                codec::PreparedChromaPlanes(prep_chroma));
            require(decodeRgbPixels(rewritten) == decodeRgbPixels(chroma_420.original),
                    "rewritten 4:2:0 late-chroma carrier changed pixels");

            // 4:4:4 multi-scan JPEG with late chroma DQT exercises the
            // pixel-transcode fallback (`transcodeSourceQuality420`).
            const auto chroma_444 = makeMultiScanWithMovedQuantTable(/*subsampling_444=*/true, 1);
            require(decodeRgbPixels(chroma_444.original) == decodeRgbPixels(chroma_444.moved_table),
                    "4:4:4 late-chroma fixture decoded to different RGB pixels");
            codec::ImageInfo orig_444_info{};
            codec::ImageInfo moved_444_info{};
            const vBytes orig_444_prep =
                codec::prepareProgressiveSourceQuality(chroma_444.original, nullptr, &orig_444_info);
            const vBytes moved_444_prep =
                codec::prepareProgressiveSourceQuality(chroma_444.moved_table, nullptr, &moved_444_info);
            require(orig_444_info.estimated_quality == 75 &&
                    moved_444_info.estimated_quality == 75 &&
                    orig_444_prep == moved_444_prep,
                    "4:4:4 late-chroma pixel-transcode output differed from original");

            // Symmetric case: late luminance DQT placed immediately before Y's
            // first scan (after a chroma-only Scan 0).
            const auto luma_420 = makeMultiScanWithMovedQuantTable(/*subsampling_444=*/false, 0);
            require(decodeRgbPixels(luma_420.original) == decodeRgbPixels(luma_420.moved_table),
                    "4:2:0 late-luma fixture decoded to different RGB pixels");
            const auto orig_luma_coeffs = codec::readCoefficients(luma_420.original, true);
            codec::CoefficientImage late_luma_prep{};
            codec::ImageInfo late_luma_info{};
            const auto late_luma_rep = codec::prepareCarrierSourceQuality(
                luma_420.moved_table, &late_luma_prep, &late_luma_info, nullptr, false);
            require(!late_luma_rep &&
                    late_luma_info.estimated_quality == 75 &&
                    late_luma_prep.luminance == orig_luma_coeffs.luminance,
                    "4:2:0 late-luma cover failed fast-path preparation");

            // Negative 1: chroma DQT placed *after* the first chroma scan (missing at use).
            const std::size_t after_first_chroma_sos = chroma_420.sos_offsets[3];
            vBytes after_use;
            after_use.insert(after_use.end(), chroma_420.original.begin(),
                chroma_420.original.begin() + static_cast<std::ptrdiff_t>(chroma_420.dqt_start));
            after_use.insert(after_use.end(),
                chroma_420.original.begin() + static_cast<std::ptrdiff_t>(chroma_420.dqt_end),
                chroma_420.original.begin() + static_cast<std::ptrdiff_t>(after_first_chroma_sos));
            after_use.insert(after_use.end(),
                chroma_420.original.begin() + static_cast<std::ptrdiff_t>(chroma_420.dqt_start),
                chroma_420.original.begin() + static_cast<std::ptrdiff_t>(chroma_420.dqt_end));
            after_use.insert(after_use.end(),
                chroma_420.original.begin() + static_cast<std::ptrdiff_t>(after_first_chroma_sos),
                chroma_420.original.end());
            expectRejection([&] { (void)codec::prepareProgressiveSourceQuality(after_use); },
                            "no quantization table");

            // Negative 2: late chroma DQT defined before first chroma scan, then
            // redefined before the next chroma scan.
            const vBytes alt_dqt = makeDqtSegment(1, 2);
            const std::size_t fourth_scan_in_moved = chroma_420.sos_offsets[3];
            vBytes late_redefined = chroma_420.moved_table;
            late_redefined.insert(
                late_redefined.begin() + static_cast<std::ptrdiff_t>(fourth_scan_in_moved),
                alt_dqt.begin(), alt_dqt.end());
            expectRejection([&] { (void)codec::prepareProgressiveSourceQuality(late_redefined); },
                            "redefines a quantization table");
            expectRejection([&] { (void)codec::readCoefficients(late_redefined, true); },
                            "redefines a quantization table");

            // Negative 3: oscillating TableA -> TableB -> TableA (final slot
            // matches latched TableA, but slot 1 was redefined mid-stream).
            vBytes oscillating = late_redefined;
            oscillating.insert(
                oscillating.end() - 2,
                chroma_420.original.begin() + static_cast<std::ptrdiff_t>(chroma_420.dqt_start),
                chroma_420.original.begin() + static_cast<std::ptrdiff_t>(chroma_420.dqt_end));
            expectRejection([&] { (void)codec::prepareProgressiveSourceQuality(oscillating); },
                            "redefines a quantization table");

            // Negative 4: late chroma DQT containing a zero entry (Qk == 0).
            vBytes late_zero = chroma_420.moved_table;
            const std::size_t moved_dqt_pos =
                chroma_420.sos_offsets[2] - (chroma_420.dqt_end - chroma_420.dqt_start);
            require(late_zero[moved_dqt_pos] == 0xff && late_zero[moved_dqt_pos + 1] == 0xdb,
                    "failed to locate moved chroma DQT");
            late_zero[moved_dqt_pos + 5 + 63] = 0;
            expectRejection([&] { (void)codec::prepareProgressiveSourceQuality(late_zero); },
                            "has a zero entry");
            expectRejection([&] { (void)codec::readCoefficients(late_zero, true); },
                            "has a zero entry");

            // Negative 5: 4:4:4 late chroma DQT redefined after use (fallback path).
            vBytes late_444_redefined = chroma_444.moved_table;
            late_444_redefined.insert(
                late_444_redefined.begin() + static_cast<std::ptrdiff_t>(chroma_444.sos_offsets[3]),
                alt_dqt.begin(), alt_dqt.end());
            expectRejection([&] { (void)codec::prepareProgressiveSourceQuality(late_444_redefined); },
                            "redefines a quantization table");
        }

        const vBytes excessive_scans = repeatLastScan(image);
        expectRejection([&] { (void)codec::readCoefficients(excessive_scans); }, "scan");
        expectRejection([&] { (void)codec::decodeLuminance(excessive_scans); }, "scan");
        // Cover preparation refuses libjpeg warnings, which repeatLastScan's
        // output raises before its 101st scan; these covers are well formed.
        const vBytes many_scans = makeManyScanJpeg(false);
        const vBytes many_scans_grayscale = makeManyScanJpeg(true);
        expectRejection([&] { (void)codec::prepareProgressiveSourceQuality(many_scans); }, "scan");
        expectRejection([&] { (void)codec::prepareProgressiveSourceQuality(many_scans_grayscale); }, "scan");
        expectRejection([&] { (void)prepareRedditCover(many_scans); }, "scan");

        // A truncated cover is refused when a carrier prepares it, as
        // tjTransform refuses it on the normalizing path, though the lenient
        // recovery reader decodes what is there.
        const vBytes truncated(image.begin(), image.end() - 600);
        const vBytes truncated_header(image.begin(), image.begin() + 40);
        (void)codec::readCoefficients(truncated);
        expectRejection([&] { (void)codec::prepareProgressiveSourceQuality(truncated); }, "Premature end");
        expectRejection([&] { (void)prepareRedditCover(truncated); }, "Premature end");
        expectRejection([&] { (void)prevalidateDefaultCover(excessive_scans); }, "scan");

        // The carriers' no-normalization fast path: only a cover that needs no
        // transform (no EXIF orientation, or orientation 1) skips the
        // transform. All carrier covers still pass the shared input checks.
        require(!normalizeCarrierCover(image), "plain cover did not take the fast path");
        require(!normalizeCarrierCover(withExifOrientation(image, 1)), "orientation 1 did not take the fast path");
        for (const Byte orientation : {Byte{2}, Byte{3}, Byte{6}, Byte{7}, Byte{8}}) {
            const auto normalized = normalizeCarrierCover(withExifOrientation(image, orientation));
            require(normalized && normalized->info().orientation_applied,
                    "a cover needing an orientation transform took the fast path");
        }
        // Verify pixel placement for orientation 6 (90 CW) vs 8 (270 CW) so swapped left/right fails.
        {
            constexpr std::array<Byte, 3> RED{235, 30, 30}, GREEN{30, 220, 40},
                                          BLUE{30, 60, 235}, YELLOW{235, 225, 30};
            jpeg_compress_struct cinfo{};
            jpeg_error_mgr jerr{};
            cinfo.err = jpeg_std_error(&jerr);
            jpeg_create_compress(&cinfo);
            unsigned char* buf = nullptr;
            unsigned long sz = 0;
            jpeg_mem_dest(&cinfo, &buf, &sz);
            cinfo.image_width = 640;
            cinfo.image_height = 480;
            cinfo.input_components = 3;
            cinfo.in_color_space = JCS_RGB;
            jpeg_set_defaults(&cinfo);
            cinfo.comp_info[0].h_samp_factor = 1;
            cinfo.comp_info[0].v_samp_factor = 1;
            jpeg_set_quality(&cinfo, 95, TRUE);
            jpeg_start_compress(&cinfo, TRUE);
            std::vector<JSAMPLE> row(640U * 3U);
            for (std::uint32_t y = 0; y < 480; ++y) {
                const bool top = y < 240;
                for (std::uint32_t x = 0; x < 640; ++x) {
                    const auto& c = top ? (x < 320 ? RED : GREEN) : (x < 320 ? BLUE : YELLOW);
                    row[x * 3U] = c[0]; row[x * 3U + 1U] = c[1]; row[x * 3U + 2U] = c[2];
                }
                JSAMPROW ptr = row.data();
                jpeg_write_scanlines(&cinfo, &ptr, 1);
            }
            jpeg_finish_compress(&cinfo);
            const vBytes quads_src(buf, buf + sz);
            std::free(buf);
            jpeg_destroy_compress(&cinfo);

            for (const auto& [tag, exp_tl, exp_tr] : std::array<std::tuple<Byte, std::array<Byte, 3>, std::array<Byte, 3>>, 2>{{
                     {6, BLUE, RED},     // 90 CW: old BL -> TL, old TL -> TR
                     {8, GREEN, YELLOW}, // 270 CW: old TR -> TL, old BR -> TR
                 }}) {
                const auto opt = normalizeCarrierCover(withExifOrientation(quads_src, tag));
                require(opt && opt->info().width == 480 && opt->info().height == 640,
                        "rotated cover dimensions mismatch");
                vBytes rebuilt{0xff, 0xd8};
                const auto body = opt->view();
                rebuilt.insert(rebuilt.end(), body.begin(), body.end());
                jpeg_decompress_struct dinfo{};
                jpeg_error_mgr derr{};
                dinfo.err = jpeg_std_error(&derr);
                jpeg_create_decompress(&dinfo);
                jpeg_mem_src(&dinfo, rebuilt.data(), rebuilt.size());
                jpeg_read_header(&dinfo, TRUE);
                dinfo.out_color_space = JCS_RGB;
                jpeg_start_decompress(&dinfo);
                std::vector<JSAMPLE> drow(static_cast<std::size_t>(dinfo.output_width) * 3U);
                std::array<Byte, 3> got_tl{}, got_tr{};
                while (dinfo.output_scanline < dinfo.output_height) {
                    const JDIMENSION y = dinfo.output_scanline;
                    JSAMPROW ptr = drow.data();
                    jpeg_read_scanlines(&dinfo, &ptr, 1);
                    if (y == 160) {
                        got_tl = {drow[120U * 3U], drow[120U * 3U + 1U], drow[120U * 3U + 2U]};
                        got_tr = {drow[360U * 3U], drow[360U * 3U + 1U], drow[360U * 3U + 2U]};
                    }
                }
                jpeg_finish_decompress(&dinfo);
                jpeg_destroy_decompress(&dinfo);
                for (std::size_t ch = 0; ch < 3; ++ch) {
                    require(std::abs(static_cast<int>(got_tl[ch]) - static_cast<int>(exp_tl[ch])) <= 20 &&
                            std::abs(static_cast<int>(got_tr[ch]) - static_cast<int>(exp_tr[ch])) <= 20,
                            "rotated cover pixels landed in the wrong corner");
                }
            }
        }
        expectRejection([&] { (void)normalizeCarrierCover(many_scans); }, "scan");
        expectRejection([&] { (void)normalizeCarrierCover(truncated_header); }, "header");

        vBytes oversize = image;
        bool found_frame = false;
        for (std::size_t index = 0; index + 8 < oversize.size(); ++index) {
            if (oversize[index] == 0xff && oversize[index + 1] == 0xc2) {
                oversize[index + 7] = 0x10;
                oversize[index + 8] = 0x01; // 4097 pixels, rejected after allocation.
                found_frame = true;
                break;
            }
        }
        require(found_frame, "test JPEG has no progressive frame");
        for (int attempt = 0; attempt < 100; ++attempt) {
            expectRejection([&] { (void)codec::inspectJpeg(oversize); }, "dimensions");
            expectRejection([&] { (void)codec::decodeLuminance(oversize); }, "dimensions");
            expectRejection([&] { (void)codec::readCoefficients(oversize); }, "dimensions");
        }
        {
            // Direct validation checks for the production planes writer.
            expectRejection([&] {
                (void)codec::writeProgressiveFromPlanesReleasing(
                    coeffs_with_chroma.info, {}, codec::PreparedChromaPlanes(chroma));
            }, "coefficient-count mismatch");
            codec::ImageInfo oversized_info = coeffs_with_chroma.info;
            oversized_info.width = 4097;
            expectRejection([&] {
                (void)codec::writeProgressiveFromPlanesReleasing(
                    oversized_info,
                    std::vector<std::int16_t>(coeffs_with_chroma.luminance),
                    codec::PreparedChromaPlanes(chroma));
            }, "dimensions");
            codec::PreparedChromaPlanes bad_precision = chroma;
            bad_precision.data_precision = 12;
            expectRejection([&] {
                (void)codec::writeProgressiveFromPlanesReleasing(
                    coeffs_with_chroma.info,
                    std::vector<std::int16_t>(coeffs_with_chroma.luminance),
                    std::move(bad_precision));
            }, "sample precision");
            codec::PreparedChromaPlanes missing_quant = chroma;
            missing_quant.has_quant_table[static_cast<std::size_t>(missing_quant.components[0].quant_tbl_no)] = false;
            expectRejection([&] {
                (void)codec::writeProgressiveFromPlanesReleasing(
                    coeffs_with_chroma.info,
                    std::vector<std::int16_t>(coeffs_with_chroma.luminance),
                    std::move(missing_quant));
            }, "quantization table");
            codec::PreparedChromaPlanes zero_quant = chroma;
            zero_quant.quant_tables[static_cast<std::size_t>(zero_quant.components[0].quant_tbl_no)][0] = 0;
            expectRejection([&] {
                (void)codec::writeProgressiveFromPlanesReleasing(
                    coeffs_with_chroma.info,
                    std::vector<std::int16_t>(coeffs_with_chroma.luminance),
                    std::move(zero_quant));
            }, "quantization table");
            codec::PreparedChromaPlanes bad_sampling = chroma;
            bad_sampling.components[0].h_samp_factor = MAX_SAMP_FACTOR + 1;
            expectRejection([&] {
                (void)codec::writeProgressiveFromPlanesReleasing(
                    coeffs_with_chroma.info,
                    std::vector<std::int16_t>(coeffs_with_chroma.luminance),
                    std::move(bad_sampling));
            }, "coefficient-count mismatch");
        }

        // A fake 400x400 SOF placed after SOI must not stand in for the real
        // frame when the size limits are checked. libjpeg skips the bare one
        // as junk and decodes the real frame, here widened past the 4096 cap.
        constexpr std::array<Byte, 18> fake_sof{
            0xc0, 0x00, 0x11, 0x08, 0x01, 0x90, 0x01, 0x90, 0x03,
            0x01, 0x22, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01};
        vBytes wide = oversize;
        for (std::size_t index = 0; index + 8 < wide.size(); ++index) {
            if (wide[index] == 0xff && wide[index + 1] == 0xc2) {
                wide[index + 7] = 0x13;
                wide[index + 8] = 0x88; // 5000 pixels wide.
                break;
            }
        }
        expectRejection([&] { (void)prevalidateDefaultCover(wide); }, "exceed");
        vBytes bare_fake = wide;
        bare_fake.insert(bare_fake.begin() + 2, fake_sof.begin(), fake_sof.end());
        expectRejection([&] { (void)prevalidateDefaultCover(bare_fake); }, "header");
        vBytes framed_fake = image;
        framed_fake.insert(framed_fake.begin() + 2, fake_sof.begin(), fake_sof.end());
        framed_fake.insert(framed_fake.begin() + 2, Byte{0xff});
        expectRejection([&] { (void)prevalidateDefaultCover(framed_fake); }, "header");

        expectCancellation([&] { (void)codec::readCoefficients(image); });
        expectCancellation([&] { (void)codec::decodeLuminance(image); });
        expectCancellation([&] { (void)codec::prepareProgressiveSourceQuality(grayscale); });
        expectCancellation([&] { (void)prepareRedditCover(image); });

        // Cancel each encoder after its output buffer has grown: the baseline
        // Reddit transcode, and the Twitter pixel and coefficient writers,
        // which emit everything inside jpeg_finish_compress.
        const vBytes noisy = makeProgressiveJpeg(false, true);
        const vBytes noisy_grayscale = makeProgressiveJpeg(true, true);
        codec::PreparedChromaPlanes noisy_chroma{};
        const auto noisy_coeffs_chroma = codec::readCoefficients(noisy, false, &noisy_chroma);
        require(noisy_chroma.valid, "noisy readCoefficients did not capture chroma planes");
        expectCancellation([&] { (void)prepareRedditCover(noisy); }, true);
        expectCancellation([&] { (void)codec::prepareProgressiveSourceQuality(noisy_grayscale); }, true);
        expectCancellation([&] {
            (void)codec::writeProgressiveFromPlanesReleasing(
                noisy_coeffs_chroma.info,
                std::vector<std::int16_t>(noisy_coeffs_chroma.luminance),
                codec::PreparedChromaPlanes(noisy_chroma));
        }, true);
        // The same stops with every allocation after the stop failing.
        expectCancellation([&] { (void)codec::readCoefficients(image); }, false, true);
        expectCancellation([&] { (void)prepareRedditCover(noisy); }, true, true);
        expectCancellation([&] {
            (void)codec::writeProgressiveFromPlanesReleasing(
                noisy_coeffs_chroma.info,
                std::vector<std::int16_t>(noisy_coeffs_chroma.luminance),
                codec::PreparedChromaPlanes(noisy_chroma));
        }, true, true);
        checkEncoderErrorAfterGrowth();
        std::cout << "JPEG scan limits, cancellation, and exception cleanup tests passed\n";
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
