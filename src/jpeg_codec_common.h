#pragma once

// Shared libjpeg plumbing for reddit_steg.cpp, twitter_jpeg_codec.cpp, and jpeg_utils.cpp.
// Compiled into C++ CLI, web variant, and Rust port FFI (keep byte-identical).

#include "jpeg_header_info.h"
#include "jpeg_safety.h"

#include <algorithm>
#include <array>
#include <csetjmp>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

extern "C" {
#include <jpeglib.h>
#include <jerror.h>
}

namespace jpeg_codec {

inline constexpr std::array<std::uint8_t, DCTSIZE2> ZIGZAG_TO_NATURAL{
     0,  1,  8, 16,  9,  2,  3, 10,
    17, 24, 32, 25, 18, 11,  4,  5,
    12, 19, 26, 33, 40, 48, 41, 34,
    27, 20, 13,  6,  7, 14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36,
    29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46,
    53, 60, 61, 54, 47, 55, 62, 63,
};

template<class Visit>
[[nodiscard]] bool walkSegments(std::span<const std::uint8_t> jpeg, Visit&& visit) {
    const std::uint8_t* const data = jpeg.data();
    const std::size_t size = jpeg.size();
    if (size < 4U || data[0] != 0xFFU || data[1] != 0xD8U) return false;

    const auto isRestart = [](std::uint8_t m) noexcept { return m >= 0xD0U && m <= 0xD7U; };
    std::size_t pos = 2U;
    while (pos < size) {
        if (data[pos] != 0xFFU) return false;
        while (pos < size && data[pos] == 0xFFU) ++pos;
        if (pos >= size) return false;
        const std::uint8_t marker = data[pos++];
        if (marker == 0xD9U) return true;
        if (marker == 0x00U || marker == 0xD8U) return false;
        if (marker == 0x01U || isRestart(marker)) continue;

        if (size - pos < 2U) return false;
        const std::size_t length = (static_cast<std::size_t>(data[pos]) << 8U) | data[pos + 1U];
        if (length < 2U || length > size - pos) return false;
        if (!visit(marker, jpeg.subspan(pos + 2U, length - 2U))) return false;
        pos += length;
        if (marker != 0xDAU) continue;

        while (true) {
            if (pos >= size) return false;
            const void* const found = std::memchr(data + pos, 0xFF, size - pos);
            if (found == nullptr) return false;
            pos = static_cast<std::size_t>(static_cast<const std::uint8_t*>(found) - data);
            std::size_t next = pos + 1U;
            while (next < size && data[next] == 0xFFU) ++next;
            if (next >= size) return false;
            if (data[next] != 0x00U && !isRestart(data[next])) break;
            pos = next + 1U;
        }
    }
    return false;
}

using QuantValues = std::array<UINT16, DCTSIZE2>;

template<class Visit>
[[nodiscard]] bool forEachQuantTable(std::span<const std::uint8_t> payload, Visit&& visit) {
    if (payload.empty()) return false;
    while (!payload.empty()) {
        const unsigned int precision = payload[0] >> 4U;
        const std::size_t slot = payload[0] & 0x0FU;
        payload = payload.subspan(1);
        if (precision > 1U || slot >= NUM_QUANT_TBLS) return false;
        const std::size_t entry_bytes = precision + 1U;
        if (payload.size() < entry_bytes * DCTSIZE2) return false;
        QuantValues values{};
        for (std::size_t i = 0; i < DCTSIZE2; ++i) {
            const std::uint8_t* const entry = payload.data() + i * entry_bytes;
            values[ZIGZAG_TO_NATURAL[i]] = static_cast<UINT16>(
                precision == 0U ? entry[0] : (static_cast<unsigned int>(entry[0]) << 8U) | entry[1]);
        }
        payload = payload.subspan(entry_bytes * DCTSIZE2);
        if (!visit(slot, precision, values)) return false;
    }
    return true;
}

struct FrameComponents {
    std::size_t count{0};
    std::array<std::uint8_t, 4> id{};
    std::array<std::uint8_t, 4> table{};

    [[nodiscard]] bool read(std::span<const std::uint8_t> payload) noexcept {
        if (payload.size() < 6U) return false;
        const std::size_t declared = payload[5];
        if (declared == 0U || payload.size() != 6U + 3U * declared) return false;
        if (declared > id.size()) return true;
        count = declared;
        for (std::size_t c = 0; c < count; ++c) {
            id[c] = payload[6U + 3U * c];
            table[c] = payload[8U + 3U * c];
            if (std::find(id.begin(), id.begin() + static_cast<std::ptrdiff_t>(c), id[c]) !=
                id.begin() + static_cast<std::ptrdiff_t>(c)) {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] std::size_t indexOf(std::uint8_t component_id) const noexcept {
        std::size_t c = 0;
        while (c < count && id[c] != component_id) ++c;
        return c;
    }
};

[[nodiscard]] inline std::size_t scanComponentCount(std::span<const std::uint8_t> payload) noexcept {
    if (payload.empty()) return 0;
    const std::size_t count = payload[0];
    return count <= 4U && payload.size() == 4U + 2U * count ? count : 0;
}

struct ErrorManager {
    jpeg_error_mgr pub{};
    std::jmp_buf jump{};
    std::array<char, JMSG_LENGTH_MAX> message{};
    jpeg_safety::ProgressMonitor source_progress{jump};
    jpeg_safety::ProgressMonitor destination_progress{jump};

    void throwIfStopped() const {
        source_progress.throwIfStopped();
        destination_progress.throwIfStopped();
    }
};

extern "C" inline void errorExit(j_common_ptr common) {
    auto* error = reinterpret_cast<ErrorManager*>(common->err);
    (*common->err->format_message)(common, error->message.data());
    std::longjmp(error->jump, 1);
}

inline void install(ErrorManager& error) {
    jpeg_std_error(&error.pub);
    error.pub.error_exit = errorExit;
}

extern "C" inline void emitMessageRejectingWarnings(j_common_ptr common, int msg_level) {
    if (msg_level < 0) errorExit(common);
}

inline void rejectWarnings(ErrorManager& error) {
    error.pub.emit_message = emitMessageRejectingWarnings;
}

struct MemoryDestination;
struct DestinationHeader {
    jpeg_destination_mgr pub{};
    MemoryDestination* owner{nullptr};
};
static_assert(std::is_standard_layout_v<DestinationHeader> && offsetof(DestinationHeader, pub) == 0);

struct MemoryDestination {
    DestinationHeader header{};
    std::vector<std::uint8_t> buffer{};
    std::size_t size{0};
};

inline constexpr std::size_t INITIAL_OUTPUT_CAPACITY = 64 * 1024;

// Resize in a helper whose catch block exits before ERREXIT1 longjmps so the
// C++ runtime cleans up active exception state.
[[nodiscard]] inline bool tryResizeOutputBuffer(
    std::vector<std::uint8_t>& buffer,
    std::size_t size) noexcept {
    try {
        buffer.resize(size);
        return true;
    } catch (...) {
        return false;
    }
}

extern "C" inline void initOutput(j_compress_ptr codec) {
    auto* output = reinterpret_cast<DestinationHeader*>(codec->dest)->owner;
    if (output->buffer.empty() && !tryResizeOutputBuffer(output->buffer, INITIAL_OUTPUT_CAPACITY)) {
        ERREXIT1(codec, JERR_OUT_OF_MEMORY, 0);
    }
    output->size = 0;
    output->header.pub.next_output_byte = output->buffer.data();
    output->header.pub.free_in_buffer = output->buffer.size();
}

extern "C" inline boolean growOutput(j_compress_ptr codec) {
    auto* output = reinterpret_cast<DestinationHeader*>(codec->dest)->owner;
    const std::size_t current = output->buffer.size();
    const std::size_t factor = current < (std::size_t{4} << 20U) ? 4U : 2U;
    if (current > std::numeric_limits<std::size_t>::max() / factor ||
        !tryResizeOutputBuffer(output->buffer, current * factor)) {
        ERREXIT1(codec, JERR_OUT_OF_MEMORY, 0);
    }
    output->header.pub.next_output_byte = output->buffer.data() + current;
    output->header.pub.free_in_buffer = output->buffer.size() - current;
    return TRUE;
}

extern "C" inline void finishOutput(j_compress_ptr codec) {
    auto* output = reinterpret_cast<DestinationHeader*>(codec->dest)->owner;
    output->size = output->buffer.size() - output->header.pub.free_in_buffer;
}

struct CodecState {
    CodecState() = default;
    ~CodecState() noexcept { cleanup(); }
    CodecState(const CodecState&) = delete;
    CodecState& operator=(const CodecState&) = delete;

    jpeg_decompress_struct source{};
    jpeg_compress_struct destination{};
    MemoryDestination output{};
    bool source_created{false};
    bool destination_created{false};

    void cleanup() noexcept {
        if (destination_created) {
            jpeg_destroy_compress(&destination);
            destination_created = false;
        }
        if (source_created) {
            jpeg_destroy_decompress(&source);
            source_created = false;
        }
        std::vector<std::uint8_t>{}.swap(output.buffer);
        output.size = 0;
    }

    void openSource(ErrorManager& error, std::span<const std::uint8_t> input) {
        source.err = &error.pub;
        source_created = true;
        jpeg_create_decompress(&source);
        source.progress = &error.source_progress.pub;
        jpeg_mem_src(&source, const_cast<unsigned char*>(input.data()), static_cast<unsigned long>(input.size()));
    }

    void openDestination(ErrorManager& error) {
        destination.err = &error.pub;
        destination_created = true;
        jpeg_create_compress(&destination);
        destination.progress = &error.destination_progress.pub;
        output.header.owner = &output;
        output.header.pub.init_destination = initOutput;
        output.header.pub.empty_output_buffer = growOutput;
        output.header.pub.term_destination = finishOutput;
        destination.dest = &output.header.pub;
    }

    [[nodiscard]] std::vector<std::uint8_t> takeOutput() {
        if (output.buffer.empty() || output.size == 0) {
            throw std::runtime_error("Image Error: JPEG encoder produced no output.");
        }
        output.buffer.resize(output.size);
        output.size = 0;
        return std::move(output.buffer);
    }
};

[[noreturn]] inline void throwAfterLongjmp(
    const ErrorManager& error,
    CodecState& state,
    std::string_view message_prefix) {
    state.cleanup();
    error.throwIfStopped();
    std::string message(message_prefix);
    message += error.message.data();
    throw std::runtime_error(message);
}

inline void requireMemorySource(std::span<const std::uint8_t> input) {
    if (input.empty() || !std::in_range<unsigned long>(input.size())) {
        throw std::runtime_error("Image Error: JPEG input is empty or too large for the decoder.");
    }
}

[[nodiscard]] inline HeaderInfo headerInfo(const jpeg_decompress_struct& source) {
    const bool is_420 = source.num_components == 3 &&
        source.comp_info[0].h_samp_factor == 2 && source.comp_info[0].v_samp_factor == 2 &&
        source.comp_info[1].h_samp_factor == 1 && source.comp_info[1].v_samp_factor == 1 &&
        source.comp_info[2].h_samp_factor == 1 && source.comp_info[2].v_samp_factor == 1;
    return {
        source.image_width, source.image_height,
        source.num_components > 0 ? source.comp_info[0].width_in_blocks : 0,
        source.num_components > 0 ? source.comp_info[0].height_in_blocks : 0,
        source.num_components, source.progressive_mode != 0, is_420,
        source.jpeg_color_space == JCS_YCbCr,
    };
}

[[nodiscard]] inline const JQUANT_TBL* componentQuantTable(const jpeg_decompress_struct& source, int component) {
    if (component < 0 || component >= source.num_components) return nullptr;
    const int table_number = source.comp_info[component].quant_tbl_no;
    return (table_number >= 0 && table_number < NUM_QUANT_TBLS) ? source.quant_tbl_ptrs[table_number] : nullptr;
}

template<class ReadInfo>
[[nodiscard]] auto inspectHeader(std::span<const std::uint8_t> input, ReadInfo read_info) {
    throwIfSignalCancellationRequested();
    requireMemorySource(input);
    const auto error = std::make_unique<ErrorManager>();
    const auto state = std::make_unique<CodecState>();
    install(*error);
    if (setjmp(error->jump) != 0) throwAfterLongjmp(*error, *state, "JPEG error: ");
    state->openSource(*error, input);
    jpeg_read_header(&state->source, TRUE);
    const auto info = read_info(state->source);
    static_assert(std::is_trivially_copyable_v<decltype(info)>);
    return info;
}

inline void configure420(jpeg_compress_struct& destination) {
    destination.comp_info[0].h_samp_factor = 2;
    destination.comp_info[0].v_samp_factor = 2;
    destination.comp_info[1].h_samp_factor = 1;
    destination.comp_info[1].v_samp_factor = 1;
    destination.comp_info[2].h_samp_factor = 1;
    destination.comp_info[2].v_samp_factor = 1;
}

inline void scanRows(jpeg_decompress_struct& source, std::vector<JSAMPLE>& row,
                     jpeg_compress_struct* destination = nullptr) {
    const std::uint64_t row_size =
        static_cast<std::uint64_t>(source.output_width) * static_cast<std::uint64_t>(source.output_components);
    if (!std::in_range<std::size_t>(row_size)) throw std::runtime_error("Image Error: Decoded JPEG row is too large.");
    row.resize(static_cast<std::size_t>(row_size));
    while (source.output_scanline < source.output_height) {
        throwIfSignalCancellationRequested();
        JSAMPROW scanline = row.data();
        jpeg_read_scanlines(&source, &scanline, 1);
        if (destination != nullptr) jpeg_write_scanlines(destination, &scanline, 1);
    }
}

template<class Validate, class Configure>
[[nodiscard]] std::vector<std::uint8_t> transcodeRgb420(
    std::span<const std::uint8_t> input, Validate validate, Configure configure,
    std::string_view error_prefix, J_DCT_METHOD dct_method = JDCT_DEFAULT) {
    throwIfSignalCancellationRequested();
    requireMemorySource(input);
    const auto error = std::make_unique<ErrorManager>();
    const auto state = std::make_unique<CodecState>();
    const auto row = std::make_unique<std::vector<JSAMPLE>>();
    install(*error);
    rejectWarnings(*error);
    if (setjmp(error->jump) != 0) throwAfterLongjmp(*error, *state, error_prefix);
    state->openSource(*error, input);
    jpeg_read_header(&state->source, TRUE);
    validate(state->source);
    state->source.out_color_space = JCS_RGB;
    state->source.dct_method = dct_method;
    jpeg_start_decompress(&state->source);
    state->openDestination(*error);
    state->destination.image_width = state->source.output_width;
    state->destination.image_height = state->source.output_height;
    state->destination.input_components = 3;
    state->destination.in_color_space = JCS_RGB;
    jpeg_set_defaults(&state->destination);
    configure420(state->destination);
    configure(state->source, state->destination);
    jpeg_start_compress(&state->destination, TRUE);
    scanRows(state->source, *row, &state->destination);
    jpeg_finish_compress(&state->destination);
    jpeg_finish_decompress(&state->source);
    return state->takeOutput();
}

} // namespace jpeg_codec
