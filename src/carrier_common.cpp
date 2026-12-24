#include "carrier_common.h"
#include "secret_memory.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <limits>
#include <stdexcept>
#include <string>
#include <utility>

namespace carrier_common {

namespace {

// Slicing-by-8 tables: tables[0] is the classic byte table; tables[k][i] is
// the CRC of byte i followed by k zero bytes, so eight table lookups advance
// the CRC by eight input bytes. 8 KiB, built at compile time. Measured on
// 5 MiB: 2.3 ms against 49 ms for the bit-at-a-time loop.
[[nodiscard]] consteval std::array<std::array<std::uint32_t, 256>, 8> makeCrc32Tables() {
    std::array<std::array<std::uint32_t, 256>, 8> tables{};
    for (std::uint32_t i = 0; i < 256; ++i) {
        std::uint32_t crc = i;
        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc >> 1U) ^ (0xedb88320U & (0U - (crc & 1U)));
        }
        tables[0][i] = crc;
    }
    for (std::size_t slice = 1; slice < tables.size(); ++slice) {
        for (std::size_t i = 0; i < 256; ++i) {
            const std::uint32_t previous = tables[slice - 1][i];
            tables[slice][i] = (previous >> 8U) ^ tables[0][previous & 0xffU];
        }
    }
    return tables;
}

constexpr auto CRC32_TABLES = makeCrc32Tables();

} // namespace

namespace {
std::atomic<SecretMemoryLockFailureHandler> secret_memory_lock_failure_handler{nullptr};
} // namespace

void setSecretMemoryLockFailureHandler(SecretMemoryLockFailureHandler handler) noexcept {
    secret_memory_lock_failure_handler.store(handler, std::memory_order_release);
}

void lockSecretMemory(const void* address, std::size_t length) noexcept {
    if (const int error = secret_memory_detail::lockSecretPages(address, length)) {
        if (const auto handler = secret_memory_lock_failure_handler.load(std::memory_order_acquire)) {
            handler(error);
        }
    }
}

KeyedIndexPrefix::KeyedIndexPrefix(std::uint64_t size, const CarrierPrf& prf, std::uint64_t domain)
    : size_(size), draws_(prf, domain) {
    if (size > std::numeric_limits<std::uint32_t>::max()) {
        throw std::runtime_error("Internal Error: keyed permutation domain exceeds 32 bits.");
    }
}

void KeyedIndexPrefix::store(std::uint32_t index, std::uint32_t value) {
    if ((used_ + 1U) * 2U > table_.size()) grow();
    const std::size_t mask = table_.size() - 1U;
    for (std::size_t slot = home(index);; slot = (slot + 1U) & mask) {
        if (table_[slot].index == index) {
            table_[slot].value = value;
            return;
        }
        if (table_[slot].index == kEmpty) {
            table_[slot] = Slot{index, value};
            ++used_;
            return;
        }
    }
}

// Doubles the table (open addressing, load at most 1/2). Positions the
// shuffle has fixed may linger as stale entries; they are never read.
void KeyedIndexPrefix::grow() {
    WipedVector<Slot> old = std::move(table_);
    const std::size_t capacity = old.empty() ? 64U : old.size() * 2U;
    table_.assign(capacity, Slot{kEmpty, 0});
    shift_ = 64U - static_cast<unsigned int>(std::countr_zero(capacity));
    used_ = 0;
    for (const Slot& entry : old) {
        if (entry.index != kEmpty && entry.index >= fixed_) store(entry.index, entry.value);
    }
}

// Switches to the dense form: the whole domain in shuffled-so-far order.
void KeyedIndexPrefix::materialise() {
    // Not zero-filled first: the loop writes every entry.
    DefaultInitWipedVector<std::uint32_t> items(static_cast<std::size_t>(size_));
    for (std::size_t position = 0; position < items.size(); ++position) {
        items[position] = static_cast<std::uint32_t>(position);
    }
    for (const Slot& entry : table_) {
        if (entry.index != kEmpty && entry.index >= fixed_) items[entry.index] = entry.value;
    }
    std::copy(items_.begin(), items_.end(), items.begin());
    items_ = std::move(items);
    WipedVector<Slot>{}.swap(table_);
    used_ = 0;
    dense_ = true;
}

std::uint32_t crc32(std::span<const std::uint8_t> data) noexcept {
    const auto& t = CRC32_TABLES;
    std::uint32_t crc = 0xffffffffU;
    const std::uint8_t* next = data.data();
    std::size_t left = data.size();
    for (; left >= 8; left -= 8, next += 8) {
        const std::uint32_t low = crc ^ loadLe32(next);
        const std::uint32_t high = loadLe32(next + 4);
        crc = t[7][low & 0xffU] ^ t[6][(low >> 8U) & 0xffU] ^
              t[5][(low >> 16U) & 0xffU] ^ t[4][low >> 24U] ^
              t[3][high & 0xffU] ^ t[2][(high >> 8U) & 0xffU] ^
              t[1][(high >> 16U) & 0xffU] ^ t[0][high >> 24U];
    }
    for (; left > 0; --left, ++next) {
        crc = (crc >> 8U) ^ t[0][(crc ^ *next) & 0xffU];
    }
    return ~crc;
}

void fail(std::string_view message) {
    throw std::runtime_error(std::string(message));
}

void failPrefixed(std::string_view prefix, std::string_view message) {
    std::string full;
    full.reserve(prefix.size() + message.size());
    full.append(prefix).append(message);
    throw std::runtime_error(full);
}

void failNamed(
    std::string_view prefix, std::string_view name, std::string_view suffix) {
    std::string message;
    message.reserve(prefix.size() + name.size() + suffix.size());
    message.append(prefix).append(name).append(suffix);
    throw std::runtime_error(message);
}

std::vector<std::uint8_t> makeCarrierHeader(
    const CarrierHeaderFormat& format,
    std::uint32_t payload_size,
    std::uint32_t payload_crc) {

    std::vector<std::uint8_t> header;
    header.reserve(CARRIER_HEADER_BYTES);
    header.insert(header.end(), format.magic.begin(), format.magic.end());
    header.insert(header.end(), format.parameters.begin(), format.parameters.end());
    appendU32Le(header, payload_size);
    appendU32Le(header, payload_crc);
    appendU32Le(header, crc32(header));
    return header;
}

std::optional<CarrierHeader> parseCarrierHeader(
    const CarrierHeaderFormat& format,
    std::span<const std::uint8_t> header) {

    if (header.size() != CARRIER_HEADER_BYTES) {
        failNamed("File Extraction Error: ", format.name, " carrier header has an invalid size.");
    }
    if (!std::ranges::equal(header.first(format.magic.size()), format.magic)) {
        return std::nullopt;
    }
    if (crc32(header.first(20)) != readU32Le(header, 20)) {
        failNamed("File Extraction Error: ", format.name, " carrier header failed its integrity check.");
    }
    if (!std::ranges::equal(header.subspan(8, 4), format.parameters)) {
        failNamed("File Extraction Error: Unsupported ", format.name, " carrier format.");
    }
    return CarrierHeader{
        .payload_size = readU32Le(header, 12),
        .payload_crc = readU32Le(header, 16),
    };
}

std::size_t envelopeSize(const EnvelopeFormat& format, std::size_t encrypted_size) {
    const std::size_t header_bytes = ENVELOPE_PREFIX_BYTES + format.kdf_metadata_bytes;
    if (encrypted_size > std::numeric_limits<std::size_t>::max() - header_bytes) {
        failNamed("File Size Error: ", format.name, " encrypted-envelope size overflow.");
    }
    return header_bytes + encrypted_size;
}

std::vector<std::uint8_t> makeEnvelope(
    const EnvelopeFormat& format,
    std::span<const std::uint8_t> kdf_metadata,
    std::span<const std::uint8_t> encrypted_data,
    bool is_compressed) {

    if (kdf_metadata.size() != format.kdf_metadata_bytes) {
        failNamed("Internal Error: ", format.name, " KDF metadata has an invalid size.");
    }
    if (encrypted_data.size() > std::numeric_limits<std::uint32_t>::max()) {
        failNamed("File Size Error: ", format.name, " encrypted payload exceeds its format limit.");
    }

    // Built at its final size and filled in place: 9..11 (reserved) stay zero.
    std::vector<std::uint8_t> envelope(envelopeSize(format, encrypted_data.size()), 0);
    std::ranges::copy(format.magic, envelope.begin());
    envelope[8] = is_compressed ? ENVELOPE_FLAG_COMPRESSED : 0;
    const auto encrypted_size = storeLe32(static_cast<std::uint32_t>(encrypted_data.size()));
    std::ranges::copy(encrypted_size, envelope.begin() + 12);
    const auto kdf_at = envelope.begin() + static_cast<std::ptrdiff_t>(ENVELOPE_PREFIX_BYTES);
    std::ranges::copy(kdf_metadata, kdf_at);
    std::ranges::copy(encrypted_data, kdf_at + static_cast<std::ptrdiff_t>(kdf_metadata.size()));
    return envelope;
}

std::optional<EncryptedEnvelope> parseEnvelope(
    const EnvelopeFormat& format,
    std::span<const std::uint8_t> payload) {

    if (payload.size() < format.magic.size() ||
        !std::ranges::equal(payload.first(format.magic.size()), format.magic)) {
        return std::nullopt;
    }
    const std::size_t header_bytes = ENVELOPE_PREFIX_BYTES + format.kdf_metadata_bytes;
    if (payload.size() < header_bytes) {
        failNamed("File Extraction Error: ", format.name, " embedded data is corrupt!");
    }

    const std::uint8_t flags = payload[8];
    if ((flags & static_cast<std::uint8_t>(~ENVELOPE_FLAG_COMPRESSED)) != 0 ||
        payload[9] != 0 || payload[10] != 0 || payload[11] != 0) {
        failNamed("File Extraction Error: ", format.name, " envelope contains unsupported flags.");
    }
    // Compared as the length after the header (payload.size() >= header_bytes
    // was checked above), so no sum can wrap even where size_t is 32 bits.
    if (payload.size() - header_bytes != readU32Le(payload, 12)) {
        failNamed("File Extraction Error: ", format.name, " embedded data is corrupt!");
    }

    return EncryptedEnvelope{
        .kdf_metadata = std::vector<std::uint8_t>(
            payload.begin() + static_cast<std::ptrdiff_t>(ENVELOPE_PREFIX_BYTES),
            payload.begin() + static_cast<std::ptrdiff_t>(header_bytes)),
        .encrypted_data = std::vector<std::uint8_t>(
            payload.begin() + static_cast<std::ptrdiff_t>(header_bytes), payload.end()),
        .is_compressed = (flags & ENVELOPE_FLAG_COMPRESSED) != 0,
    };
}

} // namespace carrier_common
