//
// Aspia Project
// Copyright (C) 2016-2026 Dmitry Chapyshev <dmitry@aspia.ru>
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
//

#include "client/storage/secret_slot_format.h"

#include <cstring>

namespace secret_slot {

namespace {

// The marker is not written in full anywhere in the code: the slot has to be the only place of the
// image where it is found, otherwise a tool that patches could not tell the slot from a copy. The
// two parts are not the marker alone, and they are not stored next to each other.
const char kMarkerHead[] = "ASPIA_SEC";
const char kMarkerTail[] = "RET_SLOT_";

static_assert(sizeof(kMarkerHead) - 1 + sizeof(kMarkerTail) - 1 == kMarkerSize,
              "The parts do not make the marker");

//--------------------------------------------------------------------------------------------------
bool markerAt(const uint8_t* data)
{
    constexpr size_t head = sizeof(kMarkerHead) - 1;
    constexpr size_t tail = sizeof(kMarkerTail) - 1;

    return memcmp(data, kMarkerHead, head) == 0 && memcmp(data + head, kMarkerTail, tail) == 0;
}

//--------------------------------------------------------------------------------------------------
bool isZero(const uint8_t* data, size_t size)
{
    uint8_t any = 0;
    for (size_t i = 0; i < size; ++i)
        any |= data[i];

    return any == 0;
}

//--------------------------------------------------------------------------------------------------
// Well-formed UTF-8 in the strict sense: no overlong forms, no surrogates, nothing above U+10FFFF, and
// no control characters (U+0000..U+001F, U+007F, U+0080..U+009F).
bool isGoodText(const uint8_t* text, size_t size)
{
    size_t i = 0;
    while (i < size)
    {
        const uint8_t c = text[i];

        if (c < 0x20 || c == 0x7F)
            return false;

        if (c < 0x80)
        {
            ++i;
            continue;
        }

        size_t extra;
        uint32_t code;
        uint32_t minimum;

        if ((c & 0xE0) == 0xC0)
        {
            extra = 1;
            code = c & 0x1F;
            minimum = 0x80;
        }
        else if ((c & 0xF0) == 0xE0)
        {
            extra = 2;
            code = c & 0x0F;
            minimum = 0x800;
        }
        else if ((c & 0xF8) == 0xF0)
        {
            extra = 3;
            code = c & 0x07;
            minimum = 0x10000;
        }
        else
        {
            return false;
        }

        // The continuation bytes must be inside the text.
        if (i + extra >= size)
            return false;

        for (size_t k = 1; k <= extra; ++k)
        {
            const uint8_t next = text[i + k];
            if ((next & 0xC0) != 0x80)
                return false;

            code = (code << 6) | (next & 0x3F);
        }

        if (code < minimum || code > 0x10FFFF || (code >= 0xD800 && code <= 0xDFFF) ||
            (code >= 0x80 && code <= 0x9F))
        {
            return false;
        }

        i += extra + 1;
    }

    return true;
}

//--------------------------------------------------------------------------------------------------
bool containsMarker(const uint8_t* text, size_t size)
{
    if (size < kMarkerSize)
        return false;

    for (size_t i = 0; i + kMarkerSize <= size; ++i)
    {
        if (markerAt(text + i))
            return true;
    }

    return false;
}

//--------------------------------------------------------------------------------------------------
void writeLe16(uint8_t* to, uint32_t value)
{
    to[0] = static_cast<uint8_t>(value & 0xFF);
    to[1] = static_cast<uint8_t>((value >> 8) & 0xFF);
}

//--------------------------------------------------------------------------------------------------
void writeLe32(uint8_t* to, uint32_t value)
{
    for (int i = 0; i < 4; ++i)
        to[i] = static_cast<uint8_t>((value >> (8 * i)) & 0xFF);
}

//--------------------------------------------------------------------------------------------------
uint32_t readLe32(const uint8_t* from)
{
    uint32_t value = 0;
    for (int i = 3; i >= 0; --i)
        value = (value << 8) | from[i];

    return value;
}

} // namespace

//--------------------------------------------------------------------------------------------------
uint32_t crc32(const uint8_t* data, size_t size)
{
    uint32_t crc = 0xFFFFFFFFu;

    for (size_t i = 0; i < size; ++i)
    {
        crc ^= data[i];
        for (int bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }

    return ~crc;
}

//--------------------------------------------------------------------------------------------------
bool hasMarker(const uint8_t* data, size_t size)
{
    return data && size >= kMarkerSize && markerAt(data);
}

//--------------------------------------------------------------------------------------------------
Parsed parse(const uint8_t* slot, size_t size)
{
    Parsed result;

    if (!slot || size != kSlotSize || !markerAt(slot))
        return result;

    if (slot[kVersionOffset] != kVersion)
        return result;

    // The reserved bytes are zero in both states.
    if (!isZero(slot + kReservedOffset, 2) || !isZero(slot + kTailOffset, kSlotSize - kTailOffset))
        return result;

    const uint32_t length = static_cast<uint32_t>(slot[kLengthOffset]) |
                            (static_cast<uint32_t>(slot[kLengthOffset + 1]) << 8);
    const uint32_t checksum = readLe32(slot + kChecksumOffset);

    if (slot[kStateOffset] == kStateEmpty)
    {
        // Exactly what the build leaves: nothing in the length, the password and the checksum. Anything
        // else in an empty slot is a trace of a tool that did not finish, not a password.
        if (length == 0 && checksum == 0 && isZero(slot + kPayloadOffset, kPayloadSize))
            result.status = Status::UNPATCHED;

        return result;
    }

    if (slot[kStateOffset] != kStateFilled)
        return result;

    if (length == 0 || length > kPayloadSize)
        return result;

    // The password is followed by zeros up to the end of the field.
    if (!isZero(slot + kPayloadOffset + length, kPayloadSize - length))
        return result;

    if (crc32(slot + kCheckedOffset, kCheckedSize) != checksum)
        return result;

    const uint8_t* password = slot + kPayloadOffset;
    if (!isGoodText(password, length) || containsMarker(password, length))
        return result;

    result.status = Status::VALID;
    result.password_offset = kPayloadOffset;
    result.password_size = length;
    return result;
}

//--------------------------------------------------------------------------------------------------
void makeEmpty(uint8_t* slot)
{
    memset(slot, 0, kSlotSize);
    memcpy(slot, kMarkerHead, sizeof(kMarkerHead) - 1);
    memcpy(slot + sizeof(kMarkerHead) - 1, kMarkerTail, sizeof(kMarkerTail) - 1);
    slot[kVersionOffset] = kVersion;
    slot[kStateOffset] = kStateEmpty;
}

//--------------------------------------------------------------------------------------------------
bool makeFilled(uint8_t* slot, const uint8_t* password, size_t size)
{
    makeEmpty(slot);

    if (!password || size == 0 || size > kPayloadSize || !isGoodText(password, size) ||
        containsMarker(password, size))
    {
        return false;
    }

    slot[kStateOffset] = kStateFilled;
    writeLe16(slot + kLengthOffset, static_cast<uint32_t>(size));
    memcpy(slot + kPayloadOffset, password, size);
    writeLe32(slot + kChecksumOffset, crc32(slot + kCheckedOffset, kCheckedSize));
    return true;
}

} // namespace secret_slot
